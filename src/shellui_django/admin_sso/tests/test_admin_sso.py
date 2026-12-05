"""Admin sign-in with a Shellui identity staff account."""

from __future__ import annotations

import io
import time
import urllib.error
from unittest import mock
from urllib.parse import parse_qs, urlsplit

import jwt
import pytest
from django.conf import settings
from django.contrib.auth import get_user_model
from django.contrib.sessions.models import Session
from django.core.exceptions import ImproperlyConfigured
from django.db import IntegrityError
from django.test import Client, TestCase, override_settings

from shellui_django.admin_sso import admin_sso_from_env, revoke_admin_sso_access
from shellui_django.admin_sso.models import AdminSsoLink
from shellui_django.admin_sso.views import (
    BACKCHANNEL_LOGOUT_EVENT,
    SESSION_KEY,
    STAFF_REVOKED_REASON,
    AdminSsoError,
    verify_admin_id_token,
)
from shellui_django.mcp.tests.rs256_helpers import generate_test_rsa_jwks

ISSUER = 'https://id.example.com'
CLIENT_ID = 'saas-admin'
JWKS, PRIVATE_PEM, KID = generate_test_rsa_jwks()
OTHER_JWKS, OTHER_PEM, OTHER_KID = generate_test_rsa_jwks()
CONFIG = {
    'enabled': True,
    'issuer': ISSUER,
    'client_id': CLIENT_ID,
    'client_secret': 'test-client-secret',
    'jwks': JWKS,
    'redirect_uri': '',
}
MIDDLEWARE = [
    'django.contrib.sessions.middleware.SessionMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',
    'django.contrib.auth.middleware.AuthenticationMiddleware',
    'django.contrib.messages.middleware.MessageMiddleware',
]


def sign(nonce='nonce', *, pem=PRIVATE_PEM, kid=KID, **overrides):
    now = int(time.time())
    claims = {
        'iss': ISSUER,
        'aud': CLIENT_ID,
        'sub': '42',
        'iat': now,
        'exp': now + 300,
        'auth_time': now,
        'nonce': nonce,
        'email': 'ops@example.com',
        'amr': ['pwd', 'otp'],
        'is_staff': True,
        'is_superuser': False,
    }
    claims.update(overrides)
    claims = {key: value for key, value in claims.items() if value is not None}
    return jwt.encode(claims, pem, algorithm='RS256', headers={'kid': kid})


def test_env_off_without_client_id():
    assert admin_sso_from_env({}) == {'enabled': False}


def test_env_defaults_to_global_identity():
    config = admin_sso_from_env({'ADMIN_SSO_CLIENT_ID': 'x', 'ADMIN_SSO_CLIENT_SECRET': 's'})
    assert config['issuer'] == 'https://id.shellui.com'
    assert config['jwks'] is None


@pytest.mark.parametrize(
    'env',
    [
        {'ADMIN_SSO_CLIENT_ID': 'x'},
        {'ADMIN_SSO_CLIENT_ID': 'x', 'ADMIN_SSO_CLIENT_SECRET': 's', 'ADMIN_SSO_ISSUER': 'http://id.example.com'},
        {'ADMIN_SSO_CLIENT_ID': 'x', 'ADMIN_SSO_CLIENT_SECRET': 's', 'ADMIN_SSO_JWKS': '{"keys": []}'},
        {'ADMIN_SSO_CLIENT_ID': 'x', 'ADMIN_SSO_CLIENT_SECRET': 's', 'ADMIN_SSO_JWKS': 'nope'},
    ],
)
def test_env_refuses_bad_config(env):
    with pytest.raises(ImproperlyConfigured):
        admin_sso_from_env(env)


def test_env_token_base_url_allows_an_internal_http_name():
    env = {'ADMIN_SSO_CLIENT_ID': 'x', 'ADMIN_SSO_CLIENT_SECRET': 's', 'ADMIN_SSO_TOKEN_BASE_URL': 'http://identity:8000/'}
    config = admin_sso_from_env(env)
    assert (config['token_base_url'], config['issuer']) == ('http://identity:8000', 'https://id.shellui.com')
    assert admin_sso_from_env({k: v for k, v in env.items() if k != 'ADMIN_SSO_TOKEN_BASE_URL'})['token_base_url'] == ''
    with pytest.raises(ImproperlyConfigured):
        admin_sso_from_env({**env, 'ADMIN_SSO_TOKEN_BASE_URL': 'ftp://identity'})


def test_env_allows_http_only_in_debug():
    env = {'ADMIN_SSO_CLIENT_ID': 'x', 'ADMIN_SSO_CLIENT_SECRET': 's', 'ADMIN_SSO_ISSUER': 'http://localhost:8000'}
    assert admin_sso_from_env(env, debug=True)['issuer'] == 'http://localhost:8000'


@pytest.mark.parametrize(
    ('overrides', 'message'),
    [
        ({'amr': ['pwd']}, 'authenticator code'),
        ({'amr': None}, 'verified'),
        ({'is_staff': False}, 'not staff'),
        ({'is_staff': 'true'}, 'not staff'),
        ({'aud': 'email-admin'}, 'verified'),
        ({'iss': 'https://other.example.com'}, 'verified'),
        ({'auth_time': int(time.time()) - 3600}, 'verified'),
        ({'nonce': 'other'}, 'verified'),
        ({'auth_time': int(time.time()) + 3600}, 'verified'),
        ({'aud': [CLIENT_ID, 'email-admin']}, 'verified'),
        ({'aud': [CLIENT_ID, 'email-admin'], 'azp': 'email-admin'}, 'verified'),
        ({'azp': 'email-admin'}, 'verified'),
    ],
)
def test_token_checks_fail_closed(overrides, message):
    token = sign(**{'nonce': 'nonce', **overrides})
    with pytest.raises(AdminSsoError, match=message):
        verify_admin_id_token(token, config=CONFIG, nonce='nonce')


def test_token_signed_by_another_key_is_refused():
    with pytest.raises(AdminSsoError):
        verify_admin_id_token(sign(pem=OTHER_PEM, kid=OTHER_KID), config=CONFIG, nonce='nonce')


def test_hs256_token_is_refused():
    token = jwt.encode({'sub': '42'}, 'shared-secret-for-test-only-0123456789', algorithm='HS256')
    with pytest.raises(AdminSsoError):
        verify_admin_id_token(token, config=CONFIG, nonce='nonce')


def test_small_clock_skew_and_a_list_audience_with_azp_pass():
    token = sign(auth_time=int(time.time()) + 30, aud=[CLIENT_ID, 'other'], azp=CLIENT_ID)
    assert verify_admin_id_token(token, config=CONFIG, nonce='nonce')['sub'] == '42'


def test_unknown_kid_refetches_the_jwks_once():
    config = {**CONFIG, 'jwks': None}
    with mock.patch('shellui_django.admin_sso.views.get_jwks_document', side_effect=[OTHER_JWKS, JWKS]) as fetch:
        verify_admin_id_token(sign(), config=config, nonce='nonce')
    assert [c.kwargs.get('refresh', False) for c in fetch.call_args_list] == [False, True]
    assert fetch.call_args.kwargs['jwks_url'] == f'{ISSUER}/.well-known/jwks.json'


def test_string_aud_with_its_own_azp_passes():
    assert verify_admin_id_token(sign(azp=CLIENT_ID), config=CONFIG, nonce='nonce')['sub'] == '42'


def test_pinned_jwks_never_fetches():
    with mock.patch('shellui_django.mcp.identity_jwks._fetch_jwks_document') as fetch:
        verify_admin_id_token(sign(), config=CONFIG, nonce='nonce')
        with pytest.raises(AdminSsoError):
            verify_admin_id_token(sign(pem=OTHER_PEM, kid=OTHER_KID), config=CONFIG, nonce='nonce')
    fetch.assert_not_called()


def test_known_kid_uses_the_cached_jwks():
    config = {**CONFIG, 'jwks': None}
    with mock.patch('shellui_django.admin_sso.views.get_jwks_document', return_value=JWKS) as fetch:
        verify_admin_id_token(sign(), config=config, nonce='nonce')
    assert fetch.call_count == 1


def test_superuser_alone_is_enough():
    claims = verify_admin_id_token(sign(is_staff=False, is_superuser=True), config=CONFIG, nonce='nonce')
    assert claims['is_superuser'] is True


@override_settings(ROOT_URLCONF='shellui_django.admin_sso.tests.urls', MIDDLEWARE=MIDDLEWARE, SHELLUI_ADMIN_SSO=CONFIG)
class AdminSsoFlowTests(TestCase):
    def setUp(self):
        self.client = Client()

    def _start(self, next_url='/admin/auth/'):
        response = self.client.get('/admin/sso/start/', {'next': next_url})
        assert response.status_code == 302
        return response

    def _finish(self, **overrides):
        pending = self.client.session[SESSION_KEY]
        token = sign(pending['nonce'], **overrides)
        with mock.patch('shellui_django.admin_sso.views._exchange_code', return_value=token) as exchange:
            response = self.client.get('/admin/sso/callback/', {'code': 'abc', 'state': pending['state']})
        return response, exchange

    def test_start_redirects_to_identity_with_pkce_state_and_nonce(self):
        response = self._start()
        target = urlsplit(response['Location'])
        query = parse_qs(target.query)
        assert f'{target.scheme}://{target.netloc}{target.path}' == f'{ISSUER}/oauth/authorize'
        pending = self.client.session[SESSION_KEY]
        assert query['client_id'] == [CLIENT_ID]
        assert query['redirect_uri'] == ['http://testserver/admin/sso/callback/']
        assert query['state'] == [pending['state']]
        assert query['nonce'] == [pending['nonce']]
        assert query['code_challenge_method'] == ['S256']
        assert query['prompt'] == ['login']
        assert pending['verifier'] not in response['Location']

    def test_start_drops_an_off_site_next(self):
        self._start('https://evil.example/')
        assert self.client.session[SESSION_KEY]['next'] == ''

    def test_callback_creates_a_linked_staff_user_and_signs_in(self):
        self._start()
        response, exchange = self._finish()
        assert response.status_code == 302
        assert response['Location'] == '/admin/auth/'
        assert exchange.call_args.args[1:3] == ('abc', 'http://testserver/admin/sso/callback/')
        user = AdminSsoLink.objects.get(issuer=ISSUER, subject='42').user
        assert (user.username, user.is_staff, user.is_superuser, user.has_usable_password()) == (
            'ops@example.com',
            True,
            False,
            False,
        )
        assert int(self.client.session['_auth_user_id']) == user.pk
        assert SESSION_KEY not in self.client.session

    def test_admin_session_is_short(self):
        self._start()
        self._finish()
        assert self.client.session.get_expiry_age() == 8 * 3600

    @override_settings(ADMIN_SSO_SESSION_AGE=900)
    def test_admin_session_age_is_configurable(self):
        self._start()
        self._finish()
        assert self.client.session.get_expiry_age() == 900

    def test_a_parallel_first_sign_in_reads_back_the_winner(self):
        from shellui_django.admin_sso import views

        real = views._link_user
        winner = {}

        def link(issuer, claims):
            if 'user' in winner:
                return real(issuer, claims)
            winner['user'] = real(issuer, claims)  # the other request commits first
            raise IntegrityError('duplicate key')

        self._start()
        with mock.patch.object(views, '_link_user', side_effect=link):
            response, _ = self._finish()
        assert response.status_code == 302
        assert AdminSsoLink.objects.count() == 1
        assert int(self.client.session['_auth_user_id']) == winner['user'].pk

    def test_a_repeated_insert_conflict_is_a_message_not_a_500(self):
        self._start()
        with mock.patch('shellui_django.admin_sso.views._link_user', side_effect=IntegrityError('duplicate key')):
            response, _ = self._finish()
        assert response['Location'] == '/admin/login/'
        assert '_auth_user_id' not in self.client.session

    def test_next_sign_in_matches_by_subject_and_follows_identity_flags(self):
        self._start()
        self._finish(is_superuser=True)
        self._start()
        self._finish(email='renamed@example.com', is_superuser=False)
        user = AdminSsoLink.objects.get(subject='42').user
        assert AdminSsoLink.objects.count() == 1
        assert (user.email, user.is_superuser) == ('renamed@example.com', False)

    def test_a_local_account_with_the_same_email_is_not_taken_over(self):
        local = get_user_model().objects.create_superuser('ops@example.com', 'ops@example.com', 'pw-for-test-only')
        self._start()
        self._finish()
        linked = AdminSsoLink.objects.get(subject='42').user
        assert linked.pk != local.pk
        assert linked.username == 'shellui-42'

    def _assert_admin_request_is_anonymous_login(self):
        page = self.client.get('/admin/', follow=True)
        assert page.wsgi_request.user.is_anonymous
        assert b'id="login-form"' in page.content

    def _logout_token(self, *, event=None, pem=PRIVATE_PEM, kid=KID, **overrides):
        now = int(time.time())
        if event is None:
            event = {'reason': STAFF_REVOKED_REASON}
        claims = {
            'iss': ISSUER,
            'sub': '42',
            'aud': CLIENT_ID,
            'iat': now,
            'exp': now + 60,
            'jti': 'logout-42',
            'events': {BACKCHANNEL_LOGOUT_EVENT: event},
        }
        claims.update(overrides)
        return jwt.encode(claims, pem, algorithm='RS256', headers={'kid': kid})

    def test_access_denied_logs_out_the_browser_session(self):
        self._start()
        self._finish(is_superuser=True)
        self._start()
        state = self.client.session[SESSION_KEY]['state']
        response = self.client.get('/admin/sso/callback/', {'error': 'access_denied', 'state': state})
        assert response['Location'] == '/admin/login/'
        user = AdminSsoLink.objects.get(issuer=ISSUER, subject='42').user
        assert (user.is_active, user.is_staff, user.is_superuser) == (True, True, True)
        self._assert_admin_request_is_anonymous_login()

    def test_access_denied_with_a_bad_state_keeps_the_session(self):
        self._start()
        self._finish(is_superuser=True)
        self._start()
        response = self.client.get('/admin/sso/callback/', {'error': 'access_denied', 'state': 'forged'})
        assert response['Location'] == '/admin/login/'
        assert self.client.get('/admin/').wsgi_request.user.is_authenticated

    def test_invalid_grant_logs_out_the_browser_session(self):
        self._start()
        self._finish(is_superuser=True)
        self._start()
        pending = self.client.session[SESSION_KEY]
        error = urllib.error.HTTPError(
            f'{ISSUER}/oauth/token',
            400,
            'Bad Request',
            hdrs=None,
            fp=io.BytesIO(b'{"error":"invalid_grant"}'),
        )
        with mock.patch('shellui_django.admin_sso.views._jwks_opener') as opener:
            opener.return_value.open.side_effect = error
            response = self.client.get('/admin/sso/callback/', {'code': 'abc', 'state': pending['state']})
        assert response['Location'] == '/admin/login/'
        user = AdminSsoLink.objects.get(issuer=ISSUER, subject='42').user
        assert user.is_active is True
        self._assert_admin_request_is_anonymous_login()

    def _cookie(self):
        return self.client.cookies[settings.SESSION_COOKIE_NAME].value

    def _assert_cookie_anonymous(self, session_key):
        client = Client()
        client.cookies[settings.SESSION_COOKIE_NAME] = session_key
        assert client.get('/admin/').wsgi_request.user.is_anonymous

    def test_logout_tokens_end_sessions_on_db_and_cache(self):
        engines = (
            ('db', 'django.contrib.sessions.backends.db', {}),
            (
                'cache',
                'django.contrib.sessions.backends.cache',
                {
                    'CACHES': {
                        'default': {
                            'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
                            'LOCATION': 'admin-sso-session-index',
                        }
                    }
                },
            ),
        )
        for label, engine, extra in engines:
            with self.subTest(engine=label), override_settings(SESSION_ENGINE=engine, **extra):
                self.client = Client()
                self._start()
                self._finish(is_superuser=True)
                ordinary = self._cookie()
                token = self._logout_token(event={}, jti=f'ordinary-{label}')
                assert self.client.post('/admin/sso/backchannel/', {'logout_token': token}).status_code == 200
                user = AdminSsoLink.objects.get(issuer=ISSUER, subject='42').user
                assert (user.is_active, user.is_staff, user.is_superuser) == (True, True, True)
                self._assert_cookie_anonymous(ordinary)
                if label == 'db':
                    assert not Session.objects.filter(session_key=ordinary).exists()

                self._start()
                self._finish(is_superuser=True)
                revoked = self._cookie()
                token = self._logout_token(jti=f'revoked-{label}')
                assert self.client.post('/admin/sso/backchannel/', {'logout_token': token}).status_code == 200
                user.refresh_from_db()
                assert (user.is_active, user.is_staff, user.is_superuser) == (False, False, False)
                user.is_active = True
                user.is_staff = True
                user.is_superuser = True
                user.save(update_fields=['is_active', 'is_staff', 'is_superuser'])
                self._assert_cookie_anonymous(revoked)
                if label == 'db':
                    assert not Session.objects.filter(session_key=revoked).exists()

    def test_sign_in_over_another_user_is_recorded(self):
        local = get_user_model().objects.create_superuser('local-admin', 'local@example.com', 'pw-for-test-only')
        self.client.force_login(local)
        self._start()
        self._finish(is_superuser=True)
        session_key = self._cookie()
        link = AdminSsoLink.objects.get(issuer=ISSUER, subject='42')
        assert link.sessions.filter(session_key=session_key).exists()
        token = self._logout_token(event={}, jti='ordinary-switch')
        assert self.client.post('/admin/sso/backchannel/', {'logout_token': token}).status_code == 200
        link.user.refresh_from_db()
        assert (link.user.is_active, link.user.is_staff, link.user.is_superuser) == (True, True, True)
        self._assert_cookie_anonymous(session_key)

    def test_second_shellui_sign_in_replaces_the_recorded_session(self):
        self._start()
        self._finish(is_superuser=True)
        self._start()
        self._finish(sub='77', email='other@example.com', is_superuser=True)
        session_key = self._cookie()
        previous = AdminSsoLink.objects.get(issuer=ISSUER, subject='42')
        link = AdminSsoLink.objects.get(issuer=ISSUER, subject='77')
        assert link.sessions.filter(session_key=session_key).exists()
        assert not previous.sessions.filter(session_key=session_key).exists()
        token = self._logout_token(event={}, sub='77', jti='ordinary-77')
        assert self.client.post('/admin/sso/backchannel/', {'logout_token': token}).status_code == 200
        link.user.refresh_from_db()
        assert link.user.is_active is True
        self._assert_cookie_anonymous(session_key)

        self._start()
        self._finish(is_superuser=True)
        self._start()
        self._finish(sub='77', email='other@example.com', is_superuser=True)
        revoked = self._cookie()
        assert not previous.sessions.filter(session_key=revoked).exists()
        token = self._logout_token(sub='77', jti='revoked-77')
        assert self.client.post('/admin/sso/backchannel/', {'logout_token': token}).status_code == 200
        link.user.refresh_from_db()
        assert (link.user.is_active, link.user.is_staff, link.user.is_superuser) == (False, False, False)
        link.user.is_active = True
        link.user.is_staff = True
        link.user.is_superuser = True
        link.user.save(update_fields=['is_active', 'is_staff', 'is_superuser'])
        self._assert_cookie_anonymous(revoked)

    def test_long_lived_logout_token_is_refused(self):
        self._start()
        self._finish(is_superuser=True)
        now = int(time.time())
        token = self._logout_token(jti='logout-long', iat=now, exp=now + 3600)
        response = self.client.post('/admin/sso/backchannel/', {'logout_token': token})
        assert response.status_code == 400
        assert response.json()['error'] == 'invalid_token'
        assert AdminSsoLink.objects.get(subject='42').user.is_active is True

    def test_backchannel_logout_rejects_a_bad_signature(self):
        self._start()
        self._finish(is_superuser=True)
        token = self._logout_token(pem=OTHER_PEM, kid=OTHER_KID, jti='logout-other')
        response = self.client.post('/admin/sso/backchannel/', {'logout_token': token})
        assert response.status_code == 400
        assert response.json()['error'] == 'invalid_token'
        assert AdminSsoLink.objects.get(subject='42').user.is_active is True

    def test_revoke_helper_ends_the_session_without_a_token(self):
        self._start()
        self._finish(is_superuser=True)
        assert revoke_admin_sso_access(ISSUER, '42') is True
        assert revoke_admin_sso_access(ISSUER, 'missing') is False
        user = AdminSsoLink.objects.get(issuer=ISSUER, subject='42').user
        assert (user.is_active, user.is_staff, user.is_superuser) == (False, False, False)
        self._assert_admin_request_is_anonymous_login()

    def test_a_locally_turned_off_user_stays_out(self):
        self._start()
        self._finish()
        get_user_model().objects.filter(username='ops@example.com').update(is_active=False)
        self.client.logout()
        self._start()
        response, _ = self._finish()
        assert response['Location'] == '/admin/login/'
        assert '_auth_user_id' not in self.client.session

    def test_wrong_state_is_refused_before_the_code_is_used(self):
        self._start()
        with mock.patch('shellui_django.admin_sso.views._exchange_code') as exchange:
            response = self.client.get('/admin/sso/callback/', {'code': 'abc', 'state': 'forged'})
        assert response['Location'] == '/admin/login/'
        exchange.assert_not_called()

    def test_callback_without_a_started_flow_is_refused(self):
        response = self.client.get('/admin/sso/callback/', {'code': 'abc', 'state': 'x'})
        assert response['Location'] == '/admin/login/'

    def test_identity_error_is_refused(self):
        self._start()
        state = self.client.session[SESSION_KEY]['state']
        response = self.client.get('/admin/sso/callback/', {'error': 'access_denied', 'state': state})
        assert response['Location'] == '/admin/login/'

    def test_missing_second_factor_creates_nothing(self):
        self._start()
        response, _ = self._finish(amr=['pwd'])
        assert response['Location'] == '/admin/login/'
        assert not AdminSsoLink.objects.exists()
        page = self.client.get('/admin/login/')
        assert 'authenticator code' in page.content.decode()

    def test_login_page_offers_shellui_first(self):
        body = self.client.get('/admin/login/', {'next': '/admin/'}).content.decode()
        assert 'Connect with Shellui' in body
        assert '/admin/sso/start/?next=%2Fadmin%2F' in body
        assert body.index('Connect with Shellui') < body.index('id="login-form"')
        assert '<details' in body

    def test_login_page_renders_the_shellui_mark(self):
        body = self.client.get('/admin/login/').content.decode()
        assert 'viewBox="291.78 199.02 493.40 681.33"' in body
        assert 'aria-hidden="true"' in body
        assert 'M509,202C493,202 478,207 461,221' in body
        assert 'M599,419C586,422 575,431 562,444' in body
        assert body.index('<svg') < body.index('Connect with Shellui')

    @override_settings(SHELLUI_ADMIN_SSO={'enabled': False})
    def test_off_keeps_the_password_form_only(self):
        body = self.client.get('/admin/login/').content.decode()
        assert 'Connect with Shellui' not in body
        assert '<details' not in body
        assert self.client.get('/admin/sso/start/').status_code == 404
        assert self.client.get('/admin/sso/callback/').status_code == 404


def test_exchange_posts_the_code_with_the_verifier():
    from shellui_django.admin_sso import views

    response = mock.MagicMock()
    response.__enter__.return_value.read.return_value = b'{"id_token": "tok"}'
    opener = mock.MagicMock()
    opener.open.return_value = response
    with mock.patch.object(views, '_jwks_opener', return_value=opener):
        assert views._exchange_code(CONFIG, 'abc', 'https://svc/cb', 'ver') == 'tok'
    sent = opener.open.call_args.args[0]
    assert sent.full_url == f'{ISSUER}/oauth/token'
    body = parse_qs(sent.data.decode())
    assert body['code_verifier'] == ['ver']
    assert body['grant_type'] == ['authorization_code']


def test_exchange_posts_to_the_token_base_url_when_set():
    from shellui_django.admin_sso import views

    response = mock.MagicMock()
    response.__enter__.return_value.read.return_value = b'{"id_token": "tok"}'
    opener = mock.MagicMock()
    opener.open.return_value = response
    config = {**CONFIG, 'token_base_url': 'http://identity:8000'}
    with mock.patch.object(views, '_jwks_opener', return_value=opener):
        views._exchange_code(config, 'abc', 'https://svc/cb', 'ver')
    assert opener.open.call_args.args[0].full_url == 'http://identity:8000/oauth/token'
