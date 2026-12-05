"""Authorization code flow with S256 PKCE, state and nonce against Shellui identity."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
import urllib.error
import urllib.request
from importlib import import_module
from urllib.parse import urlencode

import jwt
from django.conf import settings
from django.contrib import messages
from django.contrib.auth import get_user_model, login, logout
from django.core.cache import cache
from django.db import IntegrityError, transaction
from django.http import Http404, HttpResponse, HttpResponseRedirect, JsonResponse
from django.urls import reverse
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.cache import never_cache
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_GET, require_POST

from shellui_django.admin_sso.conf import SECOND_FACTOR_AMR, admin_sso_config
from shellui_django.admin_sso.models import AdminSsoLink, AdminSsoSession
from shellui_django.mcp.identity_jwks import (
    IDENTITY_RS256_LEEWAY_SECONDS,
    IdentityJwksError,
    _jwks_opener,
    get_jwks_document,
    identity_jwks_url_for_issuer,
    resolve_verification_key,
)

SESSION_KEY = 'shellui_admin_sso_pending'
# OpenID Connect Back-Channel Logout 1.0. The event value is an object.
BACKCHANNEL_LOGOUT_EVENT = 'http://schemas.openid.net/event/backchannel-logout'
# Identity sets events[BACKCHANNEL_LOGOUT_EVENT].reason to this when staff is removed or the account is disabled.
STAFF_REVOKED_REASON = 'staff_revoked'
# Identity's logout token lives about 60 seconds. Refuse a longer one.
_LOGOUT_TOKEN_MAX_AGE_SECONDS = 120
_LOGOUT_TOKEN_MAX_LENGTH = 8192
FLOW_MAX_AGE_SECONDS = 600
# The identity sign-in must be this recent. Identity asks for the password and code every time.
MAX_AUTH_AGE_SECONDS = 600
# Clock skew allowed for an auth_time a little in the future.
AUTH_TIME_SKEW_SECONDS = 60
# Admin session length after a Shellui sign-in. Override with the ADMIN_SSO_SESSION_AGE setting.
DEFAULT_SESSION_AGE_SECONDS = 8 * 3600
_TIMEOUT_SECONDS = 10
_MODEL_BACKEND = 'django.contrib.auth.backends.ModelBackend'


class AdminSsoError(Exception):
    pass


class AdminSsoNotStaff(AdminSsoError):
    """A signature-valid token whose staff and superuser claims are both false."""

    def __init__(self, subject: str):
        super().__init__('This Shellui account is not staff.')
        self.subject = subject


class AdminSsoRefused(AdminSsoError):
    """Identity refused this sign-in. End the Shellui admin session in this browser."""


@never_cache
@require_GET
def start(request):
    config = admin_sso_config()
    if not config:
        raise Http404()
    verifier = secrets.token_urlsafe(48)
    pending = {
        'state': secrets.token_urlsafe(32),
        'nonce': secrets.token_urlsafe(32),
        'verifier': verifier,
        'next': _safe_next(request, request.GET.get('next')),
        'created': int(time.time()),
    }
    request.session[SESSION_KEY] = pending
    query = urlencode(
        {
            'response_type': 'code',
            'client_id': config['client_id'],
            'redirect_uri': _redirect_uri(request, config),
            'scope': 'openid email profile',
            'state': pending['state'],
            'nonce': pending['nonce'],
            'code_challenge': _s256(verifier),
            'code_challenge_method': 'S256',
            'prompt': 'login',
        }
    )
    return HttpResponseRedirect(f"{config['issuer']}/oauth/authorize?{query}")


@never_cache
@require_GET
def callback(request):
    config = admin_sso_config()
    if not config:
        raise Http404()
    pending = request.session.pop(SESSION_KEY, None)
    try:
        claims = _verified_claims(request, config, pending)
        user = _admin_user(config['issuer'], claims)
    except AdminSsoRefused as exc:
        _logout_shellui_session(request)
        messages.error(request, str(exc))
        return HttpResponseRedirect(reverse('admin:login'))
    except AdminSsoError as exc:
        if isinstance(exc, AdminSsoNotStaff):
            revoke_admin_sso_access(config['issuer'], exc.subject)
        messages.error(request, str(exc))
        return HttpResponseRedirect(reverse('admin:login'))
    replaced_key = request.session.session_key
    login(request, user, backend=_backend())
    request.session.set_expiry(_session_age())
    request.session['shellui_admin_sso'] = {'iss': config['issuer'], 'sub': claims['sub'], 'amr': claims['amr']}
    # login() flushes the session when another user was signed in, which clears the key.
    # The middleware would create the new key only after this view returns.
    if not request.session.session_key:
        request.session.save()
    _remember_admin_session(
        config['issuer'],
        claims['sub'],
        request.session.session_key,
        replaced_key=replaced_key,
    )
    return HttpResponseRedirect(pending.get('next') or reverse('admin:index'))


def _verified_claims(request, config: dict, pending) -> dict:
    if not isinstance(pending, dict) or int(time.time()) - int(pending.get('created') or 0) > FLOW_MAX_AGE_SECONDS:
        raise AdminSsoError('The Shellui sign-in expired. Try again.')
    state = request.GET.get('state') or ''
    if not hmac.compare_digest(state.encode(), str(pending.get('state') or '').encode()):
        raise AdminSsoError('The Shellui sign-in could not be checked. Try again.')
    if request.GET.get('error') == 'access_denied':
        raise AdminSsoRefused('Shellui sign-in was refused or cancelled.')
    if request.GET.get('error'):
        raise AdminSsoError('Shellui sign-in was refused or cancelled.')
    code = request.GET.get('code') or ''
    if not code:
        raise AdminSsoError('Shellui sign-in returned no code.')
    id_token = _exchange_code(config, code, _redirect_uri(request, config), pending['verifier'])
    return verify_admin_id_token(id_token, config=config, nonce=pending['nonce'])


def _exchange_code(config: dict, code: str, redirect_uri: str, verifier: str) -> str:
    body = urlencode(
        {
            'grant_type': 'authorization_code',
            'code': code,
            'redirect_uri': redirect_uri,
            'client_id': config['client_id'],
            'client_secret': config['client_secret'],
            'code_verifier': verifier,
        }
    ).encode()
    request = urllib.request.Request(
        f"{config.get('token_base_url') or config['issuer']}/oauth/token",
        data=body,
        headers={'Content-Type': 'application/x-www-form-urlencoded', 'Accept': 'application/json'},
        method='POST',
    )
    try:
        with _jwks_opener().open(request, timeout=_TIMEOUT_SECONDS) as response:
            payload = json.loads(response.read(64 * 1024).decode('utf-8'))
    except urllib.error.HTTPError as exc:
        if _token_error(exc) == 'invalid_grant':
            raise AdminSsoRefused('Shellui sign-in was refused or cancelled.') from exc
        raise AdminSsoError('Shellui sign-in could not be completed.') from exc
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        raise AdminSsoError('Shellui sign-in could not be completed.') from exc
    if isinstance(payload, dict) and payload.get('error') == 'invalid_grant':
        raise AdminSsoRefused('Shellui sign-in was refused or cancelled.')
    token = payload.get('id_token') if isinstance(payload, dict) else None
    if not isinstance(token, str) or not token:
        raise AdminSsoError('Shellui sign-in could not be completed.')
    return token


def verify_admin_id_token(token: str, *, config: dict, nonce: str, now: int | None = None) -> dict:
    """Check signature, issuer, audience, nonce, a recent sign-in, a second factor and the staff claim."""
    refused = AdminSsoError('Shellui sign-in could not be verified.')
    try:
        if jwt.get_unverified_header(token).get('alg') != 'RS256':
            raise refused
        claims = jwt.decode(
            token,
            key=_verification_key(token, config),
            algorithms=['RS256'],
            audience=config['client_id'],
            issuer=config['issuer'],
            leeway=IDENTITY_RS256_LEEWAY_SECONDS,
            options={'require': ['exp', 'iat', 'sub', 'nonce', 'auth_time', 'amr']},
        )
    except (jwt.PyJWTError, IdentityJwksError) as exc:
        raise refused from exc
    if not hmac.compare_digest(str(claims.get('nonce')).encode(), nonce.encode()):
        raise refused
    auth_time = claims.get('auth_time')
    moment = int(time.time()) if now is None else now
    if not isinstance(auth_time, int) or isinstance(auth_time, bool):
        raise refused
    if moment - auth_time > MAX_AUTH_AGE_SECONDS or auth_time - moment > AUTH_TIME_SKEW_SECONDS:
        raise refused
    # OpenID Connect Core 3.1.3.7: a list aud needs azp, and a present azp must be this client.
    if (isinstance(claims.get('aud'), list) or 'azp' in claims) and claims.get('azp') != config['client_id']:
        raise refused
    amr = claims.get('amr')
    if not isinstance(amr, list) or not SECOND_FACTOR_AMR.intersection(v for v in amr if isinstance(v, str)):
        raise AdminSsoError('Shellui sign-in did not use an authenticator code.')
    if not isinstance(claims.get('sub'), str) or not claims['sub']:
        raise refused
    if claims.get('is_staff') is not True and claims.get('is_superuser') is not True:
        raise AdminSsoNotStaff(claims['sub'])
    return claims


def _logout_shellui_session(request) -> None:
    """Log out this browser when it holds a Shellui admin session."""
    if request.session.get('shellui_admin_sso'):
        logout(request)


def _token_error(exc: urllib.error.HTTPError) -> str:
    try:
        payload = json.loads(exc.read(64 * 1024).decode('utf-8'))
    except (OSError, ValueError, UnicodeError):
        return ''
    error = payload.get('error') if isinstance(payload, dict) else None
    return error if isinstance(error, str) else ''


@csrf_exempt
@never_cache
@require_POST
def backchannel(request):
    """OIDC back-channel logout.

    Any verified token deletes the subject's stored admin sessions.
    ``reason=staff_revoked`` also turns the linked user off.
    """
    config = admin_sso_config()
    if not config:
        raise Http404()
    token = request.POST.get('logout_token') or ''
    if not token or len(token) > _LOGOUT_TOKEN_MAX_LENGTH:
        return JsonResponse({'error': 'invalid_request'}, status=400)
    try:
        subject, reason = verify_backchannel_logout(token, config=config)
    except AdminSsoError:
        return JsonResponse({'error': 'invalid_token'}, status=400)
    if reason == STAFF_REVOKED_REASON:
        revoke_admin_sso_access(config['issuer'], subject)
    else:
        end_admin_sso_sessions(config['issuer'], subject)
    return HttpResponse(status=200)


def verify_backchannel_logout(token: str, *, config: dict) -> tuple[str, str]:
    """Return ``(subject, reason)`` from a back-channel logout token.

    The token is an RS256 JWT: ``iss``, ``sub``, ``aud`` (this client), ``iat``, ``exp``,
    ``jti``, and ``events`` containing ``BACKCHANNEL_LOGOUT_EVENT`` as an object.
    ``reason`` is ``staff_revoked`` or empty. ``exp - iat`` must be at most 120 seconds.
    A ``nonce`` is refused. ``sid`` is ignored.
    """
    refused = AdminSsoError('invalid_token')
    try:
        if jwt.get_unverified_header(token).get('alg') != 'RS256':
            raise refused
        claims = jwt.decode(
            token,
            key=_verification_key(token, config),
            algorithms=['RS256'],
            audience=config['client_id'],
            issuer=config['issuer'],
            leeway=IDENTITY_RS256_LEEWAY_SECONDS,
            options={'require': ['exp', 'iat', 'sub', 'jti']},
        )
    except (jwt.PyJWTError, IdentityJwksError) as exc:
        raise refused from exc
    if claims.get('nonce') is not None:
        raise refused
    events = claims.get('events')
    event = events.get(BACKCHANNEL_LOGOUT_EVENT) if isinstance(events, dict) else None
    if not isinstance(event, dict):
        raise refused
    subject = claims.get('sub')
    jti = claims.get('jti')
    exp = claims.get('exp')
    iat = claims.get('iat')
    if not isinstance(subject, str) or not subject or not isinstance(jti, str) or not jti:
        raise refused
    if isinstance(exp, bool) or not isinstance(exp, int) or isinstance(iat, bool) or not isinstance(iat, int):
        raise refused
    if exp - iat > _LOGOUT_TOKEN_MAX_AGE_SECONDS or exp < iat:
        raise refused
    reason = event.get('reason')
    if reason is None:
        reason = ''
    elif not isinstance(reason, str):
        raise refused
    ttl = max(1, exp - int(time.time()))
    if not cache.add(f'shellui_admin_sso_logout:{jti}', 1, timeout=ttl):
        raise refused
    return subject, reason


def _remember_admin_session(
    issuer: str,
    subject: str,
    session_key: str | None,
    *,
    replaced_key: str | None = None,
) -> None:
    if replaced_key and replaced_key != session_key:
        AdminSsoSession.objects.filter(session_key=replaced_key).delete()
    if not session_key:
        return
    link = AdminSsoLink.objects.filter(issuer=issuer, subject=subject).only('id').first()
    if link is None:
        return
    AdminSsoSession.objects.filter(session_key=session_key).exclude(link=link).delete()
    AdminSsoSession.objects.get_or_create(link=link, session_key=session_key)


def _drop_admin_sessions(link: AdminSsoLink) -> None:
    engine = import_module(settings.SESSION_ENGINE)
    store = engine.SessionStore()
    keys = list(link.sessions.values_list('session_key', flat=True))
    for key in keys:
        store.delete(key)
    link.sessions.all().delete()


def end_admin_sso_sessions(issuer: str, subject: str) -> bool:
    """Delete stored Shellui admin sessions for this subject. The user row is unchanged."""
    if not isinstance(issuer, str) or not isinstance(subject, str) or not issuer or not subject:
        return False
    with transaction.atomic():
        link = AdminSsoLink.objects.select_for_update().filter(issuer=issuer, subject=subject).first()
        if link is None:
            return False
        _drop_admin_sessions(link)
    return True


def revoke_admin_sso_access(issuer: str, subject: str) -> bool:
    """Turn off the admin user linked to this Shellui account and delete those sessions.

    A service calls this when identity reports ``staff_revoked``, or from an operator
    action. Stored Shellui admin sessions are deleted, so turning the row back on
    does not revive them. Returns False when no link exists.
    """
    if not isinstance(issuer, str) or not isinstance(subject, str) or not issuer or not subject:
        return False
    with transaction.atomic():
        link = (
            AdminSsoLink.objects.select_for_update()
            .select_related('user')
            .filter(issuer=issuer, subject=subject)
            .first()
        )
        if link is None:
            return False
        user = link.user
        user.is_active = False
        user.is_staff = False
        user.is_superuser = False
        user.save(update_fields=['is_active', 'is_staff', 'is_superuser'])
        _drop_admin_sessions(link)
    return True


def _admin_user(issuer: str, claims: dict):
    """Find or create the linked user. A parallel first sign-in that wins the insert is read back."""
    try:
        return _link_user(issuer, claims)
    except IntegrityError:
        pass
    try:
        return _link_user(issuer, claims)
    except IntegrityError as exc:
        raise AdminSsoError('Shellui sign-in could not be completed. Try again.') from exc


@transaction.atomic
def _link_user(issuer: str, claims: dict):
    """Find the local user by issuer and subject, or create one. Staff flags follow identity."""
    User = get_user_model()
    link = AdminSsoLink.objects.select_for_update().filter(issuer=issuer, subject=claims['sub']).first()
    if link is None:
        user = User(**{User.USERNAME_FIELD: _free_username(User, claims)})
        user.set_unusable_password()
        user.save()
        AdminSsoLink.objects.create(user=user, issuer=issuer, subject=claims['sub'])
    else:
        user = link.user
        if not user.is_active:
            raise AdminSsoError('This account is turned off on this service.')
    email = claims.get('email')
    if isinstance(email, str) and hasattr(user, 'email'):
        user.email = email[:254]
    user.is_staff = True
    user.is_superuser = claims.get('is_superuser') is True
    user.save()
    return user


def _verification_key(token: str, config: dict):
    if config.get('jwks'):
        return resolve_verification_key(token, get_jwks_document(jwks=config['jwks']))
    url = identity_jwks_url_for_issuer(config['issuer'])
    document = get_jwks_document(jwks_url=url)
    kid = jwt.get_unverified_header(token).get('kid')
    if kid and not any(isinstance(key, dict) and key.get('kid') == kid for key in document.get('keys') or []):
        # A key newer than the cached copy. The token came from the token endpoint, so one refetch is cheap.
        document = get_jwks_document(jwks_url=url, refresh=True)
    return resolve_verification_key(token, document)


def _session_age() -> int:
    value = getattr(settings, 'ADMIN_SSO_SESSION_AGE', DEFAULT_SESSION_AGE_SECONDS)
    valid = isinstance(value, int) and not isinstance(value, bool) and value > 0
    return value if valid else DEFAULT_SESSION_AGE_SECONDS


def _free_username(User, claims: dict) -> str:
    field = User._meta.get_field(User.USERNAME_FIELD)
    email = claims.get('email')
    if isinstance(email, str) and 0 < len(email) <= (field.max_length or 150):
        if not User._default_manager.filter(**{f'{User.USERNAME_FIELD}__iexact': email}).exists():
            return email
    return f"shellui-{claims['sub']}"[: field.max_length or 150]


def _backend() -> str:
    backends = list(getattr(settings, 'AUTHENTICATION_BACKENDS', [_MODEL_BACKEND]))
    return _MODEL_BACKEND if _MODEL_BACKEND in backends else backends[0]


def _redirect_uri(request, config: dict) -> str:
    return config.get('redirect_uri') or request.build_absolute_uri(reverse('shellui_admin_sso:callback'))


def _safe_next(request, value) -> str:
    target = str(value or '')
    if target and url_has_allowed_host_and_scheme(target, {request.get_host()}, require_https=request.is_secure()):
        return target
    return ''


def _s256(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode('ascii')).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b'=').decode('ascii')
