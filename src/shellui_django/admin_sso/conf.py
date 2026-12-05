"""Settings for Shellui admin sign-in. ``SHELLUI_ADMIN_SSO`` is the dict ``admin_sso_from_env`` returns."""

from __future__ import annotations

import json
import os
from collections.abc import Mapping
from urllib.parse import urlsplit

from django.conf import settings
from django.core.exceptions import ImproperlyConfigured

DEFAULT_ISSUER = 'https://id.shellui.com'

# A token must prove one of these second factors (RFC 8176 ``amr`` values).
# Identity sends ``otp`` for an authenticator code. A passkey adds its own value here.
SECOND_FACTOR_AMR = frozenset({'otp'})


def admin_sso_from_env(environ: Mapping[str, str] | None = None, *, debug: bool = False) -> dict:
    """Read the ``ADMIN_SSO_*`` variables. Without a client ID the feature stays off."""
    env = os.environ if environ is None else environ
    client_id = (env.get('ADMIN_SSO_CLIENT_ID') or '').strip()
    secret = env.get('ADMIN_SSO_CLIENT_SECRET') or ''
    issuer = (env.get('ADMIN_SSO_ISSUER') or DEFAULT_ISSUER).strip().rstrip('/')
    redirect_uri = (env.get('ADMIN_SSO_REDIRECT_URI') or '').strip()
    token_base_url = (env.get('ADMIN_SSO_TOKEN_BASE_URL') or '').strip().rstrip('/')
    if not client_id:
        return {'enabled': False}
    if not secret.strip():
        raise ImproperlyConfigured('ADMIN_SSO_CLIENT_SECRET is required when ADMIN_SSO_CLIENT_ID is set.')
    _check_url(issuer, 'ADMIN_SSO_ISSUER', debug=debug)
    if redirect_uri:
        _check_url(redirect_uri, 'ADMIN_SSO_REDIRECT_URI', debug=debug)
    if token_base_url:
        # Server to server only, so an internal name over http is fine.
        _check_url(token_base_url, 'ADMIN_SSO_TOKEN_BASE_URL', debug=True)
    return {
        'enabled': True,
        'issuer': issuer,
        'client_id': client_id,
        'client_secret': secret,
        'jwks': _parse_jwks(env.get('ADMIN_SSO_JWKS') or ''),
        'redirect_uri': redirect_uri,
        'token_base_url': token_base_url,
    }


def admin_sso_config() -> dict:
    value = getattr(settings, 'SHELLUI_ADMIN_SSO', None)
    return value if isinstance(value, dict) and value.get('enabled') else {}


def _check_url(value: str, name: str, *, debug: bool) -> None:
    parts = urlsplit(value)
    schemes = {'https', 'http'} if debug else {'https'}
    if parts.scheme not in schemes or not parts.hostname or parts.username or parts.password:
        raise ImproperlyConfigured(f'{name} must be an https URL.')


def _parse_jwks(raw: str) -> dict | None:
    text = raw.strip()
    if not text:
        return None
    try:
        document = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ImproperlyConfigured('ADMIN_SSO_JWKS must be a JSON JWKS document.') from exc
    if not isinstance(document, dict) or not isinstance(document.get('keys'), list) or not document['keys']:
        raise ImproperlyConfigured('ADMIN_SSO_JWKS must be a JSON object with a keys array.')
    return document
