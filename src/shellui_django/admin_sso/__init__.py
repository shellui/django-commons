"""Sign in to Django admin with a Shellui identity staff account (OpenID Connect).

Opt in with ``shellui_django.admin_sso`` in ``INSTALLED_APPS`` (before
``django.contrib.admin``), ``SHELLUI_ADMIN_SSO = admin_sso_from_env()`` in settings,
and ``admin_urlpatterns(admin.site)`` from ``shellui_django.admin_sso.urls`` in place of the admin URLs.
``revoke_admin_sso_access(issuer, subject)`` turns off the linked user.
"""

from shellui_django.admin_sso.conf import admin_sso_from_env

__all__ = ['admin_sso_from_env', 'revoke_admin_sso_access']


def __getattr__(name: str):
    if name == 'revoke_admin_sso_access':
        from shellui_django.admin_sso.views import revoke_admin_sso_access

        return revoke_admin_sso_access
    raise AttributeError(f'module {__name__!r} has no attribute {name!r}')
