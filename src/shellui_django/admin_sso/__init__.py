"""Sign in to Django admin with a Shellui identity staff account (OpenID Connect).

Opt in with ``shellui_django.admin_sso`` in ``INSTALLED_APPS`` (before
``django.contrib.admin``), ``SHELLUI_ADMIN_SSO = admin_sso_from_env()`` in settings,
and ``path('admin/sso/', include('shellui_django.admin_sso.urls'))`` before the admin URLs.
"""

from shellui_django.admin_sso.conf import admin_sso_from_env

__all__ = ['admin_sso_from_env']
