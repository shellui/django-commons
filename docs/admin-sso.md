# Admin sign-in with Shellui

`shellui_django.admin_sso` adds **Connect with Shellui** to the Django admin sign-in page. The button shows the official Shellui S mark next to the label. Staff sign in with their Shellui identity account, its password and its authenticator code. The username and password form stays below it for accounts made with `createsuperuser`.

It needs the `[mcp]` extra (PyJWT and cryptography).

## How it works

1. `/admin/login/` shows **Connect with Shellui** first, with the official S mark on the left of the button. The password form is folded under **Sign in with a username and password**.
2. The button opens `/admin/sso/start/`, which sends the browser to `{issuer}/oauth/authorize` with the authorization code flow, S256 PKCE, a random `state` and `nonce`, and `prompt=login`. The verifier, state and nonce stay in the service session.
3. Identity asks for the email, password and authenticator code of a staff account. Accounts that are not staff, or have no authenticator, get no code.
4. `/admin/sso/callback/` checks `state`, redeems the code at `{issuer}/oauth/token` with the client secret and the PKCE verifier, and verifies the `id_token`:
   - RS256 signature against the issuer JWKS (`ADMIN_SSO_JWKS` when pinned, otherwise `{issuer}/.well-known/jwks.json`, fetched again once for a `kid` it does not hold yet);
   - `iss`, `aud` (the client ID), `exp`, and the `nonce` of this sign-in;
   - `auth_time` less than 10 minutes old and at most 60 s in the future;
   - when `aud` is a list, `azp` is the client ID, and a present `azp` is always the client ID;
   - `amr` contains `otp`;
   - `is_staff` or `is_superuser` is JSON `true`. A signature-valid token with both false turns off the linked user (`is_active`, `is_staff`, and `is_superuser` become false) and does not sign in. A token that fails an earlier check changes nothing.
   Any other failed check sends the browser back to the sign-in page with a message. Nothing is created.
5. The local user is found by the identity issuer and subject (`AdminSsoLink`), never by email alone. A first sign-in creates a user with an unusable password, named after the email when that username is free, otherwise `shellui-<subject>`. An existing local account with the same email is left alone.
6. Every sign-in sets `is_staff` to true and copies `is_superuser` and `email` from the token. A user turned off on the service (`is_active` false) stays out.
7. The admin session lasts 8 hours. Set `ADMIN_SSO_SESSION_AGE` in Django settings (seconds) to change it. Password sign-ins keep `SESSION_COOKIE_AGE`.

An identity superuser is a superuser on every service that trusts this identity. Grant identity superuser only to people who should hold it everywhere. Staff who are not superusers get the model permissions granted on the service. Identity groups are not mapped.

## End a session

`revoke_admin_sso_access(issuer, subject)` from `shellui_django.admin_sso` does the same turn-off without a token. Call it from identity logout or an operator action. A missing link returns false. The next request on an existing admin session is anonymous, because Django will not load an inactive user. A later Shellui sign-in still requires `is_active` on this service: turning the row back on is a local action.

## Set up a service

```python
# settings.py
from shellui_django.admin_sso import admin_sso_from_env

INSTALLED_APPS = [
    'shellui_django.admin_sso',  # before django.contrib.admin, for the sign-in template
    'django.contrib.admin',
    # ...
]
SHELLUI_ADMIN_SSO = admin_sso_from_env(debug=DEBUG)
```

```python
# urls.py: replaces path('admin/', admin.site.urls)
from shellui_django.admin_sso.urls import admin_urlpatterns

urlpatterns += admin_urlpatterns(admin.site)
```

`admin_urlpatterns` puts `admin/sso/` in front of `admin/`, so the admin catch-all does not hide it.

Run `migrate` to create the `shellui_admin_sso_adminssolink` table. A service with its own `admin/login.html` includes `shellui_admin_sso/connect.html` itself, with `{% load shellui_admin_sso %}{% shellui_admin_sso_url next as sso_url %}`.

## Environment

| Variable | Default | Purpose |
| --- | --- | --- |
| `ADMIN_SSO_CLIENT_ID` | empty | Client ID registered on identity. Empty turns the feature off |
| `ADMIN_SSO_CLIENT_SECRET` | empty | Its secret. Required with a client ID |
| `ADMIN_SSO_ISSUER` | `https://id.shellui.com` | Identity issuer. `https` only, `http` when `DEBUG=true` |
| `ADMIN_SSO_JWKS` | empty | Pinned JWKS JSON. Empty fetches `{issuer}/.well-known/jwks.json` |
| `ADMIN_SSO_REDIRECT_URI` | built from the request | The callback URL registered on identity, for example `https://saas.example.com/admin/sso/callback/`. Set it in production, so the callback does not depend on the `Host` header or proxy settings |

## Register the client on identity

Each service is its own client in identity's `OIDC_CLIENTS`, so a token for one admin is refused by another. Mark it with `"shellui_staff_admin": true`:

```json
{
  "client_id": "saas-admin",
  "client_secret": "replace-me",
  "redirect_uris": ["https://saas.example.com/admin/sso/callback/"],
  "shellui_staff_admin": true
}
```

See identity's [instance roles](https://github.com/shellui/identity-service/blob/main/docs/instance-roles.md) for the identity side.

## Passkeys

The second factor is checked against `SECOND_FACTOR_AMR` in `shellui_django.admin_sso.conf`, `{'otp'}` today. Passkey sign-in on identity adds its own `amr` value there.
