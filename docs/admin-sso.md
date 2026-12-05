# Admin sign-in with Shellui

`shellui_django.admin_sso` adds **Connect with Shellui** to the Django admin sign-in page. The button shows the official Shellui S mark next to the label. Staff sign in with their Shellui identity account, its password and its authenticator code. The username and password form stays below it for accounts made with `createsuperuser`.

It needs the `[mcp]` extra (PyJWT and cryptography).

## How it works

1. `/admin/login/` shows **Connect with Shellui** first, with the official S mark on the left of the button. The password form is folded under **Sign in with a username and password**.
2. The button opens `/admin/sso/start/`, which sends the browser to `{issuer}/oauth/authorize` with the authorization code flow, S256 PKCE, a random `state` and `nonce`, and `prompt=login`. The verifier, state and nonce stay in the service session.
3. Identity asks for the email, password and authenticator code of a staff account. Accounts that are not staff, or have no authenticator, get no code.
4. `/admin/sso/callback/` checks `state`, redeems the code at `{issuer}/oauth/token` (or `{ADMIN_SSO_TOKEN_BASE_URL}/oauth/token`, see below) with the client secret and the PKCE verifier, and verifies the `id_token`:
   - RS256 signature against the issuer JWKS (`ADMIN_SSO_JWKS` when pinned, otherwise `{issuer}/.well-known/jwks.json`, fetched again once for a `kid` it does not hold yet);
   - `iss`, `aud` (the client ID), `exp`, and the `nonce` of this sign-in;
   - `auth_time` less than 10 minutes old and at most 60 s in the future;
   - when `aud` is a list, `azp` is the client ID, and a present `azp` is always the client ID;
   - `amr` contains `otp`;
   - `is_staff` or `is_superuser` is JSON `true`. Identity does not issue a token when both are false: the browser returns with `error=access_denied`, or the code exchange returns `invalid_grant`. Either one, on a flow this browser started, logs out the Shellui admin session in this browser. The local user stays active. A token that fails an earlier check changes nothing. If a token does arrive with both flags false, the linked user is turned off.
   Any other failed check sends the browser back to the sign-in page with a message. Nothing is created.
5. The local user is found by the identity issuer and subject (`AdminSsoLink`), never by email alone. A first sign-in creates a user with an unusable password, named after the email when that username is free, otherwise `shellui-<subject>`. An existing local account with the same email is left alone.
6. Every sign-in sets `is_staff` to true and copies `is_superuser` and `email` from the token. A user turned off on the service (`is_active` false) stays out.
7. The admin session lasts 8 hours. Set `ADMIN_SSO_SESSION_AGE` in Django settings (seconds) to change it. Password sign-ins keep `SESSION_COOKIE_AGE`.

An identity superuser is a superuser on every service that trusts this identity. Grant identity superuser only to people who should hold it everywhere. Staff who are not superusers get the model permissions granted on the service. Identity groups are not mapped.

## End a session

`revoke_admin_sso_access(issuer, subject)` from `shellui_django.admin_sso` sets `is_active`, `is_staff`, and `is_superuser` to false on the linked user and deletes the Django sessions recorded for that Shellui sign-in. A missing link returns false. Turning the row back on does not revive those sessions. The person signs in again.

That row stays inactive even if identity later makes the person staff again. The next Shellui sign-in does not turn it back on (`_link_user` keeps a user with `is_active` false out). A local operator sets `is_active` to true to allow a new sign-in.

A started flow that returns `error=access_denied`, or a code exchange whose body is `{"error":"invalid_grant"}`, logs out only the Shellui admin session in that browser (`request.session['shellui_admin_sso']`). It does not turn the user off. A wrong `state` does not log anyone out.

### Back-channel logout

`POST /admin/sso/backchannel/` accepts an OIDC logout token. Register it as `backchannel_logout_uri` when you want identity sign-out to end admin sessions. Identity's current logout, from `POST /api/v1/logout`, sends an empty event object. That token deletes the stored admin sessions and leaves `is_active`, `is_staff`, and `is_superuser` unchanged. Any other `reason` does the same, except `staff_revoked`, which also turns the user off. Identity does not send `staff_revoked` yet. Add it when an operator removes staff or disables the account.

The body is `application/x-www-form-urlencoded` with one field, `logout_token`. The token is an RS256 JWT. `kid` is a key in the same JWKS as the admin `id_token`. `iss` is exactly `ADMIN_SSO_ISSUER`. `aud` is this service's admin client id, as a string. `sub` is the identity user id string stored on `AdminSsoLink`. `iat` and `exp` are integers, and `exp - iat` is at most 120 seconds (identity uses about 60). `jti` is unique. There is no `nonce`. `sid` may be present and is ignored. Success is HTTP 200 with an empty body, including when the subject is unknown. A bad token is HTTP 400 `{"error":"invalid_token"}`. A missing or oversized token is HTTP 400 `{"error":"invalid_request"}`. A repeated `jti` is `invalid_token`.

Each Shellui admin sign-in stores its Django session key. If another user was already signed in, the new key is saved before it is stored, and the previous user's row for that browser is removed. Both logout paths delete those keys through the configured session engine, so the db, cached_db, and cache backends all drop the session. The key list itself is a database table. A password sign-in is not in the list, and neither is a Shellui session from before this table existed. Turning `is_active` back on does not restore a deleted session.

```json
{
  "iss": "https://id.shellui.com",
  "sub": "42",
  "aud": "saas-admin",
  "iat": 1710000000,
  "exp": 1710000060,
  "jti": "unique-id",
  "events": {
    "http://schemas.openid.net/event/backchannel-logout": {
      "reason": "staff_revoked"
    }
  }
}
```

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

Run `migrate` to create `shellui_admin_sso_adminssolink` and `shellui_admin_sso_adminssosession`. A service with its own `admin/login.html` includes `shellui_admin_sso/connect.html` itself, with `{% load shellui_admin_sso %}{% shellui_admin_sso_url next as sso_url %}`.

## Environment

| Variable | Default | Purpose |
| --- | --- | --- |
| `ADMIN_SSO_CLIENT_ID` | empty | Client ID registered on identity. Empty turns the feature off |
| `ADMIN_SSO_CLIENT_SECRET` | empty | Its secret. Required with a client ID |
| `ADMIN_SSO_ISSUER` | `https://id.shellui.com` | Identity issuer. `https` only, `http` when `DEBUG=true` |
| `ADMIN_SSO_JWKS` | empty | Pinned JWKS JSON. Empty fetches `{issuer}/.well-known/jwks.json` |
| `ADMIN_SSO_TOKEN_BASE_URL` | empty. Uses the issuer | Base URL for the code exchange only: the service posts to `{value}/oauth/token`. Use it when the public issuer URL cannot be reached from the service, for example `http://identity:8000` on the same host. `http` is allowed here. The authorize redirect and the `iss` check still use `ADMIN_SSO_ISSUER`. The internal host must be one the identity accepts |
| `ADMIN_SSO_REDIRECT_URI` | built from the request | The callback URL registered on identity, for example `https://saas.example.com/admin/sso/callback/`. Set it in production, so the callback does not depend on the `Host` header or proxy settings |

## Register the client on identity

Each service is its own client in identity's `OIDC_CLIENTS`, so a token for one admin is refused by another. Mark it with `"shellui_staff_admin": true`:

```json
{
  "client_id": "saas-admin",
  "client_secret": "replace-me",
  "redirect_uris": ["https://saas.example.com/admin/sso/callback/"],
  "backchannel_logout_uri": "https://saas.example.com/admin/sso/backchannel/",
  "shellui_staff_admin": true
}
```

See identity's [instance roles](https://github.com/shellui/identity-service/blob/main/docs/instance-roles.md) for the identity side.

## Passkeys

The second factor is checked against `SECOND_FACTOR_AMR` in `shellui_django.admin_sso.conf`, `{'otp'}` today. Passkey sign-in on identity adds its own `amr` value there.
