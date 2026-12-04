"""decode_identity_rs256_jwt: required core claims and strict timestamp types."""

from __future__ import annotations

import time
import unittest
import uuid

import jwt

from shellui_django.mcp.identity_jwks import (
    IdentityJwksError,
    decode_identity_rs256_jwt,
    identity_access_subject,
)
from shellui_django.mcp.tests.rs256_helpers import generate_test_rsa_jwks

TEST_ISSUER = 'https://identity.example.com'
TEST_AUD = 'shellui-mcp-revocation'


class IdentityJwksDecodeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.jwks, cls.private_pem, cls.kid = generate_test_rsa_jwks()

    def _claims(self, *, with_jti: bool, string_times: bool = False) -> dict:
        now = int(time.time())
        iat_v: int | str = f'{now}' if string_times else now
        exp_v: int | str = f'{now + 30}' if string_times else now + 30
        c = {
            'iss': TEST_ISSUER,
            'aud': TEST_AUD,
            'sub': 'identity',
            'scope': 'mcp.revocation.list',
            'iat': iat_v,
            'exp': exp_v,
        }
        if with_jti:
            c['jti'] = uuid.uuid4().hex
        return c

    def test_jti_always_required(self):
        claims = self._claims(with_jti=False)
        token = jwt.encode(claims, self.private_pem, algorithm='RS256', headers={'kid': self.kid})
        token = token.decode('utf-8') if isinstance(token, bytes) else token
        with self.assertRaises(IdentityJwksError):
            decode_identity_rs256_jwt(
                token,
                audience=TEST_AUD,
                issuer=TEST_ISSUER,
                jwks=self.jwks,
            )

    def test_decodes_with_core_and_normalizes_string_timestamps(self):
        claims = self._claims(with_jti=True, string_times=True)
        token = jwt.encode(claims, self.private_pem, algorithm='RS256', headers={'kid': self.kid})
        token = token.decode('utf-8') if isinstance(token, bytes) else token
        out = decode_identity_rs256_jwt(
            token,
            audience=TEST_AUD,
            issuer=TEST_ISSUER,
            jwks=self.jwks,
        )
        self.assertIsInstance(out['iat'], int)
        self.assertIsInstance(out['exp'], int)
        self.assertIn('jti', out)

    def test_empty_require_claims_still_requires_core_including_jti(self):
        claims = self._claims(with_jti=True)
        del claims['iat']
        token = jwt.encode(claims, self.private_pem, algorithm='RS256', headers={'kid': self.kid})
        token = token.decode('utf-8') if isinstance(token, bytes) else token
        with self.assertRaises(IdentityJwksError):
            decode_identity_rs256_jwt(
                token,
                audience=TEST_AUD,
                issuer=TEST_ISSUER,
                jwks=self.jwks,
                require_claims=(),
            )

    def test_extra_require_claims_merged(self):
        claims = self._claims(with_jti=True)
        claims['extra_policy'] = 'x'
        token = jwt.encode(claims, self.private_pem, algorithm='RS256', headers={'kid': self.kid})
        token = token.decode('utf-8') if isinstance(token, bytes) else token
        out = decode_identity_rs256_jwt(
            token,
            audience=TEST_AUD,
            issuer=TEST_ISSUER,
            jwks=self.jwks,
            require_claims=('extra_policy',),
        )
        self.assertEqual(out.get('extra_policy'), 'x')

    def test_missing_extra_required_claim_fails_after_core_ok(self):
        claims = self._claims(with_jti=True)
        token = jwt.encode(claims, self.private_pem, algorithm='RS256', headers={'kid': self.kid})
        token = token.decode('utf-8') if isinstance(token, bytes) else token
        with self.assertRaises(IdentityJwksError):
            decode_identity_rs256_jwt(
                token,
                audience=TEST_AUD,
                issuer=TEST_ISSUER,
                jwks=self.jwks,
                require_claims=('extra_policy',),
            )

    def _encode(self, claims: dict) -> str:
        token = jwt.encode(claims, self.private_pem, algorithm='RS256', headers={'kid': self.kid})
        return token.decode('utf-8') if isinstance(token, bytes) else token

    def _user_access_claims(self, **overrides) -> dict:
        """Identity v0.16.4 user access token. ``None`` omits that claim."""
        now = int(time.time())
        claims = {
            'iss': TEST_ISSUER,
            'aud': TEST_AUD,
            'sub': 'user-1',
            'token_type': 'access',
            'iat': now,
            'exp': now + 600,
            'jti': uuid.uuid4().hex,
            'auth_time': now,
            'email': 'owner@example.com',
            'email_verified': True,
            'sid': 'sid-1',
            'app_metadata': {},
            'user_metadata': {'is_company_owner': True},
            'company_id': 7,
            'user_id': 'user-1',
        }
        claims.update(overrides)
        return {key: value for key, value in claims.items() if value is not None}

    def test_global_user_access_token_without_scope(self):
        claims = self._user_access_claims()
        self.assertNotIn('scope', claims)
        self.assertEqual(claims['token_type'], 'access')
        out = decode_identity_rs256_jwt(
            self._encode(claims),
            audience=TEST_AUD,
            issuer=TEST_ISSUER,
            jwks=self.jwks,
        )
        self.assertEqual(out['sub'], 'user-1')
        self.assertEqual(out['user_id'], 'user-1')
        self.assertEqual(identity_access_subject(out), 'user-1')
        self.assertNotIn('scope', out)

    def test_eu_user_access_token_uses_user_id_without_sub_or_scope(self):
        issuer = 'https://id.eu.example.com'
        claims = self._user_access_claims(iss=issuer, sub=None, user_id=42)
        self.assertNotIn('sub', claims)
        self.assertNotIn('scope', claims)
        self.assertEqual(claims['user_id'], 42)
        self.assertEqual(claims['token_type'], 'access')
        out = decode_identity_rs256_jwt(
            self._encode(claims),
            audience=TEST_AUD,
            issuer=issuer,
            jwks=self.jwks,
        )
        self.assertNotIn('sub', out)
        self.assertEqual(out['user_id'], 42)
        self.assertEqual(identity_access_subject(out), '42')
        self.assertNotIn('scope', out)

    def test_sub_and_user_id_mismatch_is_rejected(self):
        claims = self._user_access_claims(user_id='other-user')
        with self.assertRaises(IdentityJwksError):
            decode_identity_rs256_jwt(
                self._encode(claims),
                audience=TEST_AUD,
                issuer=TEST_ISSUER,
                jwks=self.jwks,
            )

    def test_missing_sub_and_user_id_is_rejected(self):
        claims = self._user_access_claims(sub=None, user_id=None)
        self.assertNotIn('sub', claims)
        self.assertNotIn('user_id', claims)
        with self.assertRaises(IdentityJwksError):
            decode_identity_rs256_jwt(
                self._encode(claims),
                audience=TEST_AUD,
                issuer=TEST_ISSUER,
                jwks=self.jwks,
            )

    def test_refresh_token_shape_is_rejected(self):
        claims = self._user_access_claims(sub=None, token_type='refresh', user_id='user-1')
        self.assertNotIn('sub', claims)
        self.assertNotIn('scope', claims)
        self.assertEqual(claims['token_type'], 'refresh')
        with self.assertRaises(IdentityJwksError):
            decode_identity_rs256_jwt(
                self._encode(claims),
                audience=TEST_AUD,
                issuer=TEST_ISSUER,
                jwks=self.jwks,
            )

    def test_token_type_case_type_and_null_are_rejected(self):
        for token_type in ('Access', ['access'], None):
            claims = self._user_access_claims()
            claims['token_type'] = token_type
            with self.subTest(token_type=token_type):
                with self.assertRaises(IdentityJwksError):
                    decode_identity_rs256_jwt(
                        self._encode(claims),
                        audience=TEST_AUD,
                        issuer=TEST_ISSUER,
                        jwks=self.jwks,
                    )

    def test_empty_or_null_nonce_is_rejected(self):
        for nonce in ('', None):
            claims = self._user_access_claims()
            claims['nonce'] = nonce
            with self.subTest(nonce=nonce):
                with self.assertRaises(IdentityJwksError):
                    decode_identity_rs256_jwt(
                        self._encode(claims),
                        audience=TEST_AUD,
                        issuer=TEST_ISSUER,
                        jwks=self.jwks,
                    )

    def test_id_token_shape_with_nonce_is_rejected(self):
        claims = self._user_access_claims(token_type=None, nonce='nonce-1')
        self.assertNotIn('token_type', claims)
        self.assertEqual(claims['nonce'], 'nonce-1')
        with self.assertRaises(IdentityJwksError):
            decode_identity_rs256_jwt(
                self._encode(claims),
                audience=TEST_AUD,
                issuer=TEST_ISSUER,
                jwks=self.jwks,
            )

    def test_blank_scope_is_rejected(self):
        claims = self._user_access_claims(scope='  ')
        with self.assertRaises(IdentityJwksError):
            decode_identity_rs256_jwt(
                self._encode(claims),
                audience=TEST_AUD,
                issuer=TEST_ISSUER,
                jwks=self.jwks,
            )
