# SPDX-FileCopyrightText: 2026 Vignon Miracle DOSSOU
# SPDX-License-Identifier: Apache-2.0
"""Agent tokens: short-lived, bound to one identity, limited to scopes.

Tokens are signed JWTs (HS256). The gateway checks the signature and the
revocation list before any policy evaluation. The policy then checks that the
token belongs to the authenticated agent, that it has not expired, and that it
carries the scope the tool requires.
"""

from __future__ import annotations

import secrets
import time
import uuid

import jwt


class InvalidToken(Exception):
    """The token cannot be decoded, has a bad signature, or was revoked."""


class TokenIssuer:
    """Issues, verifies and revokes agent tokens."""

    def __init__(self, secret: str | None = None, default_ttl: int = 300):
        self._secret = secret or secrets.token_urlsafe(32)
        self.default_ttl = default_ttl
        self._revoked: set[str] = set()

    def issue(self, agent_id: str, scopes: list[str], tenant: str, ttl: int | None = None) -> str:
        """Return a signed token for ``agent_id``, valid for ``ttl`` seconds."""
        now = int(time.time())
        claims = {
            "sub": agent_id,
            "scopes": sorted(scopes),
            "tenant": tenant,
            "iat": now,
            "exp": now + (ttl if ttl is not None else self.default_ttl),
            "jti": uuid.uuid4().hex,
        }
        return jwt.encode(claims, self._secret, algorithm="HS256")

    def verify(self, token: str) -> dict:
        """Check the signature and the revocation list, and return the claims.

        Expiry is deliberately left to the policy, so that a denial caused by
        an expired token is logged with its reason.
        """
        try:
            claims = jwt.decode(
                token, self._secret, algorithms=["HS256"], options={"verify_exp": False}
            )
        except jwt.PyJWTError as exc:
            raise InvalidToken(str(exc)) from exc
        if claims.get("jti") in self._revoked:
            raise InvalidToken("token revoked")
        return claims

    def revoke(self, token: str) -> None:
        """Revoke a token before it expires."""
        claims = jwt.decode(
            token, self._secret, algorithms=["HS256"], options={"verify_exp": False}
        )
        self._revoked.add(claims["jti"])
