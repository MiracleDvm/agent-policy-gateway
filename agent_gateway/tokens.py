"""Jetons d'agent : courte durée, liés à une identité, limités à des scopes.

Les jetons sont des JWT signés (HS256). La passerelle vérifie la signature
avant toute évaluation de politique ; la politique vérifie ensuite le lien
entre le jeton et l'agent authentifié, l'expiration et les scopes.
"""

from __future__ import annotations

import secrets
import time
import uuid

import jwt


class InvalidToken(Exception):
    """Jeton illisible, mal signé ou falsifié."""


class TokenIssuer:
    def __init__(self, secret: str | None = None, default_ttl: int = 300):
        self._secret = secret or secrets.token_urlsafe(32)
        self.default_ttl = default_ttl
        self._revoked: set[str] = set()

    def issue(self, agent_id: str, scopes: list[str], tenant: str,
              ttl: int | None = None) -> str:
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
        """Vérifie la signature et la révocation. L'expiration est laissée à la
        politique, pour que le refus soit tracé avec son motif."""
        try:
            claims = jwt.decode(token, self._secret, algorithms=["HS256"],
                                options={"verify_exp": False})
        except jwt.PyJWTError as exc:
            raise InvalidToken(str(exc)) from exc
        if claims.get("jti") in self._revoked:
            raise InvalidToken("jeton révoqué")
        return claims

    def revoke(self, token: str) -> None:
        claims = jwt.decode(token, self._secret, algorithms=["HS256"],
                            options={"verify_exp": False})
        self._revoked.add(claims["jti"])
