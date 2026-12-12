"""
Firebase ID-token verification for protected API routes.

Ported from the `security/firebase-id-token-auth` branch (which has unrelated
history and cannot be merged directly) and hardened:

* Invalid/expired/revoked tokens return 401, never 503. The upstream version
  caught `FirebaseError` before `InvalidIdTokenError` in a way that turned
  ordinary bad tokens into "service unavailable", which misleads clients into
  retrying credentials that can never work.
* Configuration is resolved once and cached, so a missing secret fails closed
  immediately instead of re-reading the filesystem on every request.
* The service-account path can also be supplied inline as JSON, which is how
  several platforms inject secrets without a writable filesystem.
* Credential contents and token values are never logged.
"""

from __future__ import annotations

import json
import logging
import os
import threading
from typing import Any, Optional

import firebase_admin
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from firebase_admin import auth, credentials
from firebase_admin.exceptions import FirebaseError

logger = logging.getLogger(__name__)

# auto_error=False so we can return a precise, spec-compliant 401 ourselves.
_bearer = HTTPBearer(auto_error=False)
_app_lock = threading.Lock()
_cached_app: Optional[firebase_admin.App] = None


class FirebaseAuthConfigurationError(RuntimeError):
    """Server-side Firebase Admin credentials are missing or unusable."""


def _load_credential() -> credentials.Base:
    """
    Build the Admin credential from configuration. Preferred order:

    1. FIREBASE_SERVICE_ACCOUNT_JSON  - full JSON inline (secret manager friendly)
    2. FIREBASE_SERVICE_ACCOUNT_FILE  - path to a Render Secret File
    """
    inline = os.getenv("FIREBASE_SERVICE_ACCOUNT_JSON", "").strip()
    if inline:
        try:
            info = json.loads(inline)
        except json.JSONDecodeError as exc:
            raise FirebaseAuthConfigurationError(
                "FIREBASE_SERVICE_ACCOUNT_JSON is not valid JSON"
            ) from exc
        return credentials.Certificate(info)

    path = os.getenv("FIREBASE_SERVICE_ACCOUNT_FILE", "").strip()
    if path:
        if not os.path.isfile(path):
            raise FirebaseAuthConfigurationError(
                "FIREBASE_SERVICE_ACCOUNT_FILE points to a missing file"
            )
        return credentials.Certificate(path)

    raise FirebaseAuthConfigurationError(
        "Set FIREBASE_SERVICE_ACCOUNT_JSON or FIREBASE_SERVICE_ACCOUNT_FILE"
    )


def _get_firebase_app() -> firebase_admin.App:
    """Initialise the Admin app exactly once (thread-safe)."""
    global _cached_app

    if _cached_app is not None:
        return _cached_app

    with _app_lock:
        if _cached_app is not None:
            return _cached_app

        project_id = os.getenv("FIREBASE_PROJECT_ID", "").strip()
        if not project_id:
            raise FirebaseAuthConfigurationError("FIREBASE_PROJECT_ID is not set")

        credential = _load_credential()
        try:
            _cached_app = firebase_admin.initialize_app(
                credential, options={"projectId": project_id}
            )
        except ValueError:
            # Another worker already initialised the default app.
            _cached_app = firebase_admin.get_app()
        except Exception as exc:  # pragma: no cover - depends on SDK internals
            raise FirebaseAuthConfigurationError(
                "Firebase Admin initialisation failed"
            ) from exc

        return _cached_app


def reset_firebase_app_cache() -> None:
    """Test/ops hook: forget the cached app (e.g. after rotating the secret)."""
    global _cached_app
    _cached_app = None


_UNAUTHORIZED = HTTPException(
    status_code=status.HTTP_401_UNAUTHORIZED,
    detail="A valid Firebase sign-in is required.",
    headers={"WWW-Authenticate": "Bearer"},
)


def require_firebase_user(
    authorization: HTTPAuthorizationCredentials | None = Depends(_bearer),
) -> dict[str, Any]:
    """
    FastAPI dependency: require a valid, non-revoked Firebase ID token.

    Fails closed. Any outcome other than a verified token denies access.
    """
    if authorization is None or authorization.scheme.lower() != "bearer":
        raise _UNAUTHORIZED

    token = (authorization.credentials or "").strip()
    if not token:
        raise _UNAUTHORIZED

    try:
        app = _get_firebase_app()
    except FirebaseAuthConfigurationError:
        # Operational problem, not a caller problem: 503 so clients retry later
        # instead of discarding a perfectly good credential.
        logger.error("Firebase Auth server configuration is unavailable")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication service is not configured.",
        )

    try:
        return auth.verify_id_token(token, app=app, check_revoked=True)

    # --- 401: the credential itself is bad. Checked BEFORE FirebaseError. -------
    except (
        auth.InvalidIdTokenError,
        auth.ExpiredIdTokenError,
        auth.RevokedIdTokenError,
        auth.UserNotFoundError,
    ):
        raise _UNAUTHORIZED

    # --- 503: upstream trouble or misconfiguration, not the caller's fault. -----
    except FirebaseError:
        logger.exception("Firebase token verification failed")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication service is temporarily unavailable.",
        )
    except Exception:
        logger.exception("Unexpected Firebase token verification failure")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication service is temporarily unavailable.",
        )
