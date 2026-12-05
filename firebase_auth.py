"""Firebase Authentication dependency for protected API routes."""

import logging
import os
import threading
from typing import Any

import firebase_admin
from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from firebase_admin import auth, credentials
from firebase_admin.exceptions import FirebaseError

logger = logging.getLogger(__name__)
_bearer = HTTPBearer(auto_error=False)
_app_lock = threading.Lock()


class FirebaseAuthConfigurationError(RuntimeError):
    """Raised when the server-side Firebase Admin credentials are unavailable."""


def _get_firebase_app() -> firebase_admin.App:
    project_id = os.getenv("FIREBASE_PROJECT_ID", "").strip()
    credentials_file = os.getenv("FIREBASE_SERVICE_ACCOUNT_FILE", "").strip()

    if not project_id or not credentials_file:
        raise FirebaseAuthConfigurationError("Firebase Auth server configuration is missing")

    with _app_lock:
        try:
            return firebase_admin.get_app()
        except ValueError:
            pass

        try:
            service_account = credentials.Certificate(credentials_file)
            return firebase_admin.initialize_app(
                service_account,
                options={"projectId": project_id},
            )
        except Exception as exc:
            raise FirebaseAuthConfigurationError(
                "Firebase Admin initialization failed"
            ) from exc


def require_firebase_user(
    authorization: HTTPAuthorizationCredentials | None = Depends(_bearer),
) -> dict[str, Any]:
    """Require a valid, non-revoked Firebase ID token in the Bearer header."""
    if authorization is None or authorization.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=401,
            detail="A valid Firebase sign-in is required.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        app = _get_firebase_app()
        return auth.verify_id_token(
            authorization.credentials,
            app=app,
            check_revoked=True,
        )
    except FirebaseAuthConfigurationError:
        logger.error("Firebase Auth server configuration is unavailable")
        raise HTTPException(
            status_code=503,
            detail="Authentication service is not configured.",
        )
    except (auth.InvalidIdTokenError, auth.UserNotFoundError):
        raise HTTPException(
            status_code=401,
            detail="A valid Firebase sign-in is required.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    except FirebaseError:
        logger.exception("Firebase token verification failed")
        raise HTTPException(
            status_code=503,
            detail="Authentication service is temporarily unavailable.",
        )
    except Exception:
        # Fail closed: unexpected verification failures must never allow access.
        logger.exception("Unexpected Firebase token verification failure")
        raise HTTPException(
            status_code=503,
            detail="Authentication service is temporarily unavailable.",
        )
