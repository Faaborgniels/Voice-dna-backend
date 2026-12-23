from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fastapi import Header, HTTPException, status

from app.access_policy import (
    AccessAction,
    ClientGrant,
    DELETE_DISABLED_MESSAGE,
    DELETE_DISABLED_REASON_CODE,
    evaluate_access,
    parse_client_role,
)
from app.config import settings

# Privacy-safe structured logger: NEVER log raw writing samples, PII, transcripts, or drafts.
logger = logging.getLogger("voximile.voice_dna_v3")
SAFE_ID_RE = re.compile(r"^[a-zA-Z0-9_\-]{1,128}$")

_firebase_initialized = False


@dataclass(frozen=True)
class AuthenticatedPrincipal:
    uid: str
    app_check_verified: bool


def init_firebase_admin() -> None:
    global _firebase_initialized
    if _firebase_initialized:
        return
    try:
        import firebase_admin
        if not firebase_admin._apps:
            firebase_admin.initialize_app(options={"projectId": settings.firebase_project_id})
        _firebase_initialized = True
    except Exception as exc:
        logger.warning("Firebase Admin SDK initialization deferred or unavailable: %s", type(exc).__name__)


def _parse_grant_doc(grant_id: str, data: dict[str, Any]) -> ClientGrant | None:
    role = parse_client_role(data.get("role"))
    principal_uid = str(data.get("principalUid") or "").strip()
    owner_uid = str(data.get("ownerUid") or "").strip()
    client_id = str(data.get("clientId") or "").strip()
    if not role or not principal_uid or not owner_uid or not client_id:
        return None
    raw_expires = data.get("expiresAtEpoch")
    expires_at: int | None = None
    if isinstance(raw_expires, (int, float)):
        expires_at = int(raw_expires)
    raw_profiles = data.get("allowedProfileIds") or []
    allowed_profiles = tuple(str(p) for p in raw_profiles if isinstance(p, str) and p.strip())
    return ClientGrant(
        grant_id=grant_id,
        principal_uid=principal_uid,
        owner_uid=owner_uid,
        client_id=client_id,
        role=role,
        active=bool(data.get("active", True)),
        revoked=bool(data.get("revoked", False)),
        expires_at_epoch=expires_at,
        allowed_profile_ids=allowed_profiles,
    )


class SecurityVerifier:
    """Verifies Firebase ID tokens, App Check tokens, per-client grants, and Firestore ownership."""

    def verify_id_token(self, authorization: str | None) -> str:
        if not settings.require_firebase_auth:
            return "dev_local_user"
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing or invalid Bearer token.",
            )
        token = authorization.removeprefix("Bearer ").strip()
        if not token:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Empty Firebase ID token.",
            )
        try:
            init_firebase_admin()
            from firebase_admin import auth as fb_auth

            decoded = fb_auth.verify_id_token(token, check_revoked=True)
            aud = decoded.get("aud")
            if settings.firebase_project_id and aud and str(aud) != settings.firebase_project_id:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Firebase ID token audience does not match expected project.",
                )
            uid = decoded.get("uid")
            if not uid:
                raise ValueError("Missing uid claim")
            return str(uid)
        except HTTPException:
            raise
        except Exception:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired Firebase ID token.",
            )

    def verify_app_check(self, app_check_token: str | None) -> bool:
        if not settings.require_app_check:
            return False
        if not app_check_token:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing Firebase App Check token.",
            )
        try:
            init_firebase_admin()
            from firebase_admin import app_check as fb_app_check

            fb_app_check.verify_token(app_check_token)
            return True
        except HTTPException:
            raise
        except Exception:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid Firebase App Check token.",
            )

    def _load_grants_for_principal(self, db: Any, principal_uid: str) -> list[ClientGrant]:
        grants: list[ClientGrant] = []
        docs = db.collection("client_grants").where("principalUid", "==", principal_uid).stream()
        for doc in docs:
            parsed = _parse_grant_doc(doc.id, doc.to_dict() or {})
            if parsed is not None:
                grants.append(parsed)
        return grants

    def list_principal_grants(self, principal: AuthenticatedPrincipal) -> list[ClientGrant]:
        if not settings.verify_firestore_ownership:
            return []
        try:
            init_firebase_admin()
            from firebase_admin import firestore

            db = firestore.client(database_id=settings.firestore_database_id)
            return self._load_grants_for_principal(db, principal.uid)
        except Exception:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Unable to load server-managed client grants.",
            )

    def authorize_scope(
        self,
        principal: AuthenticatedPrincipal,
        user_id: str,
        client_id: str,
        profile_id: str,
        action: AccessAction = AccessAction.RUN_PIPELINE,
    ) -> None:
        if action == AccessAction.DELETE:
            self.authorize_delete(principal, user_id, client_id, profile_id)
            return

        if not settings.verify_firestore_ownership:
            decision = evaluate_access(
                principal_uid=principal.uid,
                target_owner_uid=user_id,
                client_id=client_id,
                action=action,
                profile_id=profile_id,
                allow_direct_owner_fallback=settings.allow_direct_owner_fallback,
            )
            if not decision.allowed:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=decision.message,
                )
            return

        try:
            init_firebase_admin()
            from firebase_admin import firestore

            db = firestore.client(database_id=settings.firestore_database_id)
            grants = self._load_grants_for_principal(db, principal.uid)
            decision = evaluate_access(
                principal_uid=principal.uid,
                target_owner_uid=user_id,
                client_id=client_id,
                action=action,
                grants=grants,
                profile_id=profile_id,
                allow_direct_owner_fallback=settings.allow_direct_owner_fallback,
            )
            if not decision.allowed:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=decision.message,
                )

            profile_doc = (
                db.collection("users")
                .document(user_id)
                .collection("voice_profiles")
                .document(profile_id)
                .get()
            )
            if not profile_doc.exists:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Voice profile not found for target workspace.",
                )
            profile_data = profile_doc.to_dict() or {}
            if profile_data.get("userId") != user_id:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Voice profile ownership mismatch.",
                )
            if client_id and profile_data.get("clientId", "") != client_id:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Voice profile does not belong to requested clientId.",
                )
        except HTTPException:
            raise
        except Exception:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Unable to verify Firestore resource ownership.",
            )

    def authorize_delete(
        self,
        principal: AuthenticatedPrincipal,
        user_id: str = "",
        client_id: str = "",
        resource_id: str = "",
    ) -> None:
        # Unconditional deny-all delete gate until verified client-only confirmation workflow exists.
        logger.info(
            "delete_denied reason=%s resource_present=%s",
            DELETE_DISABLED_REASON_CODE,
            bool(resource_id),
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"{DELETE_DISABLED_REASON_CODE}: {DELETE_DISABLED_MESSAGE}",
        )


security_verifier = SecurityVerifier()


async def require_authenticated_principal(
    authorization: str | None = Header(default=None, alias="Authorization"),
    x_firebase_appcheck: str | None = Header(default=None, alias="X-Firebase-AppCheck"),
) -> AuthenticatedPrincipal:
    uid = security_verifier.verify_id_token(authorization)
    app_check_ok = security_verifier.verify_app_check(x_firebase_appcheck)
    return AuthenticatedPrincipal(uid=uid, app_check_verified=app_check_ok)


def load_server_side_dna_profile(profile_id: str) -> dict[str, Any]:
    """
    Loads a Voice DNA JSON file strictly from the server-side PROFILES_DIR.
    Matches either `<profile_id>.dna.json` or a `.dna.json` file whose
    `profile_metadata.client_id` equals `profile_id`.
    Rejects any path traversal or arbitrary filesystem paths.
    """
    if not SAFE_ID_RE.match(profile_id):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid profileId.")

    base_dir = settings.voice_dna_profiles_dir.resolve()
    candidate = (base_dir / f"{profile_id}.dna.json").resolve()
    if not candidate.is_relative_to(base_dir):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid profile path.")
    if candidate.is_file():
        try:
            return json.loads(candidate.read_text(encoding="utf-8"))
        except Exception:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Voice DNA profile JSON could not be parsed.",
            )

    if base_dir.is_dir():
        for path in sorted(base_dir.glob("*.dna.json")):
            resolved = path.resolve()
            if not resolved.is_relative_to(base_dir) or not resolved.is_file():
                continue
            try:
                data = json.loads(resolved.read_text(encoding="utf-8"))
            except Exception:
                continue
            meta = data.get("profile_metadata")
            if isinstance(meta, dict) and meta.get("client_id") == profile_id:
                return data

    raise HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail="Server-side Voice DNA profile asset not found.",
    )


def resolve_dna_payload(
    profile_id: str,
    explicit_payload: dict[str, Any] | None = None,
    required: bool = True,
) -> dict[str, Any] | None:
    """
    Resolves Voice DNA JSON for either bundled server-side profiles or user-authored
    Firestore profiles (when a schema-bound `dnaPayload` is passed by the caller).
    """
    if isinstance(explicit_payload, dict) and len(explicit_payload) > 0:
        return explicit_payload
    try:
        return load_server_side_dna_profile(profile_id)
    except HTTPException as exc:
        if not required and exc.status_code == status.HTTP_404_NOT_FOUND:
            return None
        raise


def load_server_side_schema() -> dict[str, Any]:
    schema_path = settings.voice_dna_schema_path.resolve()
    if not schema_path.is_file():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Voice DNA schema asset is not installed on server.",
        )
    return json.loads(schema_path.read_text(encoding="utf-8"))
