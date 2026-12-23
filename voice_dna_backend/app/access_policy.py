from __future__ import annotations

import time
from dataclasses import dataclass
from enum import Enum
from typing import Iterable


class ClientRole(str, Enum):
    """Per-client authorization roles. Never treated as global user labels."""

    OWNER = "owner"
    TEAM_MEMBER = "team_member"
    EDITOR = "editor"
    CLIENT = "client"


class AccessAction(str, Enum):
    READ = "read"
    CREATE = "create"
    EDIT = "edit"
    RUN_PIPELINE = "run_pipeline"
    APPROVE_EDITOR = "approve_editor"
    APPROVE_CLIENT = "approve_client"
    APPROVE_COMPLIANCE = "approve_compliance"
    DELETE = "delete"


ROLE_ALLOWED_ACTIONS: dict[ClientRole, frozenset[AccessAction]] = {
    ClientRole.OWNER: frozenset(
        {
            AccessAction.READ,
            AccessAction.CREATE,
            AccessAction.EDIT,
            AccessAction.RUN_PIPELINE,
            AccessAction.APPROVE_EDITOR,
            AccessAction.APPROVE_COMPLIANCE,
        }
    ),
    ClientRole.TEAM_MEMBER: frozenset(
        {
            AccessAction.READ,
            AccessAction.RUN_PIPELINE,
        }
    ),
    ClientRole.EDITOR: frozenset(
        {
            AccessAction.READ,
            AccessAction.EDIT,
            AccessAction.RUN_PIPELINE,
            AccessAction.APPROVE_EDITOR,
        }
    ),
    ClientRole.CLIENT: frozenset(
        {
            AccessAction.READ,
            AccessAction.APPROVE_CLIENT,
        }
    ),
}

DELETE_DISABLED_REASON_CODE = "DELETE_DISABLED_PENDING_CONFIRMED_WORKFLOW"
DELETE_DISABLED_MESSAGE = (
    "Deletion is denied for all roles until the verified client-only confirmation workflow is enabled."
)


@dataclass(frozen=True)
class ClientGrant:
    """Server-managed grant binding one principal UID to one client context."""

    grant_id: str
    principal_uid: str
    owner_uid: str
    client_id: str
    role: ClientRole
    active: bool = True
    revoked: bool = False
    expires_at_epoch: int | None = None
    allowed_profile_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class AccessDecision:
    allowed: bool
    reason_code: str
    message: str
    effective_role: ClientRole | None = None
    can_delete: bool = False


def parse_client_role(raw: str | None) -> ClientRole | None:
    if not raw:
        return None
    normalized = raw.strip().lower()
    for role in ClientRole:
        if role.value == normalized:
            return role
    return None


def _is_grant_currently_valid(grant: ClientGrant, now_epoch: int) -> tuple[bool, str]:
    if not grant.active:
        return False, "GRANT_INACTIVE"
    if grant.revoked:
        return False, "GRANT_REVOKED"
    if grant.expires_at_epoch is not None and grant.expires_at_epoch <= now_epoch:
        return False, "GRANT_EXPIRED"
    return True, "OK"


def evaluate_access(
    *,
    principal_uid: str,
    target_owner_uid: str,
    client_id: str,
    action: AccessAction,
    grants: Iterable[ClientGrant] = (),
    profile_id: str = "",
    allow_direct_owner_fallback: bool = False,
    now_epoch: int | None = None,
) -> AccessDecision:
    """
    Pure, fail-closed per-client access policy evaluator.

    Invariants:
    - DELETE is unconditionally denied for ALL roles until an end-to-end
      confirmed deletion workflow with replay/revocation protection is deployed.
    - A single user can hold different roles in different client contexts.
    - No client-supplied role label is ever trusted; only server-managed grants apply.
    """
    if not principal_uid or not principal_uid.strip():
        return AccessDecision(
            allowed=False,
            reason_code="UNAUTHENTICATED",
            message="Authenticated user identity is required.",
        )

    if action == AccessAction.DELETE:
        return AccessDecision(
            allowed=False,
            reason_code=DELETE_DISABLED_REASON_CODE,
            message=DELETE_DISABLED_MESSAGE,
            can_delete=False,
        )

    if not target_owner_uid or not target_owner_uid.strip():
        return AccessDecision(
            allowed=False,
            reason_code="MISSING_WORKSPACE_SCOPE",
            message="Target workspace scope is required.",
        )

    now = int(time.time()) if now_epoch is None else int(now_epoch)

    matching_grants = [
        g
        for g in grants
        if g.principal_uid == principal_uid
        and g.owner_uid == target_owner_uid
        and g.client_id == client_id
    ]

    if matching_grants:
        # Evaluate the strongest valid grant for this exact client context.
        last_invalid_code = "GRANT_NOT_ACTIVE"
        denied_for_action_role: ClientRole | None = None
        denied_for_profile = False

        for grant in matching_grants:
            valid, invalid_code = _is_grant_currently_valid(grant, now)
            if not valid:
                last_invalid_code = invalid_code
                continue

            if grant.allowed_profile_ids and profile_id and profile_id not in grant.allowed_profile_ids:
                denied_for_profile = True
                continue

            allowed_actions = ROLE_ALLOWED_ACTIONS.get(grant.role, frozenset())
            if action in allowed_actions:
                return AccessDecision(
                    allowed=True,
                    reason_code="GRANT_ALLOWED",
                    message="Authorized by server-managed client grant.",
                    effective_role=grant.role,
                    can_delete=False,
                )
            denied_for_action_role = grant.role

        if denied_for_profile:
            return AccessDecision(
                allowed=False,
                reason_code="PROFILE_NOT_IN_GRANT_SCOPE",
                message="Requested voice profile is outside the authorized grant scope.",
            )
        if denied_for_action_role is not None:
            return AccessDecision(
                allowed=False,
                reason_code="ACTION_NOT_PERMITTED_FOR_ROLE",
                message=(
                    f"Action '{action.value}' is not permitted for role "
                    f"'{denied_for_action_role.value}' in this client context."
                ),
                effective_role=denied_for_action_role,
                can_delete=False,
            )
        return AccessDecision(
            allowed=False,
            reason_code=last_invalid_code,
            message="Client access grant is inactive, revoked, or expired.",
        )

    # Backwards-compatible single-owner workspace mode strictly when the caller owns the exact workspace.
    if allow_direct_owner_fallback and principal_uid == target_owner_uid:
        if action in ROLE_ALLOWED_ACTIONS[ClientRole.OWNER]:
            return AccessDecision(
                allowed=True,
                reason_code="WORKSPACE_OWNER_ALLOWED",
                message="Authorized as workspace owner.",
                effective_role=ClientRole.OWNER,
                can_delete=False,
            )
        return AccessDecision(
            allowed=False,
            reason_code="ACTION_NOT_PERMITTED_FOR_OWNER",
            message=f"Action '{action.value}' is not permitted for workspace owner.",
            effective_role=ClientRole.OWNER,
            can_delete=False,
        )

    return AccessDecision(
        allowed=False,
        reason_code="NO_CLIENT_GRANT",
        message="No active grant authorizes access to this client workspace.",
    )
