from __future__ import annotations

import json
import sys
import types
from pathlib import Path

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app.access_policy import (
    AccessAction,
    ClientGrant,
    ClientRole,
    DELETE_DISABLED_REASON_CODE,
    evaluate_access,
)
from app.config import settings
from app.engine_bridge import engine_bridge
from app.main import app
from app.security import AuthenticatedPrincipal, SecurityVerifier, require_authenticated_principal

BACKEND_ROOT = Path(__file__).resolve().parent.parent
ENGINE_DIR = BACKEND_ROOT / "engine"
SCHEMA_PATH = ENGINE_DIR / "voice_dna.schema.json"
PROFILES_DIR = ENGINE_DIR / "profiles"

NOW = 1_800_000_000

MULTI_CLIENT_GRANTS = [
    # Same person (multi_uid) is EDITOR on cli_a, CLIENT on cli_b, TEAM_MEMBER on cli_c
    ClientGrant(
        grant_id="g_a",
        principal_uid="multi_uid",
        owner_uid="owner_1",
        client_id="cli_a",
        role=ClientRole.EDITOR,
        allowed_profile_ids=("prof_a1",),
    ),
    ClientGrant(
        grant_id="g_b",
        principal_uid="multi_uid",
        owner_uid="owner_1",
        client_id="cli_b",
        role=ClientRole.CLIENT,
    ),
    ClientGrant(
        grant_id="g_c",
        principal_uid="multi_uid",
        owner_uid="owner_1",
        client_id="cli_c",
        role=ClientRole.TEAM_MEMBER,
    ),
    # Revoked grant
    ClientGrant(
        grant_id="g_revoked",
        principal_uid="revoked_uid",
        owner_uid="owner_1",
        client_id="cli_a",
        role=ClientRole.EDITOR,
        revoked=True,
    ),
    # Expired grant
    ClientGrant(
        grant_id="g_expired",
        principal_uid="expired_uid",
        owner_uid="owner_1",
        client_id="cli_a",
        role=ClientRole.TEAM_MEMBER,
        expires_at_epoch=NOW - 1,
    ),
    # Inactive grant
    ClientGrant(
        grant_id="g_inactive",
        principal_uid="inactive_uid",
        owner_uid="owner_1",
        client_id="cli_a",
        role=ClientRole.CLIENT,
        active=False,
    ),
]


@pytest.mark.parametrize(
    "role",
    [ClientRole.OWNER, ClientRole.TEAM_MEMBER, ClientRole.EDITOR, ClientRole.CLIENT],
)
def test_delete_denied_for_every_role_and_owner_fallback(role: ClientRole):
    grant = ClientGrant(
        grant_id=f"g_{role.value}",
        principal_uid="actor_1",
        owner_uid="actor_1" if role == ClientRole.OWNER else "owner_1",
        client_id="cli_1",
        role=role,
    )
    decision = evaluate_access(
        principal_uid="actor_1",
        target_owner_uid=grant.owner_uid,
        client_id="cli_1",
        action=AccessAction.DELETE,
        grants=[grant],
        allow_direct_owner_fallback=True,
        now_epoch=NOW,
    )
    assert decision.allowed is False
    assert decision.can_delete is False
    assert decision.reason_code == DELETE_DISABLED_REASON_CODE


def test_same_person_different_roles_across_clients():
    # Editor on cli_a: can edit + run_pipeline + approve_editor, cannot approve_client or delete
    assert evaluate_access(
        principal_uid="multi_uid",
        target_owner_uid="owner_1",
        client_id="cli_a",
        action=AccessAction.EDIT,
        grants=MULTI_CLIENT_GRANTS,
        profile_id="prof_a1",
        now_epoch=NOW,
    ).allowed is True
    assert evaluate_access(
        principal_uid="multi_uid",
        target_owner_uid="owner_1",
        client_id="cli_a",
        action=AccessAction.APPROVE_CLIENT,
        grants=MULTI_CLIENT_GRANTS,
        profile_id="prof_a1",
        now_epoch=NOW,
    ).allowed is False
    # Profile outside grant scope denied
    assert evaluate_access(
        principal_uid="multi_uid",
        target_owner_uid="owner_1",
        client_id="cli_a",
        action=AccessAction.READ,
        grants=MULTI_CLIENT_GRANTS,
        profile_id="prof_other",
        now_epoch=NOW,
    ).reason_code == "PROFILE_NOT_IN_GRANT_SCOPE"

    # Client on cli_b: can read + approve_client, cannot edit or run_pipeline or delete
    assert evaluate_access(
        principal_uid="multi_uid",
        target_owner_uid="owner_1",
        client_id="cli_b",
        action=AccessAction.READ,
        grants=MULTI_CLIENT_GRANTS,
        now_epoch=NOW,
    ).allowed is True
    assert evaluate_access(
        principal_uid="multi_uid",
        target_owner_uid="owner_1",
        client_id="cli_b",
        action=AccessAction.APPROVE_CLIENT,
        grants=MULTI_CLIENT_GRANTS,
        now_epoch=NOW,
    ).allowed is True
    assert evaluate_access(
        principal_uid="multi_uid",
        target_owner_uid="owner_1",
        client_id="cli_b",
        action=AccessAction.EDIT,
        grants=MULTI_CLIENT_GRANTS,
        now_epoch=NOW,
    ).allowed is False

    # Team member on cli_c: can read + run_pipeline, cannot edit or approve_client or delete
    assert evaluate_access(
        principal_uid="multi_uid",
        target_owner_uid="owner_1",
        client_id="cli_c",
        action=AccessAction.RUN_PIPELINE,
        grants=MULTI_CLIENT_GRANTS,
        now_epoch=NOW,
    ).allowed is True
    assert evaluate_access(
        principal_uid="multi_uid",
        target_owner_uid="owner_1",
        client_id="cli_c",
        action=AccessAction.EDIT,
        grants=MULTI_CLIENT_GRANTS,
        now_epoch=NOW,
    ).allowed is False


def test_revoked_expired_inactive_and_missing_grants_denied():
    assert evaluate_access(
        principal_uid="revoked_uid",
        target_owner_uid="owner_1",
        client_id="cli_a",
        action=AccessAction.READ,
        grants=MULTI_CLIENT_GRANTS,
        now_epoch=NOW,
    ).reason_code == "GRANT_REVOKED"

    assert evaluate_access(
        principal_uid="expired_uid",
        target_owner_uid="owner_1",
        client_id="cli_a",
        action=AccessAction.READ,
        grants=MULTI_CLIENT_GRANTS,
        now_epoch=NOW,
    ).reason_code == "GRANT_EXPIRED"

    assert evaluate_access(
        principal_uid="inactive_uid",
        target_owner_uid="owner_1",
        client_id="cli_a",
        action=AccessAction.READ,
        grants=MULTI_CLIENT_GRANTS,
        now_epoch=NOW,
    ).reason_code == "GRANT_INACTIVE"

    assert evaluate_access(
        principal_uid="stranger_uid",
        target_owner_uid="owner_1",
        client_id="cli_a",
        action=AccessAction.READ,
        grants=MULTI_CLIENT_GRANTS,
        now_epoch=NOW,
    ).reason_code == "NO_CLIENT_GRANT"

    # Cross-client isolation: multi_uid has NO grant on cli_unlisted
    assert evaluate_access(
        principal_uid="multi_uid",
        target_owner_uid="owner_1",
        client_id="cli_unlisted",
        action=AccessAction.READ,
        grants=MULTI_CLIENT_GRANTS,
        now_epoch=NOW,
    ).reason_code == "NO_CLIENT_GRANT"


def test_verify_id_token_rejects_wrong_project_audience(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(settings, "require_firebase_auth", True)
    monkeypatch.setattr(settings, "firebase_project_id", "gen-lang-client-0391617156")

    fake_auth = types.SimpleNamespace(
        verify_id_token=lambda tok, check_revoked=True: {
            "uid": "alice_1",
            "aud": "wrong-project-id",
        }
    )
    fake_admin = types.SimpleNamespace(_apps=["default"], auth=fake_auth)
    monkeypatch.setitem(sys.modules, "firebase_admin", fake_admin)
    monkeypatch.setitem(sys.modules, "firebase_admin.auth", fake_auth)

    verifier = SecurityVerifier()
    with pytest.raises(HTTPException) as exc_info:
        verifier.verify_id_token("Bearer fake-token")
    assert exc_info.value.status_code == 401
    assert "audience" in str(exc_info.value.detail).lower()


@pytest.fixture
def api_client(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(settings, "voice_dna_schema_path", SCHEMA_PATH)
    monkeypatch.setattr(settings, "voice_dna_profiles_dir", PROFILES_DIR)
    monkeypatch.setattr(settings, "verify_firestore_ownership", False)
    monkeypatch.setattr(engine_bridge, "_module", None)

    app.dependency_overrides[require_authenticated_principal] = lambda: AuthenticatedPrincipal(
        uid="alice_1", app_check_verified=True
    )
    with TestClient(app) as tc:
        yield tc
    app.dependency_overrides.clear()


def test_canonical_dna_and_draft_and_channel_aliases_accepted(api_client: TestClient):
    cfo_dna = json.loads((PROFILES_DIR / "cfo_marcus_vance.dna.json").read_text(encoding="utf-8"))
    gold_draft = cfo_dna["few_shot_calibration"][0]["authentic_client_gold_version"]

    val_resp = api_client.post(
        "/api/v3/validate-profile",
        json={"userId": "alice_1", "clientId": "cli_cfo", "profileId": "custom_p1", "dna": cfo_dna},
    )
    assert val_resp.status_code == 200
    assert val_resp.json()["valid"] is True

    lint_resp = api_client.post(
        "/api/v3/lint-draft",
        json={
            "userId": "alice_1",
            "clientId": "cli_cfo",
            "profileId": "custom_p1",
            "dna": cfo_dna,
            "draft": gold_draft,
            "channel": "LINKEDIN_POST",
        },
    )
    assert lint_resp.status_code == 200
    assert lint_resp.json()["passed"] is True

    prep_resp = api_client.post(
        "/api/v3/preprocess-voice",
        json={
            "userId": "alice_1",
            "clientId": "cli_cfo",
            "profileId": "custom_p1",
            "dna": cfo_dna,
            "text": "Uh okay look at D S O slipping to net sixty.",
        },
    )
    assert prep_resp.status_code == 200
    assert prep_resp.json()["pipelineHalted"] is False


def test_whoami_and_delete_blocked_endpoint(api_client: TestClient):
    who = api_client.get("/api/v3/access/whoami")
    assert who.status_code == 200
    body = who.json()
    assert body["uid"] == "alice_1"
    assert body["canDelete"] is False
    assert body["deletionPolicy"] == DELETE_DISABLED_REASON_CODE

    deleted = api_client.delete("/api/v3/resources/project/proj_123")
    assert deleted.status_code == 403
    del_body = deleted.json()
    assert del_body["allowed"] is False
    assert del_body["code"] == DELETE_DISABLED_REASON_CODE


def test_legacy_analyse_enforces_scope_when_provided(api_client: TestClient):
    # Cross-user scope rejected
    cross = api_client.post(
        "/analyse",
        json={"text": "Direct sentences build trust.", "userId": "bob_2", "profileId": "p1"},
    )
    assert cross.status_code == 403

    # Partial scope (clientId without userId/profileId) rejected
    partial = api_client.post(
        "/analyse",
        json={"text": "Direct sentences build trust.", "clientId": "cli_other"},
    )
    assert partial.status_code == 403
