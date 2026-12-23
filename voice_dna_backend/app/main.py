from __future__ import annotations

import logging
import time
import uuid

from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.responses import JSONResponse

from app.access_policy import DELETE_DISABLED_MESSAGE, DELETE_DISABLED_REASON_CODE
from app.config import settings
from app.engine_bridge import VoiceDnaEngineUnavailableError, engine_bridge
from app.schemas import (
    AnalyzeCorpusRequest,
    AnalyzeCorpusResponse,
    AttributeDraftRequest,
    AttributeDraftResponse,
    CompilePromptRequest,
    CompilePromptResponse,
    DeleteBlockedResponse,
    GrantSummaryResponse,
    HealthResponse,
    LegacyAnalyseRequest,
    LintDraftRequest,
    LintDraftResponse,
    PreprocessVoiceRequest,
    PreprocessVoiceResponse,
    SanitizeRequest,
    SanitizeResponse,
    ScrubCorefRequest,
    ScrubCorefResponse,
    ScrubPiiRequest,
    ScrubPiiResponse,
    ValidateProfileRequest,
    ValidateProfileResponse,
    VerifyChainRequest,
    VerifyChainResponse,
    WhoAmIResponse,
)
from app.security import (
    AuthenticatedPrincipal,
    SAFE_ID_RE,
    load_server_side_schema,
    require_authenticated_principal,
    resolve_dna_payload,
    security_verifier,
)

logging.basicConfig(level=settings.log_level, format="%(asctime)s %(levelname)s %(name)s %(message)s")
logger = logging.getLogger("voximile.api.v3")

app = FastAPI(
    title="Voximile Voice DNA Engine API",
    version=settings.engine_version,
    docs_url=None if settings.app_env == "production" else "/docs",
    redoc_url=None,
)


@app.middleware("http")
async def privacy_safe_request_logging(request: Request, call_next):
    """Logs request metadata only — NEVER logs request bodies, samples, PII, transcripts, or drafts."""
    request_id = str(uuid.uuid4())[:8]
    start = time.monotonic()
    response = await call_next(request)
    elapsed_ms = int((time.monotonic() - start) * 1000)
    logger.info(
        "req_id=%s method=%s path=%s status=%s duration_ms=%d",
        request_id,
        request.method,
        request.url.path,
        response.status_code,
        elapsed_ms,
    )
    response.headers["X-Request-Id"] = request_id
    return response


def _handle_engine_error(exc: Exception) -> HTTPException:
    if isinstance(exc, HTTPException):
        return exc
    if isinstance(exc, VoiceDnaEngineUnavailableError):
        return HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc))
    return HTTPException(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        detail="Voice DNA Engine v3 processing failed.",
    )


@app.get("/api/v3/health", response_model=HealthResponse)
async def health() -> HealthResponse:
    engine_loaded = engine_bridge.is_engine_loaded()
    schema_loaded = settings.voice_dna_schema_path.is_file()
    profiles_dir = settings.voice_dna_profiles_dir
    profiles_count = len(list(profiles_dir.glob("*.dna.json"))) if profiles_dir.is_dir() else 0
    return HealthResponse(
        status="ok" if (engine_loaded and schema_loaded) else "degraded",
        engineVersion=settings.engine_version,
        engineLoaded=engine_loaded,
        schemaLoaded=schema_loaded,
        profilesAvailable=profiles_count,
        appCheckEnforced=settings.require_app_check,
    )


@app.post("/api/v3/validate-profile", response_model=ValidateProfileResponse)
async def validate_profile(
    req: ValidateProfileRequest,
    principal: AuthenticatedPrincipal = Depends(require_authenticated_principal),
) -> ValidateProfileResponse:
    security_verifier.authorize_scope(principal, req.user_id, req.client_id, req.profile_id)
    try:
        dna_payload = resolve_dna_payload(req.profile_id, req.dna_payload, required=True)
        assert dna_payload is not None
        schema = load_server_side_schema()
        return engine_bridge.validate_profile(req.profile_id, dna_payload, schema)
    except Exception as exc:
        raise _handle_engine_error(exc)


@app.post("/api/v3/sanitize", response_model=SanitizeResponse)
async def sanitize_text(
    req: SanitizeRequest,
    principal: AuthenticatedPrincipal = Depends(require_authenticated_principal),
) -> SanitizeResponse:
    security_verifier.authorize_scope(principal, req.user_id, req.client_id, req.profile_id)
    try:
        dna_payload = resolve_dna_payload(req.profile_id, req.dna_payload, required=False)
        return engine_bridge.sanitize(req, dna_payload)
    except Exception as exc:
        raise _handle_engine_error(exc)


@app.post("/api/v3/scrub-pii", response_model=ScrubPiiResponse)
async def scrub_pii(
    req: ScrubPiiRequest,
    principal: AuthenticatedPrincipal = Depends(require_authenticated_principal),
) -> ScrubPiiResponse:
    security_verifier.authorize_scope(principal, req.user_id, req.client_id, req.profile_id)
    try:
        dna_payload = resolve_dna_payload(req.profile_id, req.dna_payload, required=True)
        assert dna_payload is not None
        return engine_bridge.scrub_pii(req, dna_payload)
    except Exception as exc:
        raise _handle_engine_error(exc)


@app.post("/api/v3/scrub-coref", response_model=ScrubCorefResponse)
async def scrub_coref(
    req: ScrubCorefRequest,
    principal: AuthenticatedPrincipal = Depends(require_authenticated_principal),
) -> ScrubCorefResponse:
    security_verifier.authorize_scope(principal, req.user_id, req.client_id, req.profile_id)
    try:
        dna_payload = resolve_dna_payload(req.profile_id, req.dna_payload, required=True)
        assert dna_payload is not None
        return engine_bridge.scrub_coref(req, dna_payload)
    except Exception as exc:
        raise _handle_engine_error(exc)


@app.post("/api/v3/preprocess-voice", response_model=PreprocessVoiceResponse)
async def preprocess_voice(
    req: PreprocessVoiceRequest,
    principal: AuthenticatedPrincipal = Depends(require_authenticated_principal),
) -> PreprocessVoiceResponse:
    security_verifier.authorize_scope(principal, req.user_id, req.client_id, req.profile_id)
    try:
        dna_payload = resolve_dna_payload(req.profile_id, req.dna_payload, required=True)
        assert dna_payload is not None
        return await engine_bridge.preprocess_voice(req, dna_payload)
    except Exception as exc:
        raise _handle_engine_error(exc)


@app.post("/api/v3/analyze-corpus", response_model=AnalyzeCorpusResponse)
async def analyze_corpus(
    req: AnalyzeCorpusRequest,
    principal: AuthenticatedPrincipal = Depends(require_authenticated_principal),
) -> AnalyzeCorpusResponse:
    security_verifier.authorize_scope(principal, req.user_id, req.client_id, req.profile_id)
    try:
        dna_payload = resolve_dna_payload(req.profile_id, req.dna_payload, required=False)
        return engine_bridge.analyze_corpus(req, dna_payload)
    except Exception as exc:
        raise _handle_engine_error(exc)


@app.post("/api/v3/compile-prompt", response_model=CompilePromptResponse)
async def compile_prompt(
    req: CompilePromptRequest,
    principal: AuthenticatedPrincipal = Depends(require_authenticated_principal),
) -> CompilePromptResponse:
    security_verifier.authorize_scope(principal, req.user_id, req.client_id, req.profile_id)
    try:
        dna_payload = resolve_dna_payload(req.profile_id, req.dna_payload, required=True)
        assert dna_payload is not None
        schema = load_server_side_schema()
        return engine_bridge.compile_prompt(req, dna_payload, schema)
    except Exception as exc:
        raise _handle_engine_error(exc)


@app.post("/api/v3/lint-draft", response_model=LintDraftResponse)
async def lint_draft(
    req: LintDraftRequest,
    principal: AuthenticatedPrincipal = Depends(require_authenticated_principal),
) -> LintDraftResponse:
    security_verifier.authorize_scope(principal, req.user_id, req.client_id, req.profile_id)
    try:
        dna_payload = resolve_dna_payload(req.profile_id, req.dna_payload, required=True)
        assert dna_payload is not None
        return engine_bridge.lint_draft(req, dna_payload)
    except Exception as exc:
        raise _handle_engine_error(exc)


@app.post("/api/v3/attribute", response_model=AttributeDraftResponse)
async def attribute_draft(
    req: AttributeDraftRequest,
    principal: AuthenticatedPrincipal = Depends(require_authenticated_principal),
) -> AttributeDraftResponse:
    security_verifier.authorize_scope(principal, req.user_id, req.client_id, req.profile_id)
    try:
        dna_payload = resolve_dna_payload(req.profile_id, req.dna_payload, required=True)
        assert dna_payload is not None
        return engine_bridge.attribute_draft(req, dna_payload)
    except Exception as exc:
        raise _handle_engine_error(exc)


@app.post("/api/v3/verify-chain", response_model=VerifyChainResponse)
async def verify_chain(
    req: VerifyChainRequest,
    principal: AuthenticatedPrincipal = Depends(require_authenticated_principal),
) -> VerifyChainResponse:
    security_verifier.authorize_scope(principal, req.user_id, req.client_id, req.profile_id)
    try:
        dna_payload = resolve_dna_payload(req.profile_id, req.dna_payload, required=True)
        assert dna_payload is not None
        return engine_bridge.verify_chain(req, dna_payload)
    except Exception as exc:
        raise _handle_engine_error(exc)


@app.get("/api/v3/access/whoami", response_model=WhoAmIResponse)
async def access_whoami(
    principal: AuthenticatedPrincipal = Depends(require_authenticated_principal),
) -> WhoAmIResponse:
    grants = security_verifier.list_principal_grants(principal)
    return WhoAmIResponse(
        uid=principal.uid,
        appCheckVerified=principal.app_check_verified,
        grants=[
            GrantSummaryResponse(
                grantId=g.grant_id,
                ownerUid=g.owner_uid,
                clientId=g.client_id,
                role=g.role.value,  # type: ignore[arg-type]
                active=g.active,
                revoked=g.revoked,
                expiresAtEpoch=g.expires_at_epoch,
                allowedProfileIds=list(g.allowed_profile_ids),
            )
            for g in grants
        ],
        canDelete=False,
        deletionPolicy=DELETE_DISABLED_REASON_CODE,
    )


@app.delete("/api/v3/resources/{resource_type}/{resource_id}", response_model=DeleteBlockedResponse)
async def delete_resource_blocked(
    resource_type: str,
    resource_id: str,
    principal: AuthenticatedPrincipal = Depends(require_authenticated_principal),
) -> JSONResponse:
    safe_type = resource_type if SAFE_ID_RE.match(resource_type) else "unknown"
    safe_id = resource_id if SAFE_ID_RE.match(resource_id) else "unknown"
    payload = DeleteBlockedResponse(
        allowed=False,
        code=DELETE_DISABLED_REASON_CODE,
        detail=DELETE_DISABLED_MESSAGE,
        resourceType=safe_type,
        resourceId=safe_id,
    )
    return JSONResponse(status_code=status.HTTP_403_FORBIDDEN, content=payload.model_dump(by_alias=True))


@app.post("/analyse")
@app.post("/analyze")
async def legacy_analyse(
    req: LegacyAnalyseRequest,
    principal: AuthenticatedPrincipal = Depends(require_authenticated_principal),
):
    if req.user_id or req.profile_id or req.client_id:
        if not req.user_id or not req.profile_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Scoped /analyse requests must supply both userId and profileId.",
            )
        security_verifier.authorize_scope(principal, req.user_id, req.client_id, req.profile_id)
    try:
        import dataclasses
        mod = engine_bridge._load_module()
        wc_method = (
            req.word_count_method
            if req.word_count_method in ("WHITESPACE_SPLIT", "UNICODE_WORD_BOUNDARIES")
            else "UNICODE_WORD_BOUNDARIES"
        )
        tel = mod.StylometricAnalyzer.analyze(req.text, wc_method)
        metrics = dataclasses.asdict(tel)
        metrics["sentence_style"] = (
            f"Mean {tel.mean_sentence_words} words/sentence (burstiness CV {tel.burstiness_cv}, "
            f"short punch ratio {tel.short_punch_ratio_le_7w}, FK grade {tel.flesch_kincaid_grade})."
        )
        metrics["voice_summary"] = (
            f"Voice DNA Engine v3 analysis ({wc_method}): {tel.total_words} words, "
            f"{tel.total_sentences} sentences, FK grade {tel.flesch_kincaid_grade}."
        )
        return metrics
    except Exception as exc:
        raise _handle_engine_error(exc)
