from __future__ import annotations

import re
from typing import Any, Literal
from pydantic import AliasChoices, BaseModel, Field, field_validator

SAFE_ID_RE = re.compile(r"^[a-zA-Z0-9_\-]{1,128}$")
SAFE_OPT_ID_RE = re.compile(r"^[a-zA-Z0-9_\-]{0,128}$")


class ScopedRequest(BaseModel):
    user_id: str = Field(..., alias="userId", min_length=1, max_length=128)
    client_id: str = Field(default="", alias="clientId", max_length=128)
    profile_id: str = Field(..., alias="profileId", min_length=1, max_length=128)
    dna_payload: dict[str, Any] | None = Field(
        default=None,
        validation_alias=AliasChoices("dnaPayload", "dna"),
        serialization_alias="dnaPayload",
    )

    model_config = {"populate_by_name": True}

    @field_validator("user_id", "profile_id")
    @classmethod
    def validate_required_id(cls, value: str) -> str:
        if not SAFE_ID_RE.match(value):
            raise ValueError("Invalid identifier format")
        return value

    @field_validator("client_id")
    @classmethod
    def validate_optional_id(cls, value: str) -> str:
        if value and not SAFE_OPT_ID_RE.match(value):
            raise ValueError("Invalid clientId format")
        return value


class ValidateProfileRequest(ScopedRequest):
    pass


class LegacyAnalyseRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=50000)
    word_count_method: str = Field(default="UNICODE_WORD_BOUNDARIES", max_length=64)
    user_id: str | None = Field(default=None, alias="userId", max_length=128)
    client_id: str = Field(default="", alias="clientId", max_length=128)
    profile_id: str | None = Field(default=None, alias="profileId", max_length=128)

    model_config = {"populate_by_name": True}

    @field_validator("user_id", "profile_id")
    @classmethod
    def validate_optional_scoped_id(cls, value: str | None) -> str | None:
        if value is not None and value != "" and not SAFE_ID_RE.match(value):
            raise ValueError("Invalid identifier format")
        return value

    @field_validator("client_id")
    @classmethod
    def validate_optional_client_id(cls, value: str) -> str:
        if value and not SAFE_OPT_ID_RE.match(value):
            raise ValueError("Invalid clientId format")
        return value


class ValidateProfileResponse(BaseModel):
    valid: bool
    schema_version: str = Field(default="3.0.0", alias="schemaVersion")
    errors: list[str] = Field(default_factory=list)
    profile_id: str = Field(alias="profileId")

    model_config = {"populate_by_name": True}


class SanitizeRequest(ScopedRequest):
    text: str = Field(..., min_length=1, max_length=50000)


class SanitizeResponse(BaseModel):
    verdict: Literal["CLEAN", "SANITIZED", "QUARANTINED"]
    sanitized_text: str = Field(alias="sanitizedText")
    pipeline_halted: bool = Field(alias="pipelineHalted")
    findings: list[str] = Field(default_factory=list)

    model_config = {"populate_by_name": True}


class ScrubPiiRequest(ScopedRequest):
    text: str = Field(..., min_length=1, max_length=50000)


class ScrubPiiResponse(BaseModel):
    scrubbed_text: str = Field(alias="scrubbedText")
    redaction_count: int = Field(alias="redactionCount")
    entity_types: list[str] = Field(default_factory=list, alias="entityTypes")

    model_config = {"populate_by_name": True}


class ScrubCorefRequest(ScopedRequest):
    text: str = Field(..., min_length=1, max_length=50000)


class ScrubCorefResponse(BaseModel):
    scrubbed_text: str = Field(alias="scrubbedText")
    coreference_redactions: int = Field(alias="coreferenceRedactions")

    model_config = {"populate_by_name": True}


class PreprocessVoiceRequest(ScopedRequest):
    transcript: str = Field(
        ...,
        validation_alias=AliasChoices("transcript", "text"),
        serialization_alias="transcript",
        min_length=1,
        max_length=50000,
    )
    is_voice_note: bool = Field(default=True, alias="isVoiceNote")


class PreprocessVoiceResponse(BaseModel):
    cleaned_transcript: str = Field(alias="cleanedTranscript")
    filler_words_removed: int = Field(default=0, alias="fillerWordsRemoved")
    segments_processed: int = Field(default=1, alias="segmentsProcessed")
    pipeline_halted: bool = Field(default=False, alias="pipelineHalted")
    halt_reason: str | None = Field(default=None, alias="haltReason")

    model_config = {"populate_by_name": True}


class CorpusSampleItem(BaseModel):
    sample_id: str = Field(default="", alias="sampleId", max_length=128)
    sample_type: str = Field(default="OTHER", alias="sampleType", max_length=64)
    text: str = Field(..., min_length=1, max_length=25000)
    authorized_confirmed: bool = Field(..., alias="authorizedConfirmed")

    model_config = {"populate_by_name": True}

    @field_validator("authorized_confirmed")
    @classmethod
    def require_authorized(cls, value: bool) -> bool:
        if not value:
            raise ValueError("All corpus samples must be explicitly authorised.")
        return value


class AnalyzeCorpusRequest(ScopedRequest):
    samples: list[CorpusSampleItem] = Field(..., min_length=1, max_length=50)


class AnalyzeCorpusResponse(BaseModel):
    profile_id: str = Field(alias="profileId")
    tone: str = ""
    vocabulary_tendencies: str = Field(default="", alias="vocabularyTendencies")
    sentence_style: str = Field(default="", alias="sentenceStyle")
    communication_patterns: str = Field(default="", alias="communicationPatterns")
    preferred_openings_closings: str = Field(default="", alias="preferredOpeningsClosings")
    things_to_avoid: str = Field(default="", alias="thingsToAvoid")
    voice_summary: str = Field(default="", alias="voiceSummary")
    metrics: dict[str, Any] = Field(default_factory=dict)

    model_config = {"populate_by_name": True}


class CompilePromptRequest(ScopedRequest):
    content_type: str = Field(
        ...,
        validation_alias=AliasChoices("contentType", "channel"),
        serialization_alias="contentType",
        max_length=80,
    )
    audience: str = Field(default="", max_length=300)
    goal: str = Field(default="", max_length=500)
    revision_action: str | None = Field(default=None, alias="revisionAction", max_length=64)


class CompilePromptResponse(BaseModel):
    compiled_contract: str = Field(alias="compiledContract")
    profile_hash: str = Field(alias="profileHash")
    schema_valid: bool = Field(alias="schemaValid")

    model_config = {"populate_by_name": True}


class LintViolation(BaseModel):
    code: str
    severity: Literal["BLOCKER", "WARNING", "INFO"]
    message: str


class LintDraftRequest(ScopedRequest):
    draft_text: str = Field(
        ...,
        validation_alias=AliasChoices("draftText", "draft"),
        serialization_alias="draftText",
        min_length=1,
        max_length=50000,
    )
    source_notes: str = Field(default="", alias="sourceNotes", max_length=25000)
    content_type: str = Field(
        default="LINKEDIN_POST",
        validation_alias=AliasChoices("contentType", "channel"),
        serialization_alias="contentType",
        max_length=80,
    )


class LintDraftResponse(BaseModel):
    passed: bool
    blocker_count: int = Field(alias="blockerCount")
    warning_count: int = Field(alias="warningCount")
    violations: list[LintViolation] = Field(default_factory=list)
    summary: str = ""

    model_config = {"populate_by_name": True}


class AttributeDraftRequest(ScopedRequest):
    draft_text: str = Field(
        ...,
        validation_alias=AliasChoices("draftText", "draft"),
        serialization_alias="draftText",
        min_length=1,
        max_length=50000,
    )


class AttributeDraftResponse(BaseModel):
    match_score: float = Field(alias="matchScore")
    confidence: str = "MEDIUM"
    summary: str = ""
    signals: dict[str, Any] = Field(default_factory=dict)

    model_config = {"populate_by_name": True}


class ProvenanceLinkInput(BaseModel):
    version_number: int = Field(..., alias="versionNumber", ge=1)
    content_hash: str = Field(..., alias="contentHash", min_length=16, max_length=128)
    previous_hash: str = Field(default="", alias="previousHash", max_length=128)
    action: str = Field(default="INITIAL", max_length=64)

    model_config = {"populate_by_name": True}


class VerifyChainRequest(ScopedRequest):
    project_id: str = Field(..., alias="projectId", min_length=1, max_length=128)
    draft_id: str = Field(..., alias="draftId", min_length=1, max_length=128)
    links: list[ProvenanceLinkInput] = Field(..., min_length=1, max_length=500)


class VerifyChainResponse(BaseModel):
    verified: bool
    chain_head_hash: str = Field(alias="chainHeadHash")
    verified_links: int = Field(alias="verifiedLinks")
    reason: str = ""

    model_config = {"populate_by_name": True}


class HealthResponse(BaseModel):
    status: Literal["ok", "degraded"]
    engine_version: str = Field(alias="engineVersion")
    engine_loaded: bool = Field(alias="engineLoaded")
    schema_loaded: bool = Field(alias="schemaLoaded")
    profiles_available: int = Field(alias="profilesAvailable")
    app_check_enforced: bool = Field(alias="appCheckEnforced")

    model_config = {"populate_by_name": True}


class GrantSummaryResponse(BaseModel):
    grant_id: str = Field(alias="grantId")
    owner_uid: str = Field(alias="ownerUid")
    client_id: str = Field(alias="clientId")
    role: Literal["owner", "team_member", "editor", "client"]
    active: bool
    revoked: bool
    expires_at_epoch: int | None = Field(default=None, alias="expiresAtEpoch")
    allowed_profile_ids: list[str] = Field(default_factory=list, alias="allowedProfileIds")

    model_config = {"populate_by_name": True}


class WhoAmIResponse(BaseModel):
    uid: str
    app_check_verified: bool = Field(alias="appCheckVerified")
    grants: list[GrantSummaryResponse] = Field(default_factory=list)
    can_delete: bool = Field(default=False, alias="canDelete")
    deletion_policy: str = Field(
        default="DELETE_DISABLED_PENDING_CONFIRMED_WORKFLOW",
        alias="deletionPolicy",
    )

    model_config = {"populate_by_name": True}


class DeleteBlockedResponse(BaseModel):
    allowed: bool = False
    code: str
    detail: str
    resource_type: str = Field(alias="resourceType")
    resource_id: str = Field(alias="resourceId")

    model_config = {"populate_by_name": True}
