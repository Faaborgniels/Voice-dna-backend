"""
FastAPI wrapper for the Voice DNA Engine v3.

Security posture
----------------
* Every POST route requires a verified Firebase ID token (Bearer). Auth is
  hard-enforced: there is no bypass flag, because a "temporary" unauthenticated
  mode in a service that accepts client profiles and HMAC keys is how data
  leaks. GET / and /health stay public and expose no sensitive data.
* Request bodies are typed and bounded so the engine cannot be used as a
  denial-of-service vector by handing it a multi-megabyte string or an
  unexpected channel/method name.
* Internal failures return a generic 500 and are logged, rather than being
  echoed back to the caller as a 400 with a raw exception message.
"""

from __future__ import annotations

import logging
from dataclasses import asdict, is_dataclass
from typing import Any, Dict, Literal, Optional

from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from firebase_auth import require_firebase_user
from voice_dna_engine import (
    SCHEMA_VERSION,
    AdversarialTextSanitizer,
    AsyncVoiceTranscriptProcessor,
    CoreferencePIIScrubber,
    DraftComplianceLinter,
    ForensicIdiolectAnalyzer,
    PreInferencePIIScrubber,
    PromptContractCompiler,
    ProvenanceHashChain,
    StylometricAnalyzer,
    VoiceDNASchemaValidator,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
logger = logging.getLogger("voice_dna_api")

MAX_TEXT_CHARS = 100_000

app = FastAPI(
    title="Voice DNA Engine v3 API",
    version=SCHEMA_VERSION,
    description=(
        "API wrapper for the Voice DNA Engine v3. All POST routes require a "
        "Firebase ID token in the Authorization: Bearer header."
    ),
)


# --------------------------------------------------------------------------- utils


def serialise(value: Any) -> Any:
    if is_dataclass(value):
        return asdict(value)
    if isinstance(value, dict):
        return {k: serialise(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [serialise(v) for v in value]
    return value


def _engine_error(exc: Exception, route: str) -> HTTPException:
    """Map engine validation failures to 400, everything else to a logged 500."""
    logger.exception("Unhandled engine error in %s", route)
    return HTTPException(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        detail="Internal engine error. The details have been logged.",
    )


def _require_valid_dna(dna: Dict[str, Any]) -> None:
    """
    Validate the caller-supplied profile before handing it to a subsystem that
    indexes nested keys directly. Without this, a truncated profile raises
    KeyError deep inside the engine and surfaces as a confusing 500.
    """
    ok, issues = VoiceDNASchemaValidator().validate(dna)
    if not ok:
        errors = [i.message for i in issues if i.severity == "ERROR"]
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail={"message": "Invalid Voice DNA profile.", "errors": errors[:20]},
        )


# ------------------------------------------------------------------------- models

ChannelName = Literal["LINKEDIN_POST", "NEWSLETTER_ISSUE", "VIDEO_SCRIPT_60S", "EXECUTIVE_MEMO"]


class DNARequest(BaseModel):
    dna: Dict[str, Any]


class TextRequest(BaseModel):
    text: str = Field(min_length=1, max_length=MAX_TEXT_CHARS)


class TextDNARequest(BaseModel):
    text: str = Field(min_length=1, max_length=MAX_TEXT_CHARS)
    dna: Dict[str, Any]
    # Accepted for backwards compatibility; the engine reads the key from the
    # VOICE_DNA_HMAC_KEY environment variable. Never log this field.
    hmac_key: Optional[str] = Field(default=None, max_length=512)


class AnalyseRequest(TextRequest):
    word_count_method: Literal["UNICODE_WORD_BOUNDARIES", "WHITESPACE_SPLIT"] = (
        "UNICODE_WORD_BOUNDARIES"
    )


class SanitizeRequest(TextRequest):
    firewall_mode: Literal["QUARANTINE_AND_HALT", "STRIP_AND_LOG_EVENT"] = "QUARANTINE_AND_HALT"


class DraftDNARequest(BaseModel):
    draft: str = Field(min_length=1, max_length=MAX_TEXT_CHARS)
    dna: Dict[str, Any]
    channel: ChannelName = "LINKEDIN_POST"


class CompileRequest(BaseModel):
    dna: Dict[str, Any]
    channel: ChannelName = "LINKEDIN_POST"


# ------------------------------------------------------------------------ routes


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    logger.exception("Unhandled error on %s %s", request.method, request.url.path)
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"detail": "Internal server error."},
    )


@app.get("/")
def root():
    return {"service": "Voice DNA Engine", "status": "online", "version": SCHEMA_VERSION}


@app.get("/api/v3/health")
@app.get("/health")
def health():
    """
    Liveness only. Deliberately does not claim profile counts or that the engine
    is loaded, because the previous implementation hardcoded
    profilesAvailable: 0 (there are 4 profiles in the repo) and engineLoaded:
    True without checking anything.
    """
    return {
        "status": "ok",
        "engineVersion": SCHEMA_VERSION,
        "authRequired": True,
    }


@app.post("/api/v3/validate")
@app.post("/validate")
def validate(req: DNARequest, _user: dict = Depends(require_firebase_user)):
    ok, issues = VoiceDNASchemaValidator().validate(req.dna)
    return {"valid": ok, "issues": serialise(issues)}


@app.post("/api/v3/sanitize")
@app.post("/sanitize")
def sanitize(req: SanitizeRequest, _user: dict = Depends(require_firebase_user)):
    result = AdversarialTextSanitizer.sanitize(req.text, req.firewall_mode)
    return serialise(result)


@app.post("/api/v3/analyse")
@app.post("/analyse")
def analyse(req: AnalyseRequest, _user: dict = Depends(require_firebase_user)):
    result = StylometricAnalyzer.analyze(req.text, req.word_count_method)
    return serialise(result)


@app.post("/api/v3/lint")
@app.post("/lint")
def lint(req: DraftDNARequest, _user: dict = Depends(require_firebase_user)):
    _require_valid_dna(req.dna)
    try:
        result = DraftComplianceLinter.lint(req.draft, req.channel, req.dna)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    return serialise(result)


@app.post("/api/v3/compile-prompt")
@app.post("/compile-prompt")
def compile_prompt(req: CompileRequest, _user: dict = Depends(require_firebase_user)):
    _require_valid_dna(req.dna)
    try:
        prompt = PromptContractCompiler.compile(req.dna, req.channel)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    return {"prompt": prompt}


@app.post("/api/v3/attribute")
@app.post("/attribute")
def attribute(req: DraftDNARequest, _user: dict = Depends(require_firebase_user)):
    _require_valid_dna(req.dna)
    if "forensic_idiolect_signature" not in req.dna:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Profile has no forensic_idiolect_signature block; cannot attribute.",
        )
    result = ForensicIdiolectAnalyzer.attribute(req.draft, req.dna)
    return serialise(result)


@app.post("/api/v3/verify-chain")
@app.post("/verify-chain")
def verify_chain(req: DNARequest, _user: dict = Depends(require_firebase_user)):
    ok, issues = ProvenanceHashChain.verify(req.dna)
    return {
        "verified": ok,
        "issues": issues,
        "chain_root": ProvenanceHashChain.chain_root(req.dna),
    }


@app.post("/api/v3/scrub-pii")
def scrub_pii(req: TextDNARequest, _user: dict = Depends(require_firebase_user)):
    _require_valid_dna(req.dna)
    result = PreInferencePIIScrubber.scrub(req.text, req.dna)
    return serialise(result)


@app.post("/api/v3/preprocess-voice")
def preprocess_voice(req: TextDNARequest, _user: dict = Depends(require_firebase_user)):
    _require_valid_dna(req.dna)
    result = AsyncVoiceTranscriptProcessor.process(req.text, req.dna)
    return serialise(result)


@app.post("/api/v3/scrub-coref")
def scrub_coref(req: TextDNARequest, _user: dict = Depends(require_firebase_user)):
    result = CoreferencePIIScrubber.scrub(req.text, req.dna, req.hmac_key)
    return serialise(result)
