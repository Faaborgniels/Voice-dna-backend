import logging
from dataclasses import asdict, is_dataclass
from typing import Any, Dict

from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel, Field

from firebase_auth import require_firebase_user
from voice_dna_engine import (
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

logger = logging.getLogger(__name__)

app = FastAPI(
    title="Voice DNA Engine v3 API",
    version="3.0.0",
    description="API wrapper for the Voice DNA Engine v3",
)


def serialise(value: Any) -> Any:
    if is_dataclass(value):
        return asdict(value)
    if isinstance(value, dict):
        return {key: serialise(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [serialise(item) for item in value]
    return value


class DNARequest(BaseModel):
    dna: Dict[str, Any]


class TextRequest(BaseModel):
    text: str = Field(min_length=1)


class TextDNARequest(BaseModel):
    text: str = Field(min_length=1)
    dna: Dict[str, Any]
    hmac_key: str | None = None


class AnalyseRequest(TextRequest):
    word_count_method: str = "UNICODE_WORD_BOUNDARIES"


class SanitizeRequest(TextRequest):
    firewall_mode: str = "QUARANTINE_AND_HALT"


class DraftDNARequest(BaseModel):
    draft: str = Field(min_length=1)
    dna: Dict[str, Any]
    channel: str = "LINKEDIN_POST"


class CompileRequest(BaseModel):
    dna: Dict[str, Any]
    channel: str = "LINKEDIN_POST"


@app.get("/")
def root():
    return {"service": "Voice DNA Engine v3", "status": "online", "version": "3.0.0"}


@app.get("/api/v3/health")
@app.get("/health")
def health():
    # Keep health checks public, but avoid exposing internal configuration.
    return {"status": "ok"}


@app.post("/api/v3/validate")
@app.post("/validate")
def validate(
    req: DNARequest,
    _user: dict[str, Any] = Depends(require_firebase_user),
):
    try:
        ok, issues = VoiceDNASchemaValidator().validate(req.dna)
        return {"valid": ok, "issues": serialise(issues)}
    except Exception:
        logger.exception("DNA validation request failed")
        raise HTTPException(status_code=500, detail="Request could not be processed.")


@app.post("/api/v3/sanitize")
@app.post("/sanitize")
def sanitize(
    req: SanitizeRequest,
    _user: dict[str, Any] = Depends(require_firebase_user),
):
    try:
        result = AdversarialTextSanitizer.sanitize(req.text, req.firewall_mode)
        return serialise(result)
    except Exception:
        logger.exception("Sanitization request failed")
        raise HTTPException(status_code=500, detail="Request could not be processed.")


@app.post("/api/v3/analyse")
@app.post("/analyse")
def analyse(
    req: AnalyseRequest,
    _user: dict[str, Any] = Depends(require_firebase_user),
):
    try:
        result = StylometricAnalyzer.analyze(req.text, req.word_count_method)
        return serialise(result)
    except Exception:
        logger.exception("Analysis request failed")
        raise HTTPException(status_code=500, detail="Request could not be processed.")


@app.post("/api/v3/lint")
@app.post("/lint")
def lint(
    req: DraftDNARequest,
    _user: dict[str, Any] = Depends(require_firebase_user),
):
    try:
        result = DraftComplianceLinter.lint(req.draft, req.channel, req.dna)
        return serialise(result)
    except Exception:
        logger.exception("Lint request failed")
        raise HTTPException(status_code=500, detail="Request could not be processed.")


@app.post("/api/v3/compile-prompt")
@app.post("/compile-prompt")
def compile_prompt(
    req: CompileRequest,
    _user: dict[str, Any] = Depends(require_firebase_user),
):
    try:
        prompt = PromptContractCompiler.compile(req.dna, req.channel)
        return {"prompt": prompt}
    except Exception:
        logger.exception("Prompt compilation request failed")
        raise HTTPException(status_code=500, detail="Request could not be processed.")


@app.post("/api/v3/attribute")
@app.post("/attribute")
def attribute(
    req: DraftDNARequest,
    _user: dict[str, Any] = Depends(require_firebase_user),
):
    try:
        result = ForensicIdiolectAnalyzer.attribute(req.draft, req.dna)
        return serialise(result)
    except Exception:
        logger.exception("Attribution request failed")
        raise HTTPException(status_code=500, detail="Request could not be processed.")


@app.post("/api/v3/verify-chain")
@app.post("/verify-chain")
def verify_chain(
    req: DNARequest,
    _user: dict[str, Any] = Depends(require_firebase_user),
):
    try:
        ok, issues = ProvenanceHashChain.verify(req.dna)
        return {
            "verified": ok,
            "issues": serialise(issues),
            "chain_root": ProvenanceHashChain.chain_root(req.dna),
        }
    except Exception:
        logger.exception("Chain verification request failed")
        raise HTTPException(status_code=500, detail="Request could not be processed.")


@app.post("/api/v3/scrub-pii")
def scrub_pii(
    req: TextDNARequest,
    _user: dict[str, Any] = Depends(require_firebase_user),
):
    try:
        result = PreInferencePIIScrubber.scrub(req.text, req.dna)
        return serialise(result)
    except Exception:
        logger.exception("PII scrubbing request failed")
        raise HTTPException(status_code=500, detail="Request could not be processed.")


@app.post("/api/v3/preprocess-voice")
def preprocess_voice(
    req: TextDNARequest,
    _user: dict[str, Any] = Depends(require_firebase_user),
):
    try:
        result = AsyncVoiceTranscriptProcessor.process(req.text, req.dna)
        return serialise(result)
    except Exception:
        logger.exception("Voice preprocessing request failed")
        raise HTTPException(status_code=500, detail="Request could not be processed.")


@app.post("/api/v3/scrub-coref")
def scrub_coref(
    req: TextDNARequest,
    _user: dict[str, Any] = Depends(require_firebase_user),
):
    try:
        result = CoreferencePIIScrubber.scrub(req.text, req.dna, req.hmac_key)
        return serialise(result)
    except Exception:
        logger.exception("Coreference scrubbing request failed")
        raise HTTPException(status_code=500, detail="Request could not be processed.")
