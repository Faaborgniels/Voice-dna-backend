from __future__ import annotations

import dataclasses
import importlib
import sys
from pathlib import Path
from typing import Any

from app.config import settings
from app.schemas import (
    AnalyzeCorpusRequest,
    AnalyzeCorpusResponse,
    AttributeDraftRequest,
    AttributeDraftResponse,
    CompilePromptRequest,
    CompilePromptResponse,
    LintDraftRequest,
    LintDraftResponse,
    LintViolation,
    PreprocessVoiceRequest,
    PreprocessVoiceResponse,
    SanitizeRequest,
    SanitizeResponse,
    ScrubCorefRequest,
    ScrubCorefResponse,
    ScrubPiiRequest,
    ScrubPiiResponse,
    ValidateProfileResponse,
    VerifyChainRequest,
    VerifyChainResponse,
)

ENGINE_DIR = Path(__file__).resolve().parent.parent / "engine"
if str(ENGINE_DIR) not in sys.path:
    sys.path.insert(0, str(ENGINE_DIR))


class VoiceDnaEngineUnavailableError(RuntimeError):
    """Raised when the authoritative voice_dna_engine.py module is not yet placed in /engine."""


class VoiceDnaV3Bridge:
    """
    Direct in-process Python bridge to voice_dna_engine.py v3.0.0.
    Calls the authoritative Python classes directly — NEVER via subprocess or CLI commands.
    """

    def __init__(self) -> None:
        self._module: Any | None = None

    def _load_module(self) -> Any:
        if self._module is not None:
            return self._module
        try:
            self._module = importlib.import_module("voice_dna_engine")
            return self._module
        except ModuleNotFoundError as exc:
            raise VoiceDnaEngineUnavailableError(
                "voice_dna_engine.py is not installed in voice_dna_backend/engine/. "
                "Place voice_dna_engine.py, voice_dna.schema.json, and profiles/*.dna.json in engine/."
            ) from exc

    def is_engine_loaded(self) -> bool:
        try:
            self._load_module()
            return True
        except VoiceDnaEngineUnavailableError:
            return False

    @staticmethod
    def _resolve_channel(content_type: str, dna_payload: dict[str, Any]) -> str:
        """
        Maps Voximile studio content types to the exact channel keys configured in
        dna_payload['channel_profiles'] (LINKEDIN_POST, NEWSLETTER_ISSUE, VIDEO_SCRIPT_60S, EXECUTIVE_MEMO).
        """
        configured = list((dna_payload.get("channel_profiles") or {}).keys())
        if not configured:
            return "LINKEDIN_POST"
        upper = content_type.strip().upper().replace(" ", "_").replace("-", "_")
        if upper in configured:
            return upper
        aliases = {
            "LINKEDIN_POST": "LINKEDIN_POST",
            "LINKEDIN": "LINKEDIN_POST",
            "SOCIAL_POST": "LINKEDIN_POST",
            "NEWSLETTER": "NEWSLETTER_ISSUE",
            "NEWSLETTER_ISSUE": "NEWSLETTER_ISSUE",
            "ARTICLE": "NEWSLETTER_ISSUE",
            "BLOG": "NEWSLETTER_ISSUE",
            "VIDEO_SCRIPT": "VIDEO_SCRIPT_60S",
            "VIDEO_SCRIPT_60S": "VIDEO_SCRIPT_60S",
            "EXECUTIVE_MEMO": "EXECUTIVE_MEMO",
            "EMAIL": "EXECUTIVE_MEMO",
        }
        mapped = aliases.get(upper, "LINKEDIN_POST")
        if mapped in configured:
            return mapped
        return "LINKEDIN_POST" if "LINKEDIN_POST" in configured else configured[0]

    def validate_profile(
        self,
        profile_id: str,
        dna_payload: dict[str, Any],
        schema: dict[str, Any] | None = None,
    ) -> ValidateProfileResponse:
        mod = self._load_module()
        validator = mod.VoiceDNASchemaValidator(schema_path=settings.voice_dna_schema_path)
        passed, issues = validator.validate(dna_payload)
        formatted_errors = [
            f"[{issue.severity}] {issue.path}: {issue.message}"
            for issue in issues
            if issue.severity == "ERROR"
        ]
        return ValidateProfileResponse(
            valid=bool(passed),
            schemaVersion=str(getattr(mod, "SCHEMA_VERSION", settings.engine_version)),
            errors=formatted_errors,
            profileId=profile_id,
        )

    def sanitize(self, req: SanitizeRequest, dna_payload: dict[str, Any] | None = None) -> SanitizeResponse:
        mod = self._load_module()
        injection_mode = "QUARANTINE_AND_HALT"
        if isinstance(dna_payload, dict):
            injection_mode = (
                dna_payload.get("privacy_and_data_governance", {})
                .get("security_and_adversarial_hardening", {})
                .get("prompt_injection_firewall_mode", "QUARANTINE_AND_HALT")
            )

        res = mod.AdversarialTextSanitizer.sanitize(req.text, injection_mode=injection_mode)
        raw_verdict = str(res.verdict).upper()
        # Normalize DEFANGED -> SANITIZED for API/Firestore enum alignment while preserving QUARANTINED & CLEAN.
        verdict = "SANITIZED" if raw_verdict == "DEFANGED" else raw_verdict
        if verdict not in ("CLEAN", "SANITIZED", "QUARANTINED"):
            verdict = "QUARANTINED"

        findings: list[str] = []
        for hit in res.injection_hits:
            findings.append(f"Prompt injection: {hit.get('label', 'detected')}")
        if res.zero_width_removed:
            findings.append(f"Stripped {res.zero_width_removed} zero-width/steganographic character(s)")
        if res.bidi_controls_removed:
            findings.append(f"Stripped {res.bidi_controls_removed} Bidi override control(s)")
        if res.tag_chars_removed:
            findings.append(f"Stripped {res.tag_chars_removed} Unicode Tag character(s)")
        if res.homoglyph_repairs:
            findings.append(f"Normalized {len(res.homoglyph_repairs)} homoglyph spoof character(s)")

        halted = verdict == "QUARANTINED"
        return SanitizeResponse(
            verdict=verdict,  # type: ignore[arg-type]
            sanitizedText=res.clean_text,
            pipelineHalted=halted,
            findings=findings,
        )

    def scrub_pii(self, req: ScrubPiiRequest, dna_payload: dict[str, Any]) -> ScrubPiiResponse:
        mod = self._load_module()
        res = mod.PreInferencePIIScrubber.scrub(req.text, dna_payload)
        return ScrubPiiResponse(
            scrubbedText=res.scrubbed_text,
            redactionCount=int(res.total_redactions),
            entityTypes=sorted(res.redactions_by_category.keys()),
        )

    def scrub_coref(self, req: ScrubCorefRequest, dna_payload: dict[str, Any]) -> ScrubCorefResponse:
        mod = self._load_module()
        res = mod.CoreferencePIIScrubber.scrub(req.text, dna_payload)
        return ScrubCorefResponse(
            scrubbedText=res.scrubbed_text,
            coreferenceRedactions=int(res.total_redactions),
        )

    async def preprocess_voice(
        self,
        req: PreprocessVoiceRequest,
        dna_payload: dict[str, Any],
    ) -> PreprocessVoiceResponse:
        mod = self._load_module()
        packet = mod.AsyncVoiceTranscriptProcessor.process(req.transcript, dna_payload)
        removed_words = max(0, int(packet.raw_spoken_words) - int(packet.cleaned_spoken_words))
        return PreprocessVoiceResponse(
            cleanedTranscript=packet.sanitized_transcript_for_agent_04,
            fillerWordsRemoved=removed_words,
            segmentsProcessed=max(1, int(packet.clip_count)),
            pipelineHalted=bool(packet.pipeline_halted),
            haltReason=packet.halt_reason,
        )

    def analyze_corpus(
        self,
        req: AnalyzeCorpusRequest,
        dna_payload: dict[str, Any] | None = None,
    ) -> AnalyzeCorpusResponse:
        mod = self._load_module()
        combined_text = "\n\n".join(item.text.strip() for item in req.samples if item.text.strip())
        wc_method = "UNICODE_WORD_BOUNDARIES"
        if isinstance(dna_payload, dict):
            wc_method = dna_payload.get("stylometric_targets", {}).get("word_count_method", wc_method)

        tel = mod.StylometricAnalyzer.analyze(combined_text, wc_method)
        metrics = dataclasses.asdict(tel)

        sentence_style = (
            f"Mean {tel.mean_sentence_words} words/sentence (burstiness CV {tel.burstiness_cv}, "
            f"short punch ratio {tel.short_punch_ratio_le_7w}, FK grade {tel.flesch_kincaid_grade})."
        )
        summary = (
            f"Analyzed {len(req.samples)} authorised sample(s) ({tel.total_words} words, "
            f"{tel.total_sentences} sentences, FK grade {tel.flesch_kincaid_grade})."
        )
        return AnalyzeCorpusResponse(
            profileId=req.profile_id,
            tone=(
                dna_payload.get("executive_persona", {}).get("archetype_label", "")
                if isinstance(dna_payload, dict)
                else ""
            ),
            vocabularyTendencies=(
                ", ".join(dna_payload.get("lexical_fingerprint", {}).get("domain_power_lexicon", [])[:8])
                if isinstance(dna_payload, dict)
                else ""
            ),
            sentenceStyle=sentence_style,
            communicationPatterns=(
                dna_payload.get("rhetorical_architecture", {}).get("argument_progression_pattern", "")
                if isinstance(dna_payload, dict)
                else ""
            ),
            preferredOpeningsClosings=(
                dna_payload.get("rhetorical_architecture", {}).get("closing_cadence_rule", "")
                if isinstance(dna_payload, dict)
                else ""
            ),
            thingsToAvoid=(
                ", ".join(dna_payload.get("lexical_fingerprint", {}).get("client_hard_banned_terms", [])[:8])
                if isinstance(dna_payload, dict)
                else ""
            ),
            voiceSummary=summary,
            metrics=metrics,
        )

    def compile_prompt(
        self,
        req: CompilePromptRequest,
        dna_payload: dict[str, Any],
        schema: dict[str, Any] | None = None,
    ) -> CompilePromptResponse:
        validation = self.validate_profile(req.profile_id, dna_payload, schema)
        mod = self._load_module()
        channel = self._resolve_channel(req.content_type, dna_payload)
        contract_xml = mod.PromptContractCompiler.compile(dna_payload, channel=channel)

        # Append non-PII studio routing metadata cleanly outside the Voice DNA XML tags.
        context_lines: list[str] = []
        if req.audience.strip():
            context_lines.append(f"Target Audience: {req.audience.strip()}")
        if req.goal.strip():
            context_lines.append(f"Piece Goal: {req.goal.strip()}")
        if req.revision_action:
            context_lines.append(f"Requested Revision Action: {req.revision_action}")
        if context_lines:
            contract_xml = f"{contract_xml}\n\n<studio_brief>\n" + "\n".join(context_lines) + "\n</studio_brief>"

        profile_hash = mod.ProvenanceHashChain.chain_root(dna_payload)
        return CompilePromptResponse(
            compiledContract=contract_xml,
            profileHash=profile_hash,
            schemaValid=validation.valid,
        )

    def lint_draft(self, req: LintDraftRequest, dna_payload: dict[str, Any]) -> LintDraftResponse:
        mod = self._load_module()
        channel = self._resolve_channel(req.content_type, dna_payload)
        report = mod.DraftComplianceLinter.lint(req.draft_text, channel, dna_payload)

        violations = [
            LintViolation(
                code=str(v.get("code", "RULE")),
                severity=str(v.get("severity", "WARNING")).upper(),  # type: ignore[arg-type]
                message=str(v.get("message", "")),
            )
            for v in report.violations
        ]
        blocker_count = sum(1 for v in violations if v.severity == "BLOCKER")
        warning_count = sum(1 for v in violations if v.severity == "WARNING")
        passed = bool(report.passed) and blocker_count == 0
        summary = (
            f"Fidelity {report.fidelity_score}/100 ({channel}) — "
            + ("passed compliance lint." if passed else f"{blocker_count} blocker(s), {warning_count} warning(s).")
        )
        return LintDraftResponse(
            passed=passed,
            blockerCount=blocker_count,
            warningCount=warning_count,
            violations=violations,
            summary=summary,
        )

    def attribute_draft(self, req: AttributeDraftRequest, dna_payload: dict[str, Any]) -> AttributeDraftResponse:
        mod = self._load_module()
        report = mod.ForensicIdiolectAnalyzer.attribute(req.draft_text, dna_payload)
        normalized_score = round(max(0.0, min(1.0, float(report.authorship_score) / 100.0)), 4)
        summary = (
            f"{report.verdict} ({report.authorship_score}/100; cosine={report.cosine_similarity}, "
            f"Burrows Δz={report.burrows_delta_z}, MATTR-40={report.mattr_40})."
        )
        return AttributeDraftResponse(
            matchScore=normalized_score,
            confidence=str(report.verdict),
            summary=summary,
            signals={
                "authorshipScore100": report.authorship_score,
                "cosineSimilarity": report.cosine_similarity,
                "burrowsDeltaZ": report.burrows_delta_z,
                "mattr40": report.mattr_40,
                "nominalizationDensityPer100w": report.nominalization_density_per_100w,
                "passiveVoiceRatio": report.passive_voice_ratio,
                "anomalies": report.anomalies,
            },
        )

    def verify_chain(self, req: VerifyChainRequest, dna_payload: dict[str, Any]) -> VerifyChainResponse:
        mod = self._load_module()
        profile_ok, profile_issues = mod.ProvenanceHashChain.verify(dna_payload)
        profile_root = mod.ProvenanceHashChain.chain_root(dna_payload)

        # Also verify contiguous link integrity for draft version links sent by the client.
        ordered = sorted(req.links, key=lambda x: x.version_number)
        link_issues: list[str] = []
        for idx in range(1, len(ordered)):
            if ordered[idx].previous_hash and ordered[idx].previous_hash != ordered[idx - 1].content_hash:
                link_issues.append(
                    f"Draft link v{ordered[idx].version_number} previousHash does not match v{ordered[idx - 1].version_number} contentHash."
                )

        all_issues = list(profile_issues) + link_issues
        verified = bool(profile_ok) and len(link_issues) == 0
        reason = (
            f"Profile provenance chain verified ({len(dna_payload.get('version_history', []))} entries, "
            f"root={profile_root[:12]}...) and {len(ordered)} draft version link(s) intact."
            if verified
            else "; ".join(all_issues)
        )
        return VerifyChainResponse(
            verified=verified,
            chainHeadHash=ordered[-1].content_hash if ordered else profile_root,
            verifiedLinks=len(ordered),
            reason=reason,
        )


engine_bridge = VoiceDnaV3Bridge()
