# v3 Security and Stylometry: Scope and Limitations

**Correction to earlier materials:** v3 is an experimental local editorial prototype, not a government-grade, production-secure, certified, legally compliant, forensic identification or AI-detection system. Its tests demonstrate a few sample cases and do not measure real-world error rates. Do not ingest classified information, CUI, protected health data, or other sensitive regulated data without a separately approved system, legal review and independent security assessment.

## What the code does, and where it falls short

| Component | Observable behavior | Important limitations |
|---|---|---|
| `sanitize` | Detects a small set of injection signatures and removes/folds selected Unicode characters. The same Stage-0 pass runs inside `preprocess-voice` before other transcript processing. A known injection can return exit 2 with `QUARANTINED`. | Not a complete prompt-injection defense; transformations may damage valid multilingual text and emoji. A clean result does not prove safety. |
| `preprocess-voice` | Works on transcripts. Runs Stage-0 adversarial sanitization first (halt on quarantine), then ASR substitutions, off-record rules, number markers and PII replacement including SSN, payment card, IBAN, IP, wallet, PERSON and ORG surfaces. | Full JSON includes quarantined off-record segments, editor instructions and corrections. PII detection misses names, organizations, indirect identifiers and formats. Do not pass the entire packet externally. |
| `scrub-coref` | Separate HMAC-based tokenizing experiment with selected regex/checksum detection. | Returns plaintext entity values in `coreference_groups`, and can miss or misclassify identifiers. The fallback key is profile-derived and not secret; key lifecycle must be engineered. Token collisions, cross-document linkage and false negatives require separate evaluation. This command is not automatically used by preprocessing. |
| `attribute` | Computes a function-word similarity and hand-weighted style score. | Not an independently calibrated probability, valid identity/authorship finding, AI detector or genuine validated Burrows Cosine Delta implementation. Short examples and training-set reuse make reported sample scores unreliable. Do not use for consequential decisions about a person. |
| `verify-chain` | Recomputes a hash chain over selected version-history fields. | Anyone able to change entries can recompute the chain. There is no external anchor, signature or protected audit storage; the hashes do not bind the full profile, generated draft or real-world events. It is not a non-repudiation mechanism. |
| `compile-prompt` | Formats profile content as an XML-escaped channel contract and always redacts full name, company name and client_id. | Escaping prevents malformed XML but does not remove every identifier a free-text field may contain. A pseudonymization setting is not a guarantee. Inspect the contract before sending it externally. |
| Schema settings | Express policy choices including retention and human-review intent. | Settings do not provision isolation, residency, provider zero-retention, deletion, compliance gates or legal consent. Execution and enforcement must be implemented and independently verified. |

## Pilot safeguards

Use synthetic data first. For real data, obtain explicit consent and provider permissions; choose approved storage and ASR/LLM services, including contractual retention terms. A human reviews and minimizes both the processed excerpt and contract before sending them externally. Quarantine on any failure or ambiguity. Verify every claim and number; an unverified marker must not be published. Require editor and client approval of the exact final version and any required firm compliance approval. Record reviewer decisions separately.

For implementation steps, data handling, retry behavior and acceptance tests, see `README-Async-Voice-DNA-Engine.md`. A production security program would also require threat modeling, strong authentication/authorization, encryption and key management, isolation, secure logging, externally anchored audit records, retention/deletion verification, monitoring, independent testing and legal review. None is established by the sample profile labels.

## API access control

Every POST route requires a verified Firebase ID token (`Authorization: Bearer`)
with revocation checks enabled. Authentication is hard-enforced; there is no
bypass flag. Missing or invalid credentials return 401; a server that lacks
Firebase configuration returns 503 rather than silently allowing traffic.

ID-token verification answers *who is calling*. It does not implement per-user
authorization, tenant isolation in a database, quotas or rate limiting. A draft
`firestore.rules` encodes the deny-by-default contract the data layer must
follow, but it is not deployed and the backend does not use Firestore yet.

## Follow-up review guardrails

- `lint-draft` requires no `BLOCKER` and a score of at least 90. Each warning
  costs 7 points, so two warnings produce 86 and do not pass. The score is still
  a deterministic heuristic, not a calibrated quality or safety probability.
- The adjective-triplet detector now accepts lists without an article and with
  or without the Oxford comma, including "fast, cheap, and reliable". It uses a
  curated adjective vocabulary rather than NLP; unlisted wording can still evade it.
- `verify-chain` validates the history container, entries, field types and digest
  shapes and reports malformed input as verification issues instead of raising.
  `chain_root` returns `INVALID` for a malformed non-empty chain. The chain still
  has no external trust anchor (see the limitation above).
- API text fields and direct `AsyncVoiceTranscriptProcessor.process` calls are
  capped at 100,000 characters. The direct engine guard runs before its
  synchronous multi-pass pipeline; this bounds one request, but is not a rate
  limit, concurrency quota or throughput guarantee.

## Known unenforced profile settings

These fields are schema-validated and appear in the profiles, but no code reads
them. Treat them as declared policy, not enforced behaviour:

`hmac_coreference_pseudonymization`, `voice_cloning_prohibition`,
`strip_acoustic_biometric_headers`, `parenthetical_aside_policy`,
`ellipsis_policy`, `allowed_bullet_glyphs`, `section_headers_allowed`,
`include_tl_dr_summary`, `subject_line_max_chars`, `captions_required`,
`plaintext_alt_required`.
