# Async Voice DNA v3.0.0 — Developer Quick Start

The deployed service is the **Voximile Voice DNA v3 API** in
`voice_dna_backend/`, backed by its engine and server-side profiles. Render
builds from that directory. The older command-line editorial prototype remains
available in the repository root.

It does **not** contain audio transcription, model API calls, a client portal, a
scheduler, security certification, actual audio deletion, or an access-control
system beyond Firebase ID-token verification. Profile values are configuration
claims, not proof that the corresponding environment exists. See
`SECURITY-AND-FORENSICS.md` for the detailed limits.

Commands below run from the repository root.

## Install

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt      # legacy prototype + test dependencies
```

To run the deployed v3 API locally, create an environment in `voice_dna_backend`
and install its requirements:

```bash
cd voice_dna_backend
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

## Run the included samples

```bash
python3 voice_dna_engine.py selftest
python3 voice_dna_engine.py validate profiles/cfo_marcus_vance.dna.json
python3 voice_dna_engine.py verify-chain profiles/cfo_marcus_vance.dna.json
python3 voice_dna_engine.py sanitize samples/sample_hostile_voice_note.txt
python3 voice_dna_engine.py preprocess-voice profiles/cfo_marcus_vance.dna.json samples/sample_raw_whatsapp_voice_note.txt
python3 voice_dna_engine.py compile-prompt profiles/cfo_marcus_vance.dna.json --channel LINKEDIN_POST
python3 voice_dna_engine.py lint-draft profiles/cfo_marcus_vance.dna.json samples/sample_candidate_linkedin_draft.txt --channel LINKEDIN_POST
```

These use synthetic data. A `0` exit code is not a privacy or safety guarantee.

## Run the API locally

```bash
cd voice_dna_backend
APP_ENV=development uvicorn app.main:app --reload --port 8080
```

`GET /api/v3/health` is public. POST routes require a Firebase ID token and
Firebase App Check token; workspace ownership is checked against Firestore by
default. See `FIREBASE-AUTH-SETUP.md` for credentials and service configuration.
Interactive docs are available at `/docs` in development only.

## Test

```bash
pytest -q                    # legacy engine and API regression suite (repository root)
(cd voice_dna_backend && pytest -q)  # deployed v3 API suite
python3 voice_dna_engine.py selftest
```

CI (`.github/workflows/ci.yml`) runs both backend test suites on every push and
pull request.

> Note: `selftest` is built from bare `assert` statements. Running
> `python3 -O voice_dna_engine.py selftest` silently disables every check and
> still reports green. Use `pytest`, which does not depend on `assert` for the
> assertions that matter.

## Commands and data handling

Run `python3 voice_dna_engine.py --help` for all commands.

- `validate` checks the implemented schema subset plus cross-field invariants.
- `preprocess-voice` runs Stage-0 adversarial hardening, ASR repair, off-record
  quarantine, PII scrubbing and Patch H numeric repair.
- `lint-draft` returns `passed`, score, violations and review fields. A draft
  passes only when it has **no BLOCKER** and scores at least 90. Warnings deduct
  7 points each: one warning scores 93 and may pass, while two score 86 and fail.
  This deterministic score is a heuristic, not a calibrated measure of writing quality.
- `compile-prompt` builds a channel contract. Output is XML-escaped and
  identity-redacted; review it before any external use.
- `attribute` yields an experimental style score, not proven authorship or an AI
  detector.
- `append_revision_rule()` is a Python function, not a CLI command.

**Sensitive-output warning:** `preprocess-voice` returns quarantined off-record
segments and editor instructions in the full packet. `scrub-coref` returns
plaintext entity surfaces in `coreference_groups`. Do not share those outputs
with a third-party LLM without review.

PII and prompt-injection detection still miss cases; a human must inspect and
minimise data before any external call. The HMAC fallback key is derived from
profile data and is not a protected secret — set `VOICE_DNA_HMAC_KEY`.

`version_history` is an unkeyed chain over its own entries. An attacker with
write access can recompute it; it does not authenticate the author or prove
historical events. The migrator rewrites history and profiles in place in
`--all` mode: back up first.

The historical `demo-forensics-report.md` is illustrative, not evidence of
government-grade performance.
