# Voice DNA Engine v3.0.0 Authoritative Assets

Place your tested Python runtime assets in this directory without modifying them:

- `voice_dna_engine.py`
- `voice_dna.schema.json`
- `profiles/<profileId>.dna.json`

The FastAPI backend (`app/engine_bridge.py`) imports `voice_dna_engine.py` directly in-process (never via subprocess or CLI commands) and loads `profiles/<profileId>.dna.json` strictly by validated profile ID.
