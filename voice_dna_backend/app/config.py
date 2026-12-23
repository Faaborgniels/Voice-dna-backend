from __future__ import annotations

from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_env: str = "production"
    log_level: str = "INFO"
    engine_version: str = "3.0.0"

    firebase_project_id: str = "gen-lang-client-0391617156"
    firestore_database_id: str = "ai-studio-android-voximile-41832839-aaa7-449e-bde0-f697478bfd2d"

    require_firebase_auth: bool = True
    require_app_check: bool = True
    verify_firestore_ownership: bool = True
    allow_direct_owner_fallback: bool = True
    delete_enabled: bool = False

    voice_dna_schema_path: Path = Path("./engine/voice_dna.schema.json")
    voice_dna_profiles_dir: Path = Path("./engine/profiles")


settings = Settings()
