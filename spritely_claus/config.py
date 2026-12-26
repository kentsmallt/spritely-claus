"""Configuration for Spritely Claus.

All configuration uses non-secret runtime settings only.
External service credentials NEVER enter this Sprite — they stay in
the Fly.io Sprites Connector Gateway (http://sprite.internal/v1/gateway).
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Config:
    host: str = "0.0.0.0"
    port: int = 8080
    db_path: Path = Path("./data/spritely_claus.db")
    gateway_base_url: str = "http://sprite.internal/v1/gateway"
    mode: str = "auto"  # "auto" | "live" | "sandbox"
    gateway_timeout_s: float = 3.0
    pinecone_index: str = "spritely-gifts"
    box_folder_id: str = "0"
    sprite_name: str = "spritely-claus"

    @classmethod
    def from_env(cls) -> "Config":
        raw_mode = os.environ.get("SPRITELY_MODE", "auto").strip().lower()
        if raw_mode not in {"auto", "live", "sandbox"}:
            raw_mode = "auto"
        default_db = (
            "/var/lib/spritely-claus/memory.db"
            if Path("/var/lib/spritely-claus").exists()
            else "./data/spritely_claus.db"
        )
        return cls(
            host=os.environ.get("SPRITELY_HOST", "0.0.0.0"),
            port=int(os.environ.get("SPRITELY_PORT", "8080")),
            db_path=Path(os.environ.get("SPRITELY_DB_PATH", default_db)),
            gateway_base_url=os.environ.get(
                "SPRITELY_GATEWAY_URL", "http://sprite.internal/v1/gateway"
            ).rstrip("/"),
            mode=raw_mode,
            gateway_timeout_s=float(os.environ.get("SPRITELY_GATEWAY_TIMEOUT", "3.0")),
            pinecone_index=os.environ.get("SPRITELY_PINECONE_INDEX", "spritely-gifts"),
            box_folder_id=os.environ.get("SPRITELY_BOX_FOLDER_ID", "0"),
            sprite_name=os.environ.get("SPRITE_NAME", "spritely-claus"),
        )
