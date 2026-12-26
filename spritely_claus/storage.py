"""Persistent Sprite disk memory backed by SQLite (WAL mode).

Survives Fly.io Sprite 30-second idle sleeps, warm/cold stops, and restarts.
Clearly tags sandbox demo rows (source='sandbox') vs live connector rows (source='box').
"""

from __future__ import annotations

import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


SANDBOX_GIFTS: list[dict[str, Any]] = [
    {
        "recipient": "Mom",
        "item": "Ceramic Matcha Whisk Set + Uji Ceremonial Tin",
        "budget_usd": 85.0,
        "spent_usd": 78.5,
        "status": "purchased",
        "year": 2025,
        "box_file_id": "sandbox_box_file_101",
        "notes": "Loved the green glaze; receipt archived in Box /Holiday-2025/Receipts.",
        "source": "sandbox",
    },
    {
        "recipient": "Mom",
        "item": "Cashmere Travel Wrap (Oatmeal)",
        "budget_usd": 120.0,
        "spent_usd": 0.0,
        "status": "planned",
        "year": 2026,
        "box_file_id": "sandbox_box_file_201",
        "notes": "Shortlisted for Dec 2026; check Box wishlist PDF before ordering.",
        "source": "sandbox",
    },
    {
        "recipient": "Dad",
        "item": "Precision Pour-Over Coffee Scale",
        "budget_usd": 75.0,
        "spent_usd": 69.0,
        "status": "purchased",
        "year": 2025,
        "box_file_id": "sandbox_box_file_102",
        "notes": "Uses it every morning; loves minimalist matte black gear.",
        "source": "sandbox",
    },
    {
        "recipient": "Dad",
        "item": "Single-Origin Espresso Tasting Flight (3 Roasters)",
        "budget_usd": 65.0,
        "spent_usd": 62.0,
        "status": "wrapped",
        "year": 2026,
        "box_file_id": "sandbox_box_file_202",
        "notes": "Delivered Dec 24; receipt uploaded to Box /Holiday-2026/Receipts.",
        "source": "sandbox",
    },
    {
        "recipient": "Sister Maya",
        "item": "Analog Instant Film Camera + 2 Twin Packs",
        "budget_usd": 140.0,
        "spent_usd": 0.0,
        "status": "planned",
        "year": 2026,
        "box_file_id": "sandbox_box_file_203",
        "notes": "Mentioned wanting pastel film photography on winter trip.",
        "source": "sandbox",
    },
    {
        "recipient": "Team Secret Santa (Alex)",
        "item": "Low-Profile Tactile Keycap Set",
        "budget_usd": 45.0,
        "spent_usd": 42.0,
        "status": "delivered",
        "year": 2026,
        "box_file_id": "sandbox_box_file_204",
        "notes": "Handed over at Dec 23 holiday standup.",
        "source": "sandbox",
    },
]

SANDBOX_DOCUMENTS: list[dict[str, Any]] = [
    {
        "doc_id": "sandbox_box_file_201",
        "source": "sandbox",
        "title": "Holiday-2026-Gift-List.md",
        "folder": "/Holiday-2026",
        "summary": "Master gift ideas and per-person budget targets for Mom, Dad, Maya, and Team.",
        "tags": "gifts,budget,2026,mom,maya",
        "content_excerpt": "Mom: Cashmere travel wrap ($120 max). Maya: Analog instant camera ($140 max). Total 2026 cap: $370.",
        "box_file_id": "sandbox_box_file_201",
    },
    {
        "doc_id": "sandbox_box_file_202",
        "source": "sandbox",
        "title": "Receipt-Espresso-Flight-2026.pdf",
        "folder": "/Holiday-2026/Receipts",
        "summary": "Order confirmation for Dad's Single-Origin Espresso Flight ($62.00).",
        "tags": "receipt,dad,coffee,2026",
        "content_excerpt": "Roastery Collective Order #RC-8841 — 3x 250g whole bean tasting box, total $62.00 paid.",
        "box_file_id": "sandbox_box_file_202",
    },
    {
        "doc_id": "sandbox_box_file_101",
        "source": "sandbox",
        "title": "Holiday-2025-Retrospective.md",
        "folder": "/Holiday-2025",
        "summary": "Past gifts archive: Mom loved the ceramic matcha whisk set ($78.50); Dad loved the coffee scale ($69).",
        "tags": "archive,2025,mom,dad,matcha,coffee",
        "content_excerpt": "2025 winners: Mom — Ceramic Matcha Whisk Set + Uji Tin ($78.50). Dad — Precision Coffee Scale ($69.00).",
        "box_file_id": "sandbox_box_file_101",
    },
]


class MemoryStore:
    """Thread-safe SQLite store living on the Sprite's persistent disk."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._init_schema()
            self._record_boot()

    def _init_schema(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS agent_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS gifts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                recipient TEXT NOT NULL,
                item TEXT NOT NULL,
                budget_usd REAL NOT NULL DEFAULT 0.0,
                spent_usd REAL NOT NULL DEFAULT 0.0,
                status TEXT NOT NULL DEFAULT 'planned',
                year INTEGER NOT NULL DEFAULT 2026,
                box_file_id TEXT DEFAULT '',
                notes TEXT DEFAULT '',
                source TEXT NOT NULL DEFAULT 'user',
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS documents (
                doc_id TEXT PRIMARY KEY,
                source TEXT NOT NULL,
                title TEXT NOT NULL,
                folder TEXT NOT NULL DEFAULT '/',
                summary TEXT NOT NULL DEFAULT '',
                tags TEXT NOT NULL DEFAULT '',
                content_excerpt TEXT NOT NULL DEFAULT '',
                box_file_id TEXT DEFAULT '',
                synced_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS briefings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                date_str TEXT NOT NULL,
                mode TEXT NOT NULL,
                markdown TEXT NOT NULL,
                items_count INTEGER NOT NULL,
                total_budget_usd REAL NOT NULL,
                total_spent_usd REAL NOT NULL,
                box_upload_status TEXT NOT NULL DEFAULT 'not_uploaded'
            );

            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                action TEXT NOT NULL,
                provider TEXT NOT NULL,
                endpoint TEXT NOT NULL,
                mode TEXT NOT NULL,
                status TEXT NOT NULL,
                detail TEXT NOT NULL
            );
            """
        )
        self._conn.commit()

    def _record_boot(self) -> None:
        now = utc_now_iso()
        row = self._conn.execute(
            "SELECT value FROM agent_meta WHERE key = 'boot_count'"
        ).fetchone()
        boot_count = int(row["value"]) + 1 if row else 1
        self._conn.execute(
            "INSERT OR REPLACE INTO agent_meta(key, value) VALUES ('boot_count', ?)",
            (str(boot_count),),
        )
        self._conn.execute(
            "INSERT OR REPLACE INTO agent_meta(key, value) VALUES ('last_wake_at', ?)",
            (now,),
        )
        self._conn.execute(
            "INSERT OR IGNORE INTO agent_meta(key, value) VALUES ('first_boot_at', ?)",
            (now,),
        )
        self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def seed_sandbox_if_empty(self) -> bool:
        """Seed clearly labeled sandbox demo records only when DB has zero gifts/docs."""
        with self._lock:
            gift_cnt = self._conn.execute("SELECT COUNT(*) FROM gifts").fetchone()[0]
            doc_cnt = self._conn.execute("SELECT COUNT(*) FROM documents").fetchone()[0]
            if gift_cnt > 0 or doc_cnt > 0:
                return False
            now = utc_now_iso()
            for g in SANDBOX_GIFTS:
                self._conn.execute(
                    """
                    INSERT INTO gifts
                        (recipient, item, budget_usd, spent_usd, status, year, box_file_id, notes, source, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        g["recipient"],
                        g["item"],
                        g["budget_usd"],
                        g["spent_usd"],
                        g["status"],
                        g["year"],
                        g["box_file_id"],
                        g["notes"],
                        g["source"],
                        now,
                    ),
                )
            for d in SANDBOX_DOCUMENTS:
                self._conn.execute(
                    """
                    INSERT OR REPLACE INTO documents
                        (doc_id, source, title, folder, summary, tags, content_excerpt, box_file_id, synced_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        d["doc_id"],
                        d["source"],
                        d["title"],
                        d["folder"],
                        d["summary"],
                        d["tags"],
                        d["content_excerpt"],
                        d["box_file_id"],
                        now,
                    ),
                )
            self._conn.commit()
            return True

    def get_meta(self) -> dict[str, Any]:
        with self._lock:
            rows = self._conn.execute("SELECT key, value FROM agent_meta").fetchall()
            meta = {r["key"]: r["value"] for r in rows}
            counts = {
                "gifts": self._conn.execute("SELECT COUNT(*) FROM gifts").fetchone()[0],
                "documents": self._conn.execute("SELECT COUNT(*) FROM documents").fetchone()[0],
                "briefings": self._conn.execute("SELECT COUNT(*) FROM briefings").fetchone()[0],
                "audit_events": self._conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0],
            }
        return {
            "boot_count": int(meta.get("boot_count", "1")),
            "first_boot_at": meta.get("first_boot_at", ""),
            "last_wake_at": meta.get("last_wake_at", ""),
            "db_path": str(self.db_path),
            "counts": counts,
        }

    def list_gifts(self, year: int | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if year is not None:
                rows = self._conn.execute(
                    "SELECT * FROM gifts WHERE year = ? ORDER BY id DESC", (year,)
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM gifts ORDER BY year DESC, id DESC"
                ).fetchall()
        return [dict(r) for r in rows]

    def add_gift(
        self,
        *,
        recipient: str,
        item: str,
        budget_usd: float,
        spent_usd: float = 0.0,
        status: str = "planned",
        year: int = 2026,
        notes: str = "",
        source: str = "user",
        box_file_id: str = "",
    ) -> dict[str, Any]:
        now = utc_now_iso()
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO gifts
                    (recipient, item, budget_usd, spent_usd, status, year, box_file_id, notes, source, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    recipient.strip(),
                    item.strip(),
                    float(budget_usd),
                    float(spent_usd),
                    status.strip() or "planned",
                    int(year),
                    box_file_id,
                    notes.strip(),
                    source,
                    now,
                ),
            )
            self._conn.commit()
            row = self._conn.execute(
                "SELECT * FROM gifts WHERE id = ?", (cur.lastrowid,)
            ).fetchone()
        return dict(row)

    def upsert_document(
        self,
        *,
        doc_id: str,
        source: str,
        title: str,
        folder: str = "/",
        summary: str = "",
        tags: str = "",
        content_excerpt: str = "",
        box_file_id: str = "",
    ) -> dict[str, Any]:
        now = utc_now_iso()
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO documents
                    (doc_id, source, title, folder, summary, tags, content_excerpt, box_file_id, synced_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (doc_id, source, title, folder, summary, tags, content_excerpt, box_file_id, now),
            )
            self._conn.commit()
            row = self._conn.execute(
                "SELECT * FROM documents WHERE doc_id = ?", (doc_id,)
            ).fetchone()
        return dict(row)

    def list_documents(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM documents ORDER BY synced_at DESC, doc_id ASC"
            ).fetchall()
        return [dict(r) for r in rows]

    def save_briefing(
        self,
        *,
        date_str: str,
        mode: str,
        markdown: str,
        items_count: int,
        total_budget_usd: float,
        total_spent_usd: float,
        box_upload_status: str,
    ) -> dict[str, Any]:
        now = utc_now_iso()
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO briefings
                    (created_at, date_str, mode, markdown, items_count, total_budget_usd, total_spent_usd, box_upload_status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    now,
                    date_str,
                    mode,
                    markdown,
                    items_count,
                    total_budget_usd,
                    total_spent_usd,
                    box_upload_status,
                ),
            )
            self._conn.commit()
            row = self._conn.execute(
                "SELECT * FROM briefings WHERE id = ?", (cur.lastrowid,)
            ).fetchone()
        return dict(row)

    def latest_briefing(self) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM briefings ORDER BY id DESC LIMIT 1"
            ).fetchone()
        return dict(row) if row else None

    def log_audit(
        self,
        *,
        action: str,
        provider: str,
        endpoint: str,
        mode: str,
        status: str,
        detail: str,
    ) -> dict[str, Any]:
        now = utc_now_iso()
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO audit_log (ts, action, provider, endpoint, mode, status, detail)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (now, action, provider, endpoint, mode, status, detail),
            )
            self._conn.commit()
            row = self._conn.execute(
                "SELECT * FROM audit_log WHERE id = ?", (cur.lastrowid,)
            ).fetchone()
        return dict(row)

    def list_audit_log(self, limit: int = 25) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (int(limit),)
            ).fetchall()
        return [dict(r) for r in rows]
