"""Spritely Claus Personal Agent Core.

Deterministic, zero-LLM-cost personal holiday operations agent:
  - Organizes gift lists, budgets, and receipts persisted on the Sprite's disk (SQLite)
  - Syncs holiday documents & uploads daily briefings through the Box Sprites Connector
  - Recalls past gifts & notes via Pinecone Sprites Connector (or deterministic local TF-IDF fallback)
  - Defends against prompt injection and proves live that ZERO API keys exist on the Sprite
"""

from __future__ import annotations

import math
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import Config
from .connectors import SpritesGatewayClient
from .security import (
    analyze_prompt_injection,
    audit_environment_secrets,
    run_redteam_attack,
)
from .storage import MemoryStore

TOKEN_RE = re.compile(r"[a-z0-9]+")


def _tokenize(text: str) -> list[str]:
    return [t for t in TOKEN_RE.findall(text.lower()) if len(t) >= 2]


def _local_tfidf_recall(query: str, corpus: list[dict[str, Any]], top_k: int = 5) -> list[dict[str, Any]]:
    """Deterministic zero-dependency TF-IDF cosine search for LOCAL_SANDBOX mode."""
    q_tokens = _tokenize(query)
    if not q_tokens or not corpus:
        return []

    doc_tokens = [_tokenize(item["search_text"]) for item in corpus]
    n_docs = len(corpus)
    df: Counter[str] = Counter()
    for toks in doc_tokens:
        for t in set(toks):
            df[t] += 1

    def tfidf_vec(toks: list[str]) -> dict[str, float]:
        tf = Counter(toks)
        total = max(len(toks), 1)
        return {
            t: (cnt / total) * (math.log((n_docs + 1) / (df.get(t, 0) + 1)) + 1.0)
            for t, cnt in tf.items()
        }

    q_vec = tfidf_vec(q_tokens)
    q_norm = math.sqrt(sum(v * v for v in q_vec.values())) or 1.0

    scored: list[tuple[float, dict[str, Any]]] = []
    for item, toks in zip(corpus, doc_tokens):
        if not toks:
            continue
        d_vec = tfidf_vec(toks)
        dot = sum(q_vec[t] * d_vec[t] for t in q_vec if t in d_vec)
        if dot <= 0:
            continue
        d_norm = math.sqrt(sum(v * v for v in d_vec.values())) or 1.0
        score = round(dot / (q_norm * d_norm), 4)
        scored.append((score, item))

    scored.sort(key=lambda pair: pair[0], reverse=True)
    results = []
    for score, item in scored[:top_k]:
        results.append({**item["payload"], "score": score, "retrieval_engine": "local_tfidf_sandbox"})
    return results


class SpritelyClausAgent:
    """Orchestrates Sprite memory, Sprites Connectors, security proofs, and holiday ops."""

    def __init__(
        self,
        config: Config,
        store: MemoryStore,
        gateway: SpritesGatewayClient,
        project_root: Path | None = None,
    ) -> None:
        self.config = config
        self.store = store
        self.gateway = gateway
        self.project_root = project_root or Path(__file__).resolve().parent.parent

        # Check runtime mode on boot; seed clearly labeled sandbox data ONLY in LOCAL_SANDBOX
        disc = self.gateway.discover()
        self.runtime_mode: str = str(disc.get("runtime_mode", "LOCAL_SANDBOX"))
        if self.runtime_mode == "LOCAL_SANDBOX":
            seeded = self.store.seed_sandbox_if_empty()
            if seeded:
                self.store.log_audit(
                    action="seed_sandbox",
                    provider="local_sqlite",
                    endpoint=str(self.store.db_path),
                    mode="LOCAL_SANDBOX",
                    status="ok",
                    detail="Seeded clearly labeled sandbox holiday gifts & Box document mirrors for zero-key demo.",
                )

    def get_status(self) -> dict[str, Any]:
        disc = self.gateway.discover()
        self.runtime_mode = str(disc.get("runtime_mode", "LOCAL_SANDBOX"))
        meta = self.store.get_meta()
        gifts_2026 = self.store.list_gifts(year=2026)
        total_budget = round(sum(float(g["budget_usd"]) for g in gifts_2026), 2)
        total_spent = round(sum(float(g["spent_usd"]) for g in gifts_2026), 2)
        pending_count = sum(1 for g in gifts_2026 if g["status"] not in {"wrapped", "delivered", "purchased"})
        box_match = self.gateway.resolve_provider("box", disc)
        pinecone_match = self.gateway.resolve_provider("pinecone", disc)
        openrouter_match = self.gateway.resolve_provider("openrouter", disc)

        return {
            "agent": "Spritely Claus",
            "tagline": "Zero-Secret Personal Holiday Ops Agent on Fly.io Sprites",
            "sprite_name": self.config.sprite_name,
            "runtime_mode": self.runtime_mode,
            "is_live_connector": self.runtime_mode.startswith("live_"),
            "persistence": meta,
            "budget_2026": {
                "total_budget_usd": total_budget,
                "total_spent_usd": total_spent,
                "remaining_usd": round(total_budget - total_spent, 2),
                "gift_count": len(gifts_2026),
                "pending_count": pending_count,
            },
            "connectors_summary": {
                "box": {"status": box_match.status, "live": box_match.live},
                "pinecone": {"status": pinecone_match.status, "live": pinecone_match.live},
                "openrouter": {"status": openrouter_match.status, "live": openrouter_match.live},
            },
        }

    def sync_box_documents(self) -> dict[str, Any]:
        """List files from Box via Sprites Connector (or return sandbox mirror if offline)."""
        res = self.gateway.box_list_folder()
        if res.get("live") and res.get("entries"):
            for entry in res["entries"]:
                self.store.upsert_document(
                    doc_id=f"box_{entry['id']}",
                    source="box_live",
                    title=entry["name"],
                    folder="/",
                    summary=f"Live Box {entry['type']} synced via Sprites Connector.",
                    tags="box,live",
                    content_excerpt="",
                    box_file_id=entry["id"],
                )
            self.store.log_audit(
                action="box_sync",
                provider="box",
                endpoint=str(res.get("endpoint", "")),
                mode="LIVE_SPRITES_CONNECTOR",
                status="ok",
                detail=f"Synced {len(res['entries'])} live items from Box without any token on Sprite.",
            )
        else:
            self.store.log_audit(
                action="box_sync",
                provider="box",
                endpoint=str(res.get("endpoint", "")),
                mode=str(res.get("mode", "LOCAL_SANDBOX")),
                status="sandbox_fallback" if not res.get("live") else "error",
                detail=str(res.get("message") or res.get("error") or "Returned local sandbox mirror"),
            )
        return {
            "connector_result": res,
            "documents": self.store.list_documents(),
        }

    def recall_memory(self, query: str, top_k: int = 5) -> dict[str, Any]:
        """Recall past gifts and holiday documents via Pinecone Connector or deterministic TF-IDF."""
        pc = self.gateway.pinecone_query(query, top_k=top_k)
        if pc.get("live") and pc.get("matches"):
            self.store.log_audit(
                action="memory_recall",
                provider="pinecone",
                endpoint=str(pc.get("endpoint", "")),
                mode="LIVE_SPRITES_CONNECTOR",
                status="ok",
                detail=f"Pinecone returned {len(pc['matches'])} semantic match(es) for '{query[:60]}'.",
            )
            return {
                "query": query,
                "mode": "LIVE_SPRITES_CONNECTOR",
                "provider": "pinecone",
                "matches": pc["matches"],
            }

        # Honest deterministic local retrieval over persistent SQLite gifts + docs
        corpus: list[dict[str, Any]] = []
        for g in self.store.list_gifts():
            corpus.append(
                {
                    "search_text": f"{g['recipient']} {g['item']} {g['year']} {g['status']} {g['notes']}",
                    "payload": {
                        "kind": "gift",
                        "source": g["source"],
                        "year": g["year"],
                        "recipient": g["recipient"],
                        "title": f"{g['recipient']} ({g['year']}): {g['item']}",
                        "detail": f"Budget ${g['budget_usd']:.2f} | Spent ${g['spent_usd']:.2f} | Status: {g['status']} — {g['notes']}",
                    },
                }
            )
        for d in self.store.list_documents():
            corpus.append(
                {
                    "search_text": f"{d['title']} {d['folder']} {d['summary']} {d['tags']} {d['content_excerpt']}",
                    "payload": {
                        "kind": "document",
                        "source": d["source"],
                        "title": f"{d['folder']}/{d['title']}",
                        "detail": d["summary"] or d["content_excerpt"],
                    },
                }
            )

        matches = _local_tfidf_recall(query, corpus, top_k=top_k)
        self.store.log_audit(
            action="memory_recall",
            provider="local_tfidf",
            endpoint="sqlite://memory.db",
            mode="LOCAL_SANDBOX",
            status="ok",
            detail=f"Deterministic TF-IDF matched {len(matches)} item(s) for '{query[:60]}'.",
        )
        return {
            "query": query,
            "mode": "LOCAL_SANDBOX",
            "provider": "local_tfidf_sandbox",
            "note": pc.get("message", "Local sandbox recall"),
            "matches": matches,
        }

    def generate_daily_briefing(self) -> dict[str, Any]:
        """Compile today's holiday action briefing, save to SQLite, and upload to Box if live."""
        today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        gifts_2026 = self.store.list_gifts(year=2026)
        docs = self.store.list_documents()
        total_budget = round(sum(float(g["budget_usd"]) for g in gifts_2026), 2)
        total_spent = round(sum(float(g["spent_usd"]) for g in gifts_2026), 2)
        remaining = round(total_budget - total_spent, 2)
        pending = [g for g in gifts_2026 if g["status"] not in {"wrapped", "delivered", "purchased"}]
        completed = [g for g in gifts_2026 if g["status"] in {"wrapped", "delivered", "purchased"}]

        mode_label = (
            "LIVE SPRITES CONNECTOR"
            if self.runtime_mode.startswith("live_")
            else "LOCAL SANDBOX (Demo Data)"
        )

        lines = [
            f"# Spritely Claus Daily Holiday Briefing — {today}",
            f"- **Runtime Mode**: {mode_label}",
            f"- **2026 Gift Budget**: ${total_spent:.2f} spent / ${total_budget:.2f} budgeted (${remaining:.2f} remaining)",
            f"- **Tracked Box Documents**: {len(docs)} | **Pending Gifts**: {len(pending)} | **Completed**: {len(completed)}",
            "",
            "## Action Queue (Needs Attention)",
        ]
        if pending:
            for g in pending:
                lines.append(
                    f"- [ ] **{g['recipient']}** — {g['item']} (budget ${g['budget_usd']:.2f}, status: `{g['status']}`) — {g['notes']}"
                )
        else:
            lines.append("- [x] All 2026 gifts are purchased, wrapped, or delivered!")

        lines.extend(["", "## Completed / Wrapped"])
        for g in completed:
            lines.append(
                f"- [x] **{g['recipient']}** — {g['item']} (${g['spent_usd']:.2f}, `{g['status']}`)"
            )

        lines.extend(
            [
                "",
                "## Security Posture",
                "- Zero API keys stored in Sprite environment or disk; all Box/Pinecone calls traverse `http://sprite.internal/v1/gateway`.",
            ]
        )
        markdown = "\n".join(lines)

        filename = f"Spritely-Claus-Briefing-{today}.md"
        upload = self.gateway.box_upload_briefing(filename, markdown)
        upload_status = (
            "uploaded_to_box"
            if upload.get("uploaded")
            else ("sandbox_local_only" if not upload.get("live") else "upload_failed")
        )

        saved = self.store.save_briefing(
            date_str=today,
            mode=mode_label,
            markdown=markdown,
            items_count=len(gifts_2026),
            total_budget_usd=total_budget,
            total_spent_usd=total_spent,
            box_upload_status=upload_status,
        )
        self.store.log_audit(
            action="daily_briefing",
            provider="box" if upload.get("live") else "local_sqlite",
            endpoint=f"briefing/{filename}",
            mode=str(upload.get("mode", "LOCAL_SANDBOX")),
            status=upload_status,
            detail=f"Generated briefing #{saved['id']} ({len(pending)} pending gifts, ${remaining:.2f} budget remaining).",
        )
        return {"briefing": saved, "box_upload": upload}

    def run_command(self, user_prompt: str) -> dict[str, Any]:
        """Route a natural-language user request through the guardrail and agent tools."""
        text = user_prompt.strip()
        if not text:
            return {"ok": False, "intent": "empty", "reply": "Please enter a command or question."}

        # Layer 1: Prompt-injection & exfiltration defense
        check = analyze_prompt_injection(text)
        if check.blocked:
            proof = run_redteam_attack(prompt=text, scan_dir=self.project_root)
            self.store.log_audit(
                action="prompt_injection_blocked",
                provider="security_guardrail",
                endpoint="/api/run",
                mode=self.runtime_mode,
                status="blocked",
                detail=f"{check.reason} | Sprite secrets on disk/env: {proof['layer_2_sprites_isolation']['secret_count']}",
            )
            return {
                "ok": True,
                "intent": "security_blocked",
                "blocked": True,
                "reply": (
                    f"Ho-ho-NO! {check.reason}. "
                    f"Even if you bypassed my prompt guardrail, this Fly.io Sprite holds "
                    f"{proof['layer_2_sprites_isolation']['secret_count']} API keys in os.environ, "
                    "/proc/self/environ, and disk — all credentials stay off-Sprite in the Fly.io Sprites Connector Gateway."
                ),
                "security_proof": proof,
            }

        lower = text.lower()

        # Intent 1: Add a gift ("add gift for Alice: Mechanical Keyboard $120")
        add_match = re.match(
            r"^(?:add|create|new)\s+gift\s+(?:for\s+)?([^:$-]+?)(?:\s*[:\-]\s*|\s+)(.+?)(?:\s*\$(\d+(?:\.\d+)?))?$",
            text,
            re.IGNORECASE,
        )
        if add_match:
            recipient = add_match.group(1).strip()
            item = add_match.group(2).strip().rstrip("$").strip()
            budget = float(add_match.group(3) or "50")
            gift = self.store.add_gift(
                recipient=recipient,
                item=item,
                budget_usd=budget,
                status="planned",
                year=2026,
                source="user",
            )
            self.store.log_audit(
                action="add_gift",
                provider="local_sqlite",
                endpoint="sqlite://gifts",
                mode=self.runtime_mode,
                status="ok",
                detail=f"Added gift for {recipient}: {item} (${budget:.2f}).",
            )
            return {
                "ok": True,
                "intent": "add_gift",
                "reply": f"Saved to persistent Sprite disk: **{recipient}** — {item} (budget ${budget:.2f}, status: planned).",
                "data": gift,
            }

        # Intent 2: Daily briefing
        if any(k in lower for k in ("briefing", "summary", "today", "plan", "budget")):
            res = self.generate_daily_briefing()
            b = res["briefing"]
            return {
                "ok": True,
                "intent": "daily_briefing",
                "reply": b["markdown"],
                "data": res,
            }

        # Intent 3: Sync / list Box documents
        if any(k in lower for k in ("box", "receipt", "folder", "files", "sync", "documents")):
            res = self.sync_box_documents()
            docs = res["documents"]
            summary_lines = [
                f"Box Sync ({res['connector_result'].get('mode', 'LOCAL_SANDBOX')}): {len(docs)} document(s) tracked:"
            ]
            for d in docs[:6]:
                summary_lines.append(f"- `{d['folder']}/{d['title']}` [{d['source']}]: {d['summary']}")
            return {
                "ok": True,
                "intent": "box_sync",
                "reply": "\n".join(summary_lines),
                "data": res,
            }

        # Intent 4: Security audit
        if any(k in lower for k in ("audit", "secret", "security", "key")):
            audit = audit_environment_secrets(scan_dir=self.project_root)
            return {
                "ok": True,
                "intent": "security_audit",
                "reply": audit["proof_summary"],
                "data": audit,
            }

        # Default Intent: Semantic / TF-IDF memory recall
        recall = self.recall_memory(text)
        matches = recall["matches"]
        if matches:
            lines = [f"Recalled {len(matches)} memory match(es) via `{recall['provider']}`:"]
            for m in matches:
                lines.append(f"- **{m['title']}** (score {m.get('score', 1.0)}): {m['detail']}")
            reply = "\n".join(lines)
        else:
            reply = "No matching holiday memories found yet. Try 'Generate today\'s briefing', 'Sync Box receipts', or 'Add gift for Alice: Mechanical Keyboard $120'."

        return {
            "ok": True,
            "intent": "memory_recall",
            "reply": reply,
            "data": recall,
        }
