"""Fly.io Sprites 2 Connector Gateway Client.

Follows the exact Sprites 2 specification:
  - Discovery HTTP endpoint inside a Sprite:
      GET http://sprite.internal/v1/gateway/list
      -> { "connections": [...], "restricted": [...], "available": [...] }
  - Discovery CLI fallback inside a Sprite:
      sprite-env connectors find <provider>
  - Calling a connected service from a Sprites 2 Sprite:
      http://sprite.internal/v1/gateway/<provider>/<connection_id>/<path>
      NO Authorization header — the Sprites gateway injects the off-Sprite credential!
  - Box connector:
      Read/write files via /2.0/folders/0/items, /2.0/search, /2.0/files/content (<= 50 MiB).
      Deletion and sharing changes are never forwarded by Box connector policy.
  - Pinecone connector:
      Sends X-Pinecone-Api-Version: 2026-10 for document/vector operations:
      /indexes, /indexes/<index>/query.

When running outside a Sprite (or when no connector is attached yet), cleanly enters
LOCAL_SANDBOX mode and labels all demo responses honestly — never fabricates live responses.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass
from typing import Any

from .config import Config


@dataclass
class ConnectorMatch:
    provider: str
    status: str  # "connected" | "restricted" | "available" | "sandbox" | "none"
    connection_id: str | None = None
    gateway_base_url: str | None = None
    access_reason: str | None = None
    manage_url: str | None = None
    next_step: str | None = None
    live: bool = False


class SpritesGatewayClient:
    """Zero-secret client for Fly.io Sprites 2 Connector Gateway."""

    def __init__(self, config: Config) -> None:
        self.config = config
        self._last_discovery: dict[str, Any] | None = None

    def _http_request(
        self,
        url: str,
        *,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        """Execute an HTTP request without EVER attaching an Authorization header."""
        req_headers = dict(headers or {})
        # Hard invariant: never send Authorization headers to the Sprites Connector Gateway
        for key in list(req_headers.keys()):
            if key.lower() == "authorization":
                raise ValueError("Authorization headers are forbidden for Sprites Connector Gateway calls")

        req = urllib.request.Request(url, data=body, headers=req_headers, method=method)
        with urllib.request.urlopen(req, timeout=self.config.gateway_timeout_s) as resp:
            return int(resp.status), dict(resp.headers.items()), resp.read()

    def discover(self) -> dict[str, Any]:
        """Query http://sprite.internal/v1/gateway/list (and sprite-env fallback)."""
        if self.config.mode == "sandbox":
            return self._sandbox_discovery("SPRITELY_MODE=sandbox explicitly selected")

        list_url = f"{self.config.gateway_base_url}/list"
        try:
            status, _, raw = self._http_request(list_url, headers={"Accept": "application/json"})
            if 200 <= status < 300:
                payload = json.loads(raw.decode("utf-8"))
                result = {
                    "runtime_mode": "live_sprites_gateway",
                    "gateway_reachable": True,
                    "gateway_list_url": list_url,
                    "connections": payload.get("connections", []),
                    "restricted": payload.get("restricted", []),
                    "available": payload.get("available", []),
                    "note": "Connected to Fly.io Sprites 2 internal connector gateway (zero keys on Sprite).",
                }
                self._last_discovery = result
                return result
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            http_err = str(exc)

        # Fallback: sprite-env connectors list (if running on a Sprite where HTTP check failed)
        cli_result = self._discover_via_cli()
        if cli_result is not None:
            self._last_discovery = cli_result
            return cli_result

        if self.config.mode == "live":
            return {
                "runtime_mode": "live_gateway_unreachable",
                "gateway_reachable": False,
                "gateway_list_url": list_url,
                "connections": [],
                "restricted": [],
                "available": [],
                "note": f"SPRITELY_MODE=live set, but {list_url} unreachable: {http_err}",
            }

        return self._sandbox_discovery(
            f"Sprites internal gateway ({list_url}) unreachable outside a Sprite; running honest LOCAL_SANDBOX mode."
        )

    def _discover_via_cli(self) -> dict[str, Any] | None:
        if not shutil.which("sprite-env"):
            return None
        try:
            proc = subprocess.run(
                ["sprite-env", "connectors", "list", "--json"],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                payload = json.loads(proc.stdout)
                return {
                    "runtime_mode": "live_sprites_cli",
                    "gateway_reachable": True,
                    "gateway_list_url": f"{self.config.gateway_base_url}/list",
                    "connections": payload.get("connections", []),
                    "restricted": payload.get("restricted", []),
                    "available": payload.get("available", []),
                    "note": "Discovered via sprite-env connectors list --json.",
                }
        except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
            return None
        return None

    def _sandbox_discovery(self, note: str) -> dict[str, Any]:
        return {
            "runtime_mode": "LOCAL_SANDBOX",
            "gateway_reachable": False,
            "gateway_list_url": f"{self.config.gateway_base_url}/list",
            "connections": [],
            "restricted": [],
            "available": [
                {
                    "provider": "box",
                    "display_name": "Box (Partner Prize: $1,500 Cash)",
                    "gateway_pattern": f"{self.config.gateway_base_url}/box/<connection_id>/2.0/...",
                    "setup_hint": "Add Box OAuth connector in Fly.io Dashboard -> Sprites -> Connectors and grant access to this Sprite.",
                },
                {
                    "provider": "pinecone",
                    "display_name": "Pinecone (Partner Prize: AirPods Pro 3)",
                    "gateway_pattern": f"{self.config.gateway_base_url}/pinecone/<connection_id>/indexes/...",
                    "setup_hint": "Add Pinecone API key connector in Fly.io Dashboard -> Sprites -> Connectors; uses X-Pinecone-Api-Version: 2026-10.",
                },
                {
                    "provider": "openrouter",
                    "display_name": "OpenRouter (Optional Managed Connector)",
                    "gateway_pattern": f"{self.config.gateway_base_url}/openrouter/<connection_id>/api/v1/...",
                    "setup_hint": "Optional — disabled by default to preserve $0 Free plan spend.",
                },
            ],
            "note": note,
        }

    def resolve_provider(self, provider: str, discovery: dict[str, Any] | None = None) -> ConnectorMatch:
        """Resolve a provider ('box', 'pinecone', 'openrouter') from Sprites 2 discovery."""
        disc = discovery or self.discover()
        target = provider.strip().lower()

        for conn in disc.get("connections", []):
            p = str(conn.get("provider", "")).lower()
            if p == target:
                conn_id = str(conn.get("id") or conn.get("connection_id") or "")
                gw = conn.get("gateway_base_url") or (
                    f"{self.config.gateway_base_url}/{target}/{conn_id}" if conn_id else None
                )
                return ConnectorMatch(
                    provider=target,
                    status="connected",
                    connection_id=conn_id or None,
                    gateway_base_url=gw.rstrip("/") if gw else None,
                    live=True,
                )

        for restr in disc.get("restricted", []):
            if str(restr.get("provider", "")).lower() == target:
                return ConnectorMatch(
                    provider=target,
                    status="restricted",
                    access_reason=str(restr.get("access_reason", "Denied by Sprite access policy")),
                    manage_url=str(restr.get("manage_url", "https://fly.io/dashboard")),
                    live=False,
                )

        if disc.get("runtime_mode") == "LOCAL_SANDBOX":
            return ConnectorMatch(
                provider=target,
                status="sandbox",
                next_step=f"Attach '{target}' connector in Fly.io Dashboard -> Sprites -> Connectors.",
                live=False,
            )

        for avail in disc.get("available", []):
            if str(avail.get("provider", "")).lower() == target:
                return ConnectorMatch(
                    provider=target,
                    status="available",
                    next_step=str(avail.get("setup_hint") or "Configure in Fly.io Dashboard -> Sprites -> Connectors."),
                    live=False,
                )

        return ConnectorMatch(provider=target, status="none", live=False)

    # --- Box Connector Operations (Partner Prize: $1,500 Cash) ---

    def box_list_folder(self, folder_id: str | None = None) -> dict[str, Any]:
        """List files in a Box folder through the Sprites 2 Box connector (no Authorization header)."""
        match = self.resolve_provider("box")
        fid = folder_id or self.config.box_folder_id
        if not match.live or not match.gateway_base_url:
            return {
                "live": False,
                "mode": "LOCAL_SANDBOX",
                "provider": "box",
                "status": match.status,
                "endpoint": f"{self.config.gateway_base_url}/box/<connection_id>/2.0/folders/{fid}/items",
                "entries": [],
                "message": "Box connector not attached in this environment; using SQLite sandbox mirror instead.",
            }

        url = f"{match.gateway_base_url}/2.0/folders/{urllib.parse.quote(fid)}/items?limit=50"
        try:
            status, _, raw = self._http_request(url, headers={"Accept": "application/json"})
            payload = json.loads(raw.decode("utf-8"))
            entries = [
                {
                    "id": str(e.get("id", "")),
                    "type": str(e.get("type", "file")),
                    "name": str(e.get("name", "")),
                }
                for e in payload.get("entries", [])
            ]
            return {
                "live": True,
                "mode": "LIVE_SPRITES_CONNECTOR",
                "provider": "box",
                "status": "connected",
                "http_status": status,
                "endpoint": url,
                "entries": entries,
            }
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            return {
                "live": True,
                "mode": "LIVE_SPRITES_CONNECTOR_ERROR",
                "provider": "box",
                "status": "error",
                "endpoint": url,
                "entries": [],
                "error": str(exc),
            }

    def box_upload_briefing(self, filename: str, markdown_text: str, folder_id: str | None = None) -> dict[str, Any]:
        """Upload a daily holiday briefing Markdown file to Box via Sprites Connector (<= 50 MiB)."""
        match = self.resolve_provider("box")
        fid = folder_id or self.config.box_folder_id
        if not match.live or not match.gateway_base_url:
            return {
                "live": False,
                "mode": "LOCAL_SANDBOX",
                "provider": "box",
                "uploaded": False,
                "filename": filename,
                "detail": "Sandbox mode: briefing saved to persistent Sprite SQLite disk (attach Box connector to auto-upload to Box).",
            }

        boundary = f"----SpritelyClaus{uuid.uuid4().hex}"
        attributes = json.dumps({"name": filename, "parent": {"id": fid}}).encode("utf-8")
        file_bytes = markdown_text.encode("utf-8")
        if len(file_bytes) > 45 * 1024 * 1024:
            raise ValueError("File exceeds Box connector 50 MiB upload limit")

        parts = [
            f"--{boundary}\r\n".encode("utf-8"),
            b'Content-Disposition: form-data; name="attributes"\r\n\r\n',
            attributes,
            f"\r\n--{boundary}\r\n".encode("utf-8"),
            f'Content-Disposition: form-data; name="file"; filename="{filename}"\r\n'.encode("utf-8"),
            b"Content-Type: text/markdown; charset=utf-8\r\n\r\n",
            file_bytes,
            f"\r\n--{boundary}--\r\n".encode("utf-8"),
        ]
        body = b"".join(parts)
        url = f"{match.gateway_base_url}/2.0/files/content"
        try:
            status, _, raw = self._http_request(
                url,
                method="POST",
                headers={
                    "Content-Type": f"multipart/form-data; boundary={boundary}",
                    "Accept": "application/json",
                },
                body=body,
            )
            parsed = json.loads(raw.decode("utf-8")) if raw else {}
            return {
                "live": True,
                "mode": "LIVE_SPRITES_CONNECTOR",
                "provider": "box",
                "uploaded": 200 <= status < 300,
                "http_status": status,
                "filename": filename,
                "box_response": parsed,
            }
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            return {
                "live": True,
                "mode": "LIVE_SPRITES_CONNECTOR_ERROR",
                "provider": "box",
                "uploaded": False,
                "filename": filename,
                "error": str(exc),
            }

    # --- Pinecone Connector Operations (Partner Prize: AirPods Pro 3) ---

    def pinecone_query(self, query_text: str, top_k: int = 5) -> dict[str, Any]:
        """Query Pinecone document/vector index via Sprites 2 connector with X-Pinecone-Api-Version: 2026-10."""
        match = self.resolve_provider("pinecone")
        if not match.live or not match.gateway_base_url:
            return {
                "live": False,
                "mode": "LOCAL_SANDBOX",
                "provider": "pinecone",
                "status": match.status,
                "matches": [],
                "message": "Pinecone connector not attached; using deterministic local TF-IDF memory retrieval.",
            }

        url = f"{match.gateway_base_url}/indexes/{urllib.parse.quote(self.config.pinecone_index)}/query"
        payload = json.dumps(
            {
                "query": {"inputs": {"text": query_text}, "top_k": top_k},
                "includeMetadata": True,
            }
        ).encode("utf-8")
        try:
            status, _, raw = self._http_request(
                url,
                method="POST",
                headers={
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                    "X-Pinecone-Api-Version": "2026-10",
                },
                body=payload,
            )
            data = json.loads(raw.decode("utf-8")) if raw else {}
            return {
                "live": True,
                "mode": "LIVE_SPRITES_CONNECTOR",
                "provider": "pinecone",
                "http_status": status,
                "endpoint": url,
                "matches": data.get("matches", []),
            }
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            return {
                "live": True,
                "mode": "LIVE_SPRITES_CONNECTOR_ERROR",
                "provider": "pinecone",
                "matches": [],
                "endpoint": url,
                "error": str(exc),
            }
