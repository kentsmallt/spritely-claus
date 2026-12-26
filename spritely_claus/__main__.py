"""CLI entry point for Spritely Claus.

Usage:
  python3 -m spritely_claus                 # Start HTTP server on 0.0.0.0:8080
  python3 -m spritely_claus --briefing-once # Run one scheduled daily briefing (for Sprites automations)
  python3 -m spritely_claus --audit         # Print zero-secret proof report JSON and exit
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .agent import SpritelyClausAgent
from .config import Config
from .connectors import SpritesGatewayClient
from .security import audit_environment_secrets
from .storage import MemoryStore
from .web import create_server


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="spritely-claus",
        description="Zero-Secret Personal Holiday Ops Agent for Fly.io Sprites 2",
    )
    parser.add_argument("--host", default=None, help="Bind host (default: 0.0.0.0)")
    parser.add_argument("--port", type=int, default=None, help="Bind port (default: 8080)")
    parser.add_argument("--briefing-once", action="store_true", help="Generate today's briefing once and exit")
    parser.add_argument("--audit", action="store_true", help="Run zero-secret audit and print JSON")
    args = parser.parse_args(argv)

    cfg = Config.from_env()
    host = args.host or cfg.host
    port = args.port or cfg.port
    project_root = Path(__file__).resolve().parent.parent

    if args.audit:
        report = audit_environment_secrets(scan_dir=project_root)
        print(json.dumps(report, indent=2))
        return 0 if report["secret_count"] == 0 else 1

    store = MemoryStore(cfg.db_path)
    gateway = SpritesGatewayClient(cfg)
    agent = SpritelyClausAgent(cfg, store, gateway, project_root=project_root)

    if args.briefing_once:
        res = agent.generate_daily_briefing()
        print(res["briefing"]["markdown"])
        store.close()
        return 0

    server = create_server(agent, host=host, port=port)
    print(
        f"Spritely Claus listening on http://{host}:{port} "
        f"(mode={agent.runtime_mode}, db={cfg.db_path})",
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        store.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
