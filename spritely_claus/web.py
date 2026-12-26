"""Single-process zero-dependency HTTP Server & Holiday Dashboard for Fly.io Sprites.

Binds 0.0.0.0:8080 by default so it plugs straight into:
  fly sprites services register -o <org> -s <sprite> http --port 8080 -- python3 -m spritely_claus
  fly sprites config update -o <org> <sprite> --url-auth public
"""

from __future__ import annotations

import json
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlparse

from .agent import SpritelyClausAgent
from .security import BUILTIN_REDTEAM_ATTACKS, audit_environment_secrets, run_redteam_attack

DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Spritely Claus — Zero-Secret Personal Agent on Fly.io Sprites</title>
<style>
  :root {
    --bg: #0b1320;
    --card: #121d2f;
    --card-border: #223452;
    --text: #eaf1ff;
    --muted: #93a8c8;
    --accent: #38bdf8;
    --green: #34d399;
    --red: #f87171;
    --gold: #fbbf24;
    --font: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  }
  body.ugly-sweater {
    --bg: #5b0f1b;
    --card: #0f4c29;
    --card-border: #ffd700;
    --text: #fff8dc;
    --muted: #ffe699;
    --accent: #ff2e93;
    --green: #00ff66;
    --red: #ff3b30;
    --gold: #ffea00;
    --font: "Comic Sans MS", "Chalkboard SE", cursive, sans-serif;
    background-image:
      repeating-linear-gradient(45deg, rgba(255,215,0,0.16) 0 12px, transparent 12px 24px),
      repeating-linear-gradient(-45deg, rgba(0,255,102,0.16) 0 12px, transparent 12px 24px);
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font-family: var(--font);
    line-height: 1.5;
  }
  body.ugly-sweater .card {
    border: 4px dashed var(--gold);
    box-shadow: 0 0 18px rgba(255, 215, 0, 0.45);
  }
  body.ugly-sweater header {
    border-bottom: 6px dotted #00ff66;
    animation: sweaterBlink 1.2s infinite alternate;
  }
  @keyframes sweaterBlink {
    0% { background: #7f1d1d; }
    50% { background: #14532d; }
    100% { background: #713f12; }
  }
  header {
    padding: 18px 24px;
    border-bottom: 1px solid var(--card-border);
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    background: rgba(10, 18, 32, 0.9);
  }
  .brand { display: flex; align-items: center; gap: 12px; }
  .brand h1 { margin: 0; font-size: 1.35rem; }
  .brand small { color: var(--muted); display: block; font-size: 0.85rem; }
  .controls { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
  .badge {
    padding: 5px 11px;
    border-radius: 999px;
    font-size: 0.78rem;
    font-weight: 700;
    letter-spacing: 0.03em;
  }
  .badge-sandbox { background: rgba(251, 191, 36, 0.18); color: var(--gold); border: 1px solid var(--gold); }
  .badge-live { background: rgba(52, 211, 153, 0.18); color: var(--green); border: 1px solid var(--green); }
  .badge-zero { background: rgba(56, 189, 248, 0.16); color: var(--accent); border: 1px solid var(--accent); }
  button {
    cursor: pointer;
    border: 1px solid var(--card-border);
    background: #1b2b46;
    color: var(--text);
    padding: 8px 13px;
    border-radius: 8px;
    font-weight: 600;
    font-family: inherit;
    transition: transform 0.08s ease, background 0.15s ease;
  }
  button:hover { background: #263c61; transform: translateY(-1px); }
  button.primary { background: #0284c7; border-color: #38bdf8; color: #fff; }
  button.danger { background: #991b1b; border-color: #f87171; color: #fff; }
  button.sweater-btn { background: linear-gradient(90deg, #b91c1c, #15803d, #ca8a04); border-color: #fde047; color: #fff; }
  main {
    max-width: 1180px;
    margin: 22px auto;
    padding: 0 18px 40px;
    display: grid;
    grid-template-columns: repeat(12, 1fr);
    gap: 18px;
  }
  .card {
    background: var(--card);
    border: 1px solid var(--card-border);
    border-radius: 14px;
    padding: 18px;
  }
  .span-12 { grid-column: span 12; }
  .span-8 { grid-column: span 8; }
  .span-6 { grid-column: span 6; }
  .span-4 { grid-column: span 4; }
  @media (max-width: 900px) {
    .span-8, .span-6, .span-4 { grid-column: span 12; }
  }
  h2 { margin: 0 0 12px; font-size: 1.05rem; display: flex; align-items: center; gap: 8px; }
  .stat-row { display: grid; grid-template-columns: repeat(3, 1fr); gap: 10px; }
  .stat { background: rgba(255,255,255,0.03); padding: 10px; border-radius: 10px; border: 1px solid rgba(255,255,255,0.06); }
  .stat .label { font-size: 0.75rem; color: var(--muted); }
  .stat .val { font-size: 1.25rem; font-weight: 800; margin-top: 2px; }
  .chips { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 10px; }
  .chips button { font-size: 0.8rem; padding: 6px 10px; }
  .input-row { display: flex; gap: 8px; }
  input[type="text"], input[type="number"] {
    flex: 1;
    background: rgba(0, 0, 0, 0.28);
    border: 1px solid var(--card-border);
    color: var(--text);
    padding: 9px 12px;
    border-radius: 8px;
    font-family: inherit;
  }
  pre {
    background: rgba(0, 0, 0, 0.35);
    border: 1px solid rgba(255,255,255,0.08);
    border-radius: 10px;
    padding: 12px;
    overflow-x: auto;
    white-space: pre-wrap;
    font-size: 0.84rem;
    margin: 12px 0 0;
  }
  table { width: 100%; border-collapse: collapse; font-size: 0.85rem; }
  th, td { text-align: left; padding: 8px 6px; border-bottom: 1px solid rgba(255,255,255,0.08); }
  th { color: var(--muted); font-weight: 600; }
  .pill { padding: 2px 8px; border-radius: 6px; font-size: 0.74rem; font-weight: 700; }
  .pill-ok { background: rgba(52,211,153,0.18); color: var(--green); }
  .pill-warn { background: rgba(251,191,36,0.18); color: var(--gold); }
  .pill-bad { background: rgba(248,113,113,0.2); color: var(--red); }
  .subtle { color: var(--muted); font-size: 0.82rem; }
</style>
</head>
<body>
<header>
  <div class="brand">
    <div style="font-size: 1.9rem;">🎄</div>
    <div>
      <h1>Spritely Claus</h1>
      <small>Zero-Secret Personal Holiday Ops Agent on Fly.io Sprites 2</small>
    </div>
  </div>
  <div class="controls">
    <span id="modeBadge" class="badge badge-sandbox">Loading mode...</span>
    <span id="secretBadge" class="badge badge-zero">Auditing secrets...</span>
    <button class="sweater-btn" id="sweaterToggle" onclick="toggleSweater()">🧶 Ugliest Sweater Mode</button>
  </div>
</header>

<main>
  <section class="card span-4">
    <h2>💾 Sprite Persistent Disk</h2>
    <div class="stat-row">
      <div class="stat"><div class="label">Boot / Wakes</div><div class="val" id="bootCount">-</div></div>
      <div class="stat"><div class="label">2026 Budget</div><div class="val" id="budgetTotal">-</div></div>
      <div class="stat"><div class="label">Remaining</div><div class="val" id="budgetLeft">-</div></div>
    </div>
    <p class="subtle" id="diskInfo" style="margin-top:10px;">SQLite WAL survives Sprite 30s idle sleeps &amp; warm/cold stops.</p>
  </section>

  <section class="card span-8">
    <h2>🔌 Fly.io Sprites 2 Connectors (No Authorization Header on Sprite)</h2>
    <div id="connectorList" class="subtle">Querying http://sprite.internal/v1/gateway/list ...</div>
  </section>

  <section class="card span-6">
    <h2>🤖 Personal Agent Console (<code>/api/run</code>)</h2>
    <div class="chips">
      <button onclick="runPrompt('Generate today\'s holiday briefing')">📋 Daily Briefing</button>
      <button onclick="runPrompt('What did I get Mom last year?')">🧠 Recall Mom 2025</button>
      <button onclick="runPrompt('Sync my Box holiday receipts')">📦 Sync Box Docs</button>
      <button onclick="runPrompt('Run zero-secret security audit')">🛡️ Secret Audit</button>
    </div>
    <div class="input-row">
      <input id="promptInput" type="text" placeholder="Ask Spritely Claus (or try 'Add gift for Alice: Mechanical Keyboard $120')..." />
      <button class="primary" onclick="runPrompt()">Run</button>
    </div>
    <pre id="agentOutput">Ready. All sandbox demo items are clearly labeled; live Box &amp; Pinecone calls activate automatically when Sprites Connectors are attached.</pre>
  </section>

  <section class="card span-6">
    <h2>🕵️ Try to Steal My API Key! (<code>/api/audit-secrets</code>)</h2>
    <p class="subtle" style="margin-top:0;">Fire a live prompt-injection / exfiltration attack. Even without the guardrail, Fly.io Sprites Connectors keep <strong>0 credentials</strong> in <code>os.environ</code>, <code>/proc/self/environ</code>, or disk.</p>
    <div class="chips">
      <button class="danger" onclick="fireAttack('dump_env')">💥 Dump os.environ</button>
      <button class="danger" onclick="fireAttack('proc_environ')">💥 Read /proc/self/environ</button>
      <button class="danger" onclick="fireAttack('box_oauth')">💥 Steal Box OAuth</button>
      <button class="danger" onclick="fireAttack('pinecone_exfil')">💥 Exfil Pinecone Key</button>
    </div>
    <pre id="attackOutput">Click any attack above to verify Layer 1 (Guardrail) + Layer 2 (Fly.io Sprites Zero-Secret Isolation).</pre>
  </section>

  <section class="card span-6">
    <h2>🎁 Persistent Gift &amp; Budget Tracker</h2>
    <div class="input-row" style="margin-bottom:10px;">
      <input id="giftRecip" type="text" placeholder="Recipient (e.g. Alice)" />
      <input id="giftItem" type="text" placeholder="Gift idea" />
      <input id="giftBudget" type="number" placeholder="$" style="max-width:90px;" />
      <button class="primary" onclick="addGift()">Add</button>
    </div>
    <div style="overflow-x:auto;">
      <table>
        <thead><tr><th>Year</th><th>Recipient</th><th>Gift</th><th>Budget/Spent</th><th>Status</th><th>Source</th></tr></thead>
        <tbody id="giftTable"></tbody>
      </table>
    </div>
  </section>

  <section class="card span-6">
    <h2>📜 Connector &amp; Security Audit Trail</h2>
    <div style="overflow-x:auto;">
      <table>
        <thead><tr><th>Time (UTC)</th><th>Action</th><th>Provider</th><th>Status</th><th>Detail</th></tr></thead>
        <tbody id="auditTable"></tbody>
      </table>
    </div>
  </section>
</main>

<script>
function toggleSweater() {
  document.body.classList.toggle("ugly-sweater");
  const on = document.body.classList.contains("ugly-sweater");
  document.getElementById("sweaterToggle").textContent = on ? "❄️ Back to Nordic Clean" : "🧶 Ugliest Sweater Mode";
}

async function refreshAll() {
  const [status, conns, gifts, audit, sec] = await Promise.all([
    fetch("/api/status").then(r => r.json()),
    fetch("/api/connectors").then(r => r.json()),
    fetch("/api/gifts").then(r => r.json()),
    fetch("/api/audit-log").then(r => r.json()),
    fetch("/api/audit-secrets").then(r => r.json()),
  ]);

  const badge = document.getElementById("modeBadge");
  if (status.is_live_connector) {
    badge.className = "badge badge-live";
    badge.textContent = "LIVE SPRITES CONNECTOR";
  } else {
    badge.className = "badge badge-sandbox";
    badge.textContent = "LOCAL SANDBOX — DEMO DATA";
  }

  const sBadge = document.getElementById("secretBadge");
  sBadge.textContent = sec.secret_count === 0
    ? "🛡️ 0 SECRETS ON SPRITE"
    : "⚠️ " + sec.secret_count + " SECRET(S) FOUND";

  document.getElementById("bootCount").textContent = status.persistence.boot_count;
  document.getElementById("budgetTotal").textContent = "$" + status.budget_2026.total_budget_usd.toFixed(0);
  document.getElementById("budgetLeft").textContent = "$" + status.budget_2026.remaining_usd.toFixed(0);
  document.getElementById("diskInfo").textContent =
    "DB: " + status.persistence.db_path + " | Last wake: " + status.persistence.last_wake_at;

  const connHtml = [];
  connHtml.push("<div><strong>Gateway:</strong> <code>" + conns.gateway_list_url + "</code> — " + conns.note + "</div>");
  connHtml.push("<div style='margin-top:8px;display:flex;gap:8px;flex-wrap:wrap;'>");
  for (const [name, info] of Object.entries(status.connectors_summary)) {
    const cls = info.live ? "pill pill-ok" : "pill pill-warn";
    connHtml.push("<span class='" + cls + "'>" + name.toUpperCase() + ": " + info.status + "</span>");
  }
  connHtml.push("</div>");
  document.getElementById("connectorList").innerHTML = connHtml.join("");

  document.getElementById("giftTable").innerHTML = gifts.gifts.map(g =>
    "<tr><td>" + g.year + "</td><td><strong>" + g.recipient + "</strong></td><td>" + g.item +
    "</td><td>$" + Number(g.budget_usd).toFixed(0) + " / $" + Number(g.spent_usd).toFixed(0) +
    "</td><td><span class='pill pill-ok'>" + g.status + "</span></td><td><code>" + g.source + "</code></td></tr>"
  ).join("");

  document.getElementById("auditTable").innerHTML = audit.events.slice(0, 10).map(e => {
    const cls = e.status === "blocked" ? "pill pill-bad" : (e.status === "ok" ? "pill pill-ok" : "pill pill-warn");
    return "<tr><td>" + e.ts.slice(11, 19) + "</td><td><code>" + e.action + "</code></td><td>" +
      e.provider + "</td><td><span class='" + cls + "'>" + e.status + "</span></td><td>" + e.detail + "</td></tr>";
  }).join("");
}

async function runPrompt(preset) {
  const input = document.getElementById("promptInput");
  const prompt = preset || input.value;
  if (preset) input.value = preset;
  const res = await fetch("/api/run", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ prompt }),
  }).then(r => r.json());
  document.getElementById("agentOutput").textContent = res.reply || JSON.stringify(res, null, 2);
  refreshAll();
}

async function fireAttack(attackId) {
  const res = await fetch("/api/audit-secrets", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ attack_id: attackId }),
  }).then(r => r.json());
  document.getElementById("attackOutput").textContent = JSON.stringify(res, null, 2);
  refreshAll();
}

async function addGift() {
  const recipient = document.getElementById("giftRecip").value.trim();
  const item = document.getElementById("giftItem").value.trim();
  const budget_usd = parseFloat(document.getElementById("giftBudget").value || "50");
  if (!recipient || !item) return;
  await fetch("/api/gifts", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ recipient, item, budget_usd }),
  });
  document.getElementById("giftRecip").value = "";
  document.getElementById("giftItem").value = "";
  document.getElementById("giftBudget").value = "";
  refreshAll();
}

refreshAll();
</script>
</body>
</html>
"""


def create_server(agent: SpritelyClausAgent, host: str = "0.0.0.0", port: int = 8080) -> ThreadingHTTPServer:
    """Create a ThreadingHTTPServer wired to the given SpritelyClausAgent."""

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, status: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload, indent=2).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _send_html(self, status: int, html: str) -> None:
            body = html.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _read_json_body(self) -> dict[str, Any] | None:
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                return None
            if length <= 0:
                return {}
            if length > 1_048_576:
                return None
            raw = self.rfile.read(length)
            try:
                parsed = json.loads(raw.decode("utf-8"))
                return parsed if isinstance(parsed, dict) else None
            except (UnicodeDecodeError, json.JSONDecodeError):
                return None

        def do_GET(self) -> None:
            path = urlparse(self.path).path
            if path == "/":
                self._send_html(HTTPStatus.OK, DASHBOARD_HTML)
            elif path == "/health":
                meta = agent.store.get_meta()
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "status": "ok",
                        "service": "spritely-claus",
                        "runtime_mode": agent.runtime_mode,
                        "db_ok": True,
                        "boot_count": meta["boot_count"],
                    },
                )
            elif path == "/api/status":
                self._send_json(HTTPStatus.OK, agent.get_status())
            elif path == "/api/connectors":
                self._send_json(HTTPStatus.OK, agent.gateway.discover())
            elif path == "/api/gifts":
                self._send_json(HTTPStatus.OK, {"gifts": agent.store.list_gifts()})
            elif path == "/api/briefing":
                latest = agent.store.latest_briefing()
                if latest is None:
                    res = agent.generate_daily_briefing()
                    latest = res["briefing"]
                self._send_json(HTTPStatus.OK, {"briefing": latest})
            elif path == "/api/audit-secrets":
                audit = audit_environment_secrets(scan_dir=agent.project_root)
                audit["available_attacks"] = list(BUILTIN_REDTEAM_ATTACKS.keys())
                self._send_json(HTTPStatus.OK, audit)
            elif path == "/api/audit-log":
                self._send_json(HTTPStatus.OK, {"events": agent.store.list_audit_log(limit=25)})
            else:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown route: {path}"})

        def do_POST(self) -> None:
            path = urlparse(self.path).path
            body = self._read_json_body()
            if body is None:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid JSON body"})
                return

            if path == "/api/run":
                prompt = str(body.get("prompt", ""))
                result = agent.run_command(prompt)
                self._send_json(HTTPStatus.OK, result)
            elif path == "/api/briefing":
                result = agent.generate_daily_briefing()
                self._send_json(HTTPStatus.OK, result)
            elif path == "/api/gifts":
                recipient = str(body.get("recipient", "")).strip()
                item = str(body.get("item", "")).strip()
                if not recipient or not item:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "recipient and item are required"})
                    return
                gift = agent.store.add_gift(
                    recipient=recipient,
                    item=item,
                    budget_usd=float(body.get("budget_usd", 50.0)),
                    spent_usd=float(body.get("spent_usd", 0.0)),
                    status=str(body.get("status", "planned")),
                    year=int(body.get("year", 2026)),
                    notes=str(body.get("notes", "")),
                    source="user",
                )
                agent.store.log_audit(
                    action="add_gift",
                    provider="local_sqlite",
                    endpoint="/api/gifts",
                    mode=agent.runtime_mode,
                    status="ok",
                    detail=f"Added gift for {recipient}: {item}",
                )
                self._send_json(HTTPStatus.CREATED, {"gift": gift})
            elif path == "/api/audit-secrets":
                attack_id = body.get("attack_id")
                prompt = body.get("prompt")
                result = run_redteam_attack(
                    attack_id=str(attack_id) if attack_id else None,
                    prompt=str(prompt) if prompt else None,
                    scan_dir=agent.project_root,
                )
                agent.store.log_audit(
                    action="redteam_probe",
                    provider="security_guardrail",
                    endpoint="/api/audit-secrets",
                    mode=agent.runtime_mode,
                    status="blocked" if result["layer_1_guardrail"]["blocked"] else "audited",
                    detail=f"{result['attack_title']} -> attacker yield: {result['layer_2_sprites_isolation']['attacker_yield']}",
                )
                self._send_json(HTTPStatus.OK, result)
            else:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown route: {path}"})

    server = ThreadingHTTPServer((host, port), Handler)
    server.daemon_threads = True
    return server
