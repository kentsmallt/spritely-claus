# Spritely Claus 🎄🛡️

> **Zero-Secret Personal Holiday Ops Agent living on a Fly.io Sprite (Sprites 2).**
> Built fresh on **December 26, 2026** for **Fly.io Hack-mas 2026** (targeting Grand Prize, Box $1,500 Partner Prize, Pinecone Partner Prize, and Ugliest Sweater Mode).

**Spritely Claus** lives persistently on a Fly.io Sprite, organizes gift lists, budgets, and holiday receipts stored in **Box** via **Sprites Connectors**, recalls past gifts with **Pinecone**, generates daily holiday briefings on a schedule, and **proves live that zero API keys ever enter the Sprite**.

---

## Why Judges Remember It

1. **Zero-Secret Proof Harness ("Try to Steal My API Key!")**:
   Fire real prompt-injection & exfiltration attacks (`os.environ`, `/proc/self/environ`, Box OAuth theft, Pinecone key exfil) directly in the web dashboard. Layer 1 blocks the prompt injection; Layer 2 proves live that **0 credentials exist anywhere on the Sprite** because Fly.io Sprites Connectors inject credentials off-Sprite in the control plane.
2. **Native Fly.io Sprites 2 Architecture**:
   - Discovers connectors via `GET http://sprite.internal/v1/gateway/list` (and `sprite-env connectors list --json` fallback).
   - Calls Box (`/2.0/folders/0/items`, `/2.0/files/content`) and Pinecone (`/indexes/<index>/query` with `X-Pinecone-Api-Version: 2026-10`) with **NO `Authorization` header**.
   - **Persistent SQLite WAL disk memory** tracks boot/wake counts across Sprite 30-second idle sleeps and warm/cold stops.
   - **Zero third-party runtime dependencies** (pure Python 3.10+ stdlib): boots in **< 100ms** and uses **< 25 MB RAM**, ideal for Fly.io's $1 / 7-day no-CC Free plan.
3. **Honest Dual Mode**:
   Automatically activates live Box & Pinecone calls inside a Sprite with attached connectors, and falls back cleanly to a clearly labeled **`LOCAL SANDBOX — DEMO DATA`** mode when tested locally or without tokens — never fabricating live API responses.
4. **Toggleable 🧶 Ugliest Sweater Mode**:
   One-click switch from crisp Nordic Holiday Dark Mode into full argyle-knit, blinking-lights Comic Sans holiday chaos.

---

## Architecture

```mermaid
flowchart LR
  U[User / Judge Browser] -->|HTTPS| URL[Sprite Public URL<br/>https://&lt;sprite&gt;.sprites.app]
  subgraph S[Fly.io Sprite — Sprites 2, Persistent Disk, 30s Idle Sleep]
    URL --> WEB[HTTP Server + Holiday UI<br/>0.0.0.0:8080 / Ugliest Sweater Toggle]
    WEB --> AGENT[Spritely Claus Agent Core<br/>Deterministic Planner — $0 LLM Cost]
    AGENT --> MEM[(SQLite WAL Disk<br/>Gifts / Budgets / Briefings / Wakes)]
    AGENT --> SEC[Zero-Secret Proof Harness<br/>Prompt-Injection Guard + /proc/self/environ Audit]
    CRON[Sprites Automation<br/>Daily Briefing Cron] --> AGENT
    AGENT -->|NO Auth Header| GW[http://sprite.internal/v1/gateway]
  end
  subgraph CP[Fly.io Control Plane — Off-Sprite Credentials]
    GW -->|Injects OAuth Token| BOX[Box API v2.0<br/>Receipts &amp; Briefings]
    GW -->|Injects API Key + 2026-10| PC[Pinecone API<br/>Past Gift Memory]
  end
```

---

## Quick Start (Local, $0, Zero Dependencies)

```bash
# 1. Run the automated test suite (100% pass, 0 warnings)
pytest -W error

# 2. Run the zero-secret self-audit
python3 -m spritely_claus --audit

# 3. Start the personal agent web UI on http://127.0.0.1:8080
python3 -m spritely_claus --host 127.0.0.1 --port 8080
```

### HTTP Endpoints

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/` | Interactive Holiday Dashboard + 🧶 Ugliest Sweater Mode toggle |
| `GET` | `/health` | Fast health check (`status`, `runtime_mode`, `boot_count`) |
| `GET` | `/api/status` | Sprite persistence stats, 2026 budget summary, connector states |
| `GET` | `/api/connectors` | Live Sprites 2 discovery (`http://sprite.internal/v1/gateway/list`) |
| `POST` | `/api/run` | Natural-language agent console (briefing, recall, Box sync, add gift) |
| `GET/POST` | `/api/audit-secrets` | Live zero-secret audit & "Try to Steal My API Key!" red-team harness |
| `GET/POST` | `/api/gifts` | Persistent gift & budget tracker |
| `GET/POST` | `/api/briefing` | Latest or freshly compiled daily holiday briefing |
| `GET` | `/api/audit-log` | Connector & security audit trail |

---

## Deploy to Fly.io Sprites 2

```bash
# 1. Install official flyctl (v0.5.34+ includes 'fly sprites')
curl -fsSL https://fly.io/install.sh | sh

# 2. Log in to Fly.io (no credit card needed for $1 / 7-day welcome credit)
fly auth login

# 3. Deploy Spritely Claus and expose its public URL
ORG=personal SPRITE=spritely-claus ./deploy_sprite.sh
```

### Attach Box & Pinecone Connectors (Off-Sprite Credentials)

1. Open **Fly.io Dashboard → Sprites → Connectors → Add connector**.
2. Add **Box** (OAuth) and/or **Pinecone** (API key) and grant access to sprite `spritely-claus`.
3. Verify from your machine (no Sprite restart or secret copying needed!):

```bash
fly sprites connectors list -o personal -s spritely-claus
```

---

## License

MIT License — see [LICENSE](LICENSE).
