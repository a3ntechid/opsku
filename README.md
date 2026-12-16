# OpsKu

**Security-first, hybrid (non-Docker + Docker) Rust server control plane, outbound agent, & SvelteKit 5 PWA console.**

Built in Rust (Edition 2024, Apache-2.0) + SvelteKit 5 to close operational and security gaps in multi-server fleet tools:

- **Single-binary Core (`opsku-core`):** native SQLite (WAL, `foreign_keys = ON`, AES-256-GCM encrypted secrets via HKDF-SHA256) with session/TOTP/SSO auth, RBAC, dual-human production approval workflows, alert delivery worker, and authenticated Prometheus `/metrics`.
- **Private SvelteKit 5 PWA Console (`apps/web`):** Warm Ivory Claymorphism & Deep Slate Dark UI under `/opsku/`, `Cmd+K` Command Palette, TOTP/Step-Up flows, live metrics, Web PTY (`xterm.js`), PaaS stacks/databases/edge domains/TTL firewall/alerts, and `/opsku/` scoped offline fallback (never caches private routes or API responses). Web upstream runs on a private container network with no published host port.
- **Fail-Closed Defaults:** refuses to boot on missing/placeholder secrets or schema drift; defaults to `127.0.0.1` loopback bind unless explicitly opted in.
- **Zero-Inbound Outbound Agent (`opsku-agent`):** Ed25519 keypair generated locally (`0600`), challenge-response WS auth, works natively behind NAT VPS / CGNAT / private VPCs. Backward-compatible with `v0.1.4` agents (`observe` default, `ops`, `deploy`, and **OFF-by-default** `shell` capability).
- **Production Guardrails:** Compose Security Linter (blocks `0.0.0.0` DB ports, `privileged: true`, default secrets), per-node deploy concurrency lock (`1/server`), healthcheck-gated auto-rollback, `env=prod` two-human approval gate, Safe Pull cooldown + Trivy scan gate, TTL-scoped `nftables` IPv4/TCP whitelist, verified backups (`gzip -t` + SHA-256 + engine checks + S3/R2 SigV4 + pre-restore snapshot), and SSRF-hardened HTTPS webhooks / Telegram alerts.
- **Official MCP Server (`opsku-mcp`):** expose guarded OpsKu tools to AI coding agents without handing out raw root SSH.

Control plane endpoint: `https://busyratech.web.id/opsku` · Documentation site: `https://opsku.busyratech.web.id`.

---

## Quick Start

### 1. Run `opsku-core` + Private `opsku-web` (Docker Compose)

```bash
export OPSKU_SIGNING_KEY="$(openssl rand -hex 32)"
export OPSKU_ADMIN_TOKEN="$(openssl rand -hex 24)"
docker compose -f deploy/docker-compose.yml up -d
docker compose -f deploy/docker-compose.yml exec opsku-core /usr/local/bin/opsku-core setup-code
```

Open `http://127.0.0.1:8090/opsku` (or via your reverse proxy at `https://busyratech.web.id/opsku`), enter the single-use setup code to initialize the first administrator, then enroll servers from `/opsku/servers`.

### 2. Install `opsku-agent` on a Linux VPS

```bash
curl -fsSL https://github.com/busyra-tech/opsku/releases/download/v0.1.4/install-agent.sh -o install-agent.sh
sudo bash install-agent.sh --release v0.1.4 https://busyratech.web.id/opsku <ENROLLMENT_TOKEN>
```

Edit `/etc/opsku-agent/agent.toml` on the VPS to opt into additional capabilities (`ops`, `deploy`, `shell`). Legacy `v0.1.4` agents remain compatible for inventory, metrics, and non-lease operations.

### 3. Connect AI Agents via MCP (`opsku-mcp`)

```json
{
  "mcpServers": {
    "opsku": {
      "command": "opsku-mcp",
      "env": {
        "OPSKU_CORE_URL": "http://127.0.0.1:8090",
        "OPSKU_ADMIN_TOKEN": "YOUR_ADMIN_TOKEN"
      }
    }
  }
}
```

---

## Workspace & Web Console

| Path | Role |
|---|---|
| `crates/opsku-protocol` | Wire envelopes, Ed25519 challenge-response, Compose Security Linter, `nftables` renderer |
| `crates/opsku-agent` | Outbound hybrid server agent, PTY/log multiplexer, Redis/MySQL/Postgres/Dir backup & restore |
| `crates/opsku-core` | Axum + SQLite control plane, RBAC, scheduler, reverse proxy to `opsku-web`, `/metrics` |
| `crates/opsku-mcp` | Official JSON-RPC 2.0 stdio MCP server for AI coding agents |
| `apps/web` | SvelteKit 5 + Tailwind v4 PWA console served strictly under `/opsku/` |

## Development & Verification

```bash
npm --prefix apps/web ci
npm --prefix apps/web run check
npm --prefix apps/web run build
cargo fmt --all -- --check
cargo clippy --workspace --locked --all-targets -- -D warnings
cargo test --workspace --locked
cargo build --locked -p opsku-core
npm --prefix apps/web run test:console
bash -n scripts/install-agent.sh
```

See [`docs/UPGRADE.md`](docs/UPGRADE.md) for v0.1.4 -> v0.2.0 upgrade/rollback procedures and [`docs/SPEC.md`](docs/SPEC.md) for architecture details.
