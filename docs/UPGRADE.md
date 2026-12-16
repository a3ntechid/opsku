# OpsKu v0.2.0 Upgrade & Rollback Runbook

Target control plane: `https://busyratech.web.id/opsku`  
Documentation host (unchanged): `https://opsku.busyratech.web.id`

> [!WARNING]
> **Schema Forward-Compatibility Boundary:** SQLx `0.8.6` refuses to start an older `opsku-core` binary against an upgraded database (`MigrateError::VersionMissing(4)` once migration `0004` is applied). **Never** point `opsku-core v0.1.4` at a `v0.2.0` database or delete rows from `_sqlx_migrations`.

---

## 1. Pre-Upgrade Inventory & Write Freeze

Before any cutover from `v0.1.4` to `v0.2.0`:

1. **Test on disposable data first** against isolated containers and non-production agents.
2. **Inventory active state**:
   - Connected agents and `agent_version` (`GET /api/v1/nodes`; legacy `v0.1.4` agents retain `observe`/`ops`/`deploy` compatibility without automatic `shell` escalation).
   - Scheduled `backup_schedules` (especially plaintext S3 parameters from `v0.1.4` `params_json`, which will be encrypted and scrubbed during `v0.2.0` backfill).
   - Pending `operations`, active edge routes, TLS/tunnel setup, and secrets (`OPSKU_SIGNING_KEY`, `OPSKU_ADMIN_TOKEN`).
3. **Freeze mutating writes**:
   - Stop administrative scripts, pause external deploy webhooks, and drain in-flight jobs.
   - Verify no active deployment or destructive operation is running.

---

## 2. Consistent SQLite Online Backup (Including WAL)

> [!CAUTION]
> Copying only a live `opsku.db` file via `cp` while omitting `-wal`/`-shm` or risking torn pages is **not** a valid backup.

Capture a consistent snapshot using the SQLite online backup API or `VACUUM INTO`:

```bash
# Inside maintenance shell with write freeze active:
sqlite3 /data/opsku.db ".backup '/backup/opsku-pre-v02.db'"
chmod 0600 /backup/opsku-pre-v02.db
```

Verify the backup snapshot **before** upgrading:

```bash
sqlite3 /backup/opsku-pre-v02.db "PRAGMA integrity_check;"
sqlite3 /backup/opsku-pre-v02.db "PRAGMA foreign_key_check;"
sqlite3 /backup/opsku-pre-v02.db "SELECT version, description, success FROM _sqlx_migrations ORDER BY version;"
sqlite3 /backup/opsku-pre-v02.db "SELECT COUNT(*) AS nodes FROM nodes; SELECT COUNT(*) AS ops FROM operations; SELECT COUNT(*) AS scheds FROM backup_schedules;"
```

Also back up runtime environment variables (`OPSKU_SIGNING_KEY`, `OPSKU_ADMIN_TOKEN`, key versions, and manifest) separately. Rehearse booting `opsku-core v0.1.4` on an isolated copy of `/backup/opsku-pre-v02.db` with outbound network egress disabled.

---

## 3. Deploying Paired `opsku-core` + Private `opsku-web`

1. Review `deploy/docker-compose.yml`:
   - `opsku-core` binds `127.0.0.1:8090:8090`, owns `/api/v1/**`, `/opsku/api/v1/**`, `/metrics`, `/opsku/metrics`, SQLite, and `/api/v1/agent/ws`.
   - `opsku-web` runs as non-root `uid 10001` (`Dockerfile.web`), has **no published host port**, and connects exclusively over `opsku_internal`.
2. Configure required runtime environment variables:
   - `OPSKU_SIGNING_KEY` (32+ random characters — preserve existing key or coordinate rotation before retiring old keys)
   - `OPSKU_ADMIN_TOKEN` (24+ random characters)
   - `OPSKU_PUBLIC_ORIGIN=https://busyratech.web.id`
   - `OPSKU_BASE_PATH=/opsku`
   - `OPSKU_WEB_UPSTREAM=http://opsku-web:3000`
   - `OPSKU_TRUSTED_PROXY_CIDRS` (exact `/32` or `/128` CIDR of immediate ingress proxy only; leave empty if terminated directly)
3. Start `opsku-web` and **one exclusive writer** `opsku-core`:
   - `opsku-core` applies migrations `0004` through `0012` atomically, verifies `PRAGMA journal_mode=WAL`, `PRAGMA busy_timeout=5000`, `PRAGMA foreign_keys=ON`, `PRAGMA foreign_key_check`, transitions prior `online` nodes to `unconfirmed` until reconnect, marks interrupted jobs `reconciling`, and encrypts legacy `backup_schedules` via resumable backfill.
4. For initial `v0.2.0` authentication bootstrap (if zero users exist):

```bash
docker compose -f deploy/docker-compose.yml exec opsku-core /usr/local/bin/opsku-core setup-code
```

   Complete Initial Admin Setup at `https://busyratech.web.id/opsku/login`, then verify health and agent reconnection:

```bash
curl -fsS http://127.0.0.1:8090/api/v1/health
curl -fsS http://127.0.0.1:8090/opsku/offline >/dev/null
```

---

## 4. Schema Drift, Web Incidents & Rollback Procedures

### Web-Only Incident (Keep Core & Agents Running)

If `opsku-web` malfunctions without affecting Core state:

1. Stop `opsku-web` or remove `OPSKU_WEB_UPSTREAM` from `opsku-core` and restart `opsku-core`.
2. `opsku-core` serves a static maintenance page on `/opsku` and `/opsku/` (no legacy `OPSKU_ADMIN_TOKEN` browser UI bypass), while `/api/v1/health`, `/api/v1/agent/ws`, scheduled backups, firewall TTL enforcement, and `opsku-mcp` stay operational.

### Schema Checksum Drift or Old-Binary Mismatch

- If `_sqlx_migrations` checksums drift or migrations fail `PRAGMA foreign_key_check`, `opsku-core::init_db` refuses to start (failing closed rather than admitting traffic against corrupted state).
- Restore from verified consistent backup or resolve migration drift in staging before restarting.

### Full Binary Downgrade (`v0.2.0` -> `v0.1.4`)

1. **Freeze all writes & workers** (`docker compose -f deploy/docker-compose.yml stop opsku-core opsku-web`).
2. **Preserve the upgraded `v0.2` DB/WAL** and record all state changes since cutover.
3. **Reconcile external side effects** (`jobs`, `action_requests` approvals, active `firewall_rules` leases on hosts, S3 backup artifacts, Caddy/Cloudflare edge routes, and connected agents).
   - If external state or new `v0.2` writes cannot be reconciled cleanly, **block downgrade and fix forward**.
4. **Authorized rollback to recovery point**:
   - Restore the verified pre-upgrade `.backup` snapshot (`/backup/opsku-pre-v02.db`) to a **clean isolated volume** (never overwrite or mutate `_sqlx_migrations` on a `v0.2` DB).
   - Boot the matching `v0.1.4` image with `v0.1.4` runtime keys.
   - Verify DB integrity, check agent reconnections, rotate/revoke any credentials minted post-cutover, confirm no orphaned leases/routes remain on managed hosts, and document any recovery window gap before re-admitting traffic.
