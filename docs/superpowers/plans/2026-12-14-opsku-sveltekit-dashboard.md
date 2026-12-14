# OpsKu · SvelteKit Control Plane Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace token-paste administration at `/opsku` with a login-gated fleet and application console while retaining the existing agents and public docs host.

**Size:** large — identity, a privileged Rust agent, persistent jobs, a new web client and rollback across versions.

**Operation:** add + change — write new failing behavior tests, then update legacy routing and policy tests before switching handlers.

**Architecture:** Axum owns auth, policy, both API prefixes and every upgrade. It forwards UI requests to a private adapter-node service. SQLite stores grants, jobs and event cursors. The agent owns local restrictions, execution and reconciliation.

**Tech Stack:** Rust 2024, Axum 0.8, SQLx 0.8, SQLite, Tokio, Svelte 5 / SvelteKit 2, Tailwind 4, TypeScript, Node 22.

**Spec:** [2026-12-14 OpsKu design](../specs/2026-12-14-opsku-sveltekit-dashboard-design.md) — read alongside each task. Proposed defaults need owner sign-off. This is a plan, not a completion log.

## Global Constraints

- Production stays `https://busyratech.web.id/opsku`. Docs stay `opsku.busyratech.web.id`. Preserve loopback `:8090` and `/api/v1/agent/ws`. No public listing, agent permission change, push, tag or release without separate authorization.
- Keep Core authoritative. No demo data, wildcard CSRF, auth tokens in URLs, browser storage of secrets or public signup. Unavailable features are visibly unavailable. No prod self-approval, no operator prod secret reveal. Disable auto-provisioning unless configured; default role viewer. TCP only, Redis RDB included.
- Warm Ivory Claymorphism default, Deep Slate toggle, original OpsKu mark. Follow §5 exactly. Keep keyboard and mobile access. PWA scope `/opsku/` only. No native select/date/time/color, no alert/confirm/prompt or emoji controls.
- Run from repository root. All fixtures use private disposable databases, dummy credentials and loopback only. Privileged tests require disposable Linux hosts with no production mounts or egress to real providers. Do not test on `sbt`. Tests with unavailable prerequisites must report blocked, never success.
- Before implementation: isolated worktree from the approved docs commit, compare `git status -sb` and `git log -1`; `cargo test --workspace --locked` must pass or report pre-existing failures. Do not touch unrelated work. Review and checkpoint at each slice. No parallel editing shared manifests, migrations, route registry or global CSS.

## Review Focus

1. A forged cookie on `/opsku/lint` must never expose SSR data, even when Core is down (T3).
2. Two simultaneous consumers, including a request through the alternate API prefix, can dispatch at most once (T4).
3. A stale node connection must not bring down its replacement or fail another node's alert (T5, T11).
4. Crash after external execution but before acknowledgment must not repeat a deploy or restore (T6, T9).
5. Restoring v0.1.4 cannot reuse the migrated file or revive stale permissions and pending actions (T13).

## Work boundaries

Use sequential integration gates: **A** identity and usable login/overview (T1–T5); **B** operations and PaaS (T6–T11); **C** PWA, review and rehearsed release (T12–T13). After contracts settle, separate contributors may work on independent files. Review auth, production policy, backup and rollback independently. Each task owns a runnable test and a local commit. The release remains blocked until all mandatory checks pass.

Paths below are repository-relative. New Rust modules are registered in that crate's `src/lib.rs`; pin new dependencies in the owning manifest and lockfile. Test assertions describe fixtures defined in each test file, not results. Before each commit, stage the named changes only; require `git diff --cached --check` and confirm staged path set.

---

### T1. Storage, setup and local sessions

**Files:** `crates/opsku-core/migrations/0004_identity.sql, crates/opsku-core/src/{config,main,auth,lib}.rs, crates/opsku-core/Cargo.toml, Cargo.toml, Cargo.lock`. **Test:** `crates/opsku-core/tests/identity.rs`.

**Interfaces:** Consume init_db and CoreConfig. Produce auth::resolve(&AppState, &HeaderMap) -> Result<AuthContext, AuthError> and /auth/{status,bootstrap,login,logout,me,reauth} (§3).

- [ ] Write `first_admin_race` with these behavioral assertions and the failure cases below:

```rust
assert_eq!(created, 1);
assert_eq!(conflict, 1);
assert_eq!(wrong_setup, 401);
assert_eq!(login_failure_after_limit, 429);
assert_eq!(revoked_me, 401);
```

- [ ] Run `cargo test --locked -p opsku-core --test identity first_admin_race`. Expect red on the missing behavior, not setup failure.
- [ ] Add singleton and durable rate buckets, connection options, one-use setup CLI, bounded Argon2id verification, secure hashed sessions, trusted proxy validation, CSRF and last-admin checks. Test actual file reopen, FK enforcement, forged forwarding headers and logout.
- [ ] Repeat `cargo test --locked -p opsku-core --test identity first_admin_race`. Require the named check to run and pass, no skips. Run the whole affected suite and the gates below before integration.
- [ ] Review staged diff and commit locally: `git commit -m "feat(core): add one-time setup and revocable sessions"`.

### T2. Second factor, optional SSO and user credentials

**Files:** `crates/opsku-core/migrations/0005_account_security.sql, crates/opsku-core/src/{auth,accounts,sso,crypto,config}.rs, crates/opsku-core/Cargo.toml, Cargo.lock`. **Test:** `crates/opsku-core/tests/account_security.rs`.

**Interfaces:** Consume AuthContext. Produce accounts::routes() -> Router<AppState>, crypto::seal/open bound to record and purpose, user/key administration and callback at /opsku/api/v1/auth/busyra/callback.

- [ ] Write `factor_survives_restart` with these behavioral assertions and the failure cases below:

```rust
assert_eq!(state_reuse, 401);
assert_eq!(unverified_link, 403);
assert!(!session_before_totp);
assert_eq!(recovery_winners, 1);
assert_eq!(demoted_key_write, 403);
```

- [ ] Run `cargo test --locked -p opsku-core --test account_security factor_survives_restart`. Expect red on the missing behavior, not setup failure.
- [ ] Implement §3.1–3.2, staged seed and atomic challenge consumption, issuer-bound PKCE and invitations. Test with a local issuer, verified vs unverified address, disabled SSO, UID collisions, expiry, reused time step, single-use setup and role change. No live OAuth registration.
- [ ] Repeat `cargo test --locked -p opsku-core --test account_security factor_survives_restart`. Require the named check to run and pass, no skips. Run the whole affected suite and the gates below before integration.
- [ ] Review staged diff and commit locally: `git commit -m "feat(auth): enforce account-bound SSO TOTP and scoped keys"`.

### T3. Core ingress, SvelteKit login and first protected page

**Files:** `crates/opsku-core/src/{lib,config,web}.rs, crates/opsku-core/src/ui.html, apps/web/{package.json,package-lock.json,svelte.config.js,vite.config.ts,tsconfig.json}, apps/web/src/{app.html,app.css,app.d.ts,hooks.server.ts}, apps/web/src/lib/{api.ts,theme.svelte.ts}, apps/web/src/routes/{+layout.svelte,+page.server.ts,login/+page.svelte,dashboard/+page.svelte,akun/+page.svelte,settings/+page.svelte}, .gitignore`. **Test:** `crates/opsku-core/tests/ingress.rs`.

**Interfaces:** Consume /auth/me and T2. Produce web::routes(&CoreConfig) -> Router<AppState> and api<T>(path:string,init?:RequestInit):Promise<T>. All links and assets use /opsku.

- [ ] Write `subpath_guard` with these behavioral assertions and the failure cases below:

```rust
assert_eq!(forged_lint, 302);
assert!(!body_contains_private_data);
assert_eq!(core_unavailable, 503);
assert_eq!(unknown_api, 404);
assert_eq!(web_hit_count_for_api, 0);
```

- [ ] Run `cargo test --locked -p opsku-core --test ingress subpath_guard`. Expect red on the missing behavior, not setup failure.
- [ ] First test routing with a counting loopback HTTP receiver, then run against real Web. Keep this worktree inaccessible from production; allow session reads of sanitized node data only until T4. Implement §2 precedence, redirect validation, status/headers, auth gate and accessible setup/login/second factor/SSO/logout forms. Show real /nodes or truthful empty state. Implement personal keys, TOTP and admin-only users. Check root and slash, POST, subpath assets and no fallback legacy token UI. Run npm --prefix apps/web run check and build separately.
- [ ] Repeat `cargo test --locked -p opsku-core --test ingress subpath_guard`. Require the named check to run and pass, no skips. Run the whole affected suite and the gates below before integration.
- [ ] Review staged diff and commit locally: `git commit -m "feat(web): serve authenticated SvelteKit console at /opsku"`.

### T4. Unified action authorization and approval inbox

**Files:** `crates/opsku-core/migrations/0006_approvals.sql, crates/opsku-core/src/{lib,policy,approvals}.rs, crates/opsku-protocol/src/lib.rs, crates/opsku-mcp/src/lib.rs, apps/web/src/routes/audit/+page.svelte, apps/web/src/lib/Approval.svelte`. **Test:** `crates/opsku-core/tests/policy.rs`.

**Interfaces:** Consume AuthContext; produce policy::authorize(&AuthContext, &Target, &Action) -> Result<Decision, AuthError> and transactional approval intake (§3.3). Dispatch through one common path for all clients.

- [ ] Write `one_grant_one_operation` with these behavioral assertions and the failure cases below:

```rust
assert_eq!(dispatches, 1);
assert_eq!(self_approve, 403);
assert_eq!(missing_grant, 428);
assert_eq!(stale_revision, 409);
assert_eq!(actor, session_actor);
```

- [ ] Run `cargo test --locked -p opsku-core --test policy one_grant_one_operation`. Expect red on the missing behavior, not setup failure.
- [ ] Reject body actor, unclassified raw writes and machine approvals. Route aliases and MCP through policy. Add inbox, typed name, reason, refusal and audit. Race both prefixes, disable approver, change-and-change-back target, test denied shell/logs, dry-run parity and last-admin race.
- [ ] Repeat `cargo test --locked -p opsku-core --test policy one_grant_one_operation`. Require the named check to run and pass, no skips. Run the whole affected suite and the gates below before integration.
- [ ] Review staged diff and commit locally: `git commit -m "feat(policy): bind production approval to actor target and revision"`.

### T5. Fleet telemetry, node management, PTY and logs

**Files:** `crates/opsku-core/migrations/0007_metrics.sql, crates/opsku-core/src/{lib,fleet}.rs, crates/opsku-protocol/src/lib.rs, crates/opsku-agent/src/{lib,streams}.rs, apps/web/src/routes/{dashboard,servers,servers/[id],lint}/+page.svelte, apps/web/src/lib/{Metrics,Terminal}.svelte, apps/web/{package.json,package-lock.json}`. **Test:** `crates/opsku-core/tests/fleet.rs`.

**Interfaces:** Consume §3 policy. Produce /nodes, /nodes/{id}/metrics, allowlisted RPC, logs and terminal WS; preserve wire v1 and add optional interval, features and net fields.

- [ ] Write `late_disconnect` with these behavioral assertions and the failure cases below:

```rust
assert!(replacement_online);
assert!(legacy_net.is_none());
assert_eq!(wrong_origin, 403);
assert!(revoked_socket_closed);
```

- [ ] Run `cargo test --locked -p opsku-core --test fleet late_disconnect`. Expect red on the missing behavior, not setup failure.
- [ ] Implement §4.3 and §5.3. Test actual compatibility with v0.1.4 agent, no Docker, 60s sampling, root disk fallback, inventory and read-only observe mode. Wire node enrollment/revoke, health, real actions, xterm.js fit/resize, channel isolation, live logs, snapshot and lint. Never render agent HTML.
- [ ] Repeat `cargo test --locked -p opsku-core --test fleet late_disconnect`. Require the named check to run and pass, no skips. Run the whole affected suite and the gates below before integration.
- [ ] Review staged diff and commit locally: `git commit -m "feat(fleet): add live node views and permission-checked streams"`.

### T6. Durable jobs and ordered replay

**Files:** `crates/opsku-core/migrations/0008_jobs.sql, crates/opsku-core/src/{lib,jobs,main}.rs, crates/opsku-protocol/src/lib.rs, crates/opsku-agent/src/{lib,jobs}.rs`. **Test:** `crates/opsku-core/tests/jobs.rs`.

**Interfaces:** Consume approved action records. Produce jobs::enqueue in the caller transaction, job.start/status and job.progress/result frames, GET /jobs/{id}, ordered event reader by job and after cursor.

- [ ] Write `lost_ack_after_execution` with these behavioral assertions and the failure cases below:

```rust
assert_eq!(executions, 1);
assert!(uncertain_job_blocks_node);
assert_eq!(replayed_sequences, vec![2,3]);
assert!(!accepted_foreign_event);
```

- [ ] Run `cargo test --locked -p opsku-core --test jobs lost_ack_after_execution`. Expect red on the missing behavior, not setup failure.
- [ ] Implement §4.4 lease claims, per-node exclusivity before workspace mutation, durable agent receipt/result and bounded log replay. Kill Core between side effect and ACK, disconnect agent, test 61s job, stale attempt, gaps, exhausted retries and recovery tick without new HTTP requests.
- [ ] Repeat `cargo test --locked -p opsku-core --test jobs lost_ack_after_execution`. Require the named check to run and pass, no skips. Run the whole affected suite and the gates below before integration.
- [ ] Review staged diff and commit locally: `git commit -m "feat(jobs): persist agent receipts and reconcile uncertain work"`.

### T7. Projects, stack sources and signed delivery intake

**Files:** `crates/opsku-core/migrations/0009_stacks.sql, crates/opsku-core/src/{projects,webhooks}.rs, apps/web/src/routes/{projects,stacks/[id]}/+page.svelte, apps/web/src/lib/StackEditor.svelte`. **Test:** `crates/opsku-core/tests/sources.rs`.

**Interfaces:** Consume T2 encryption, T4 authorization, T6 jobs. Produce project/environment/stack routes, immutable revision ID and POST /webhooks/deploy/{stack_id} (§4.2).

- [ ] Write `webhook_attribution` with these behavioral assertions and the failure cases below:

```rust
assert_eq!(valid_prod.status,"awaiting_approval");
assert_eq!(retry.id,valid_prod.id);
assert_eq!(dispatched,0);
assert_eq!(wrong_repo,403);
```

- [ ] Run `cargo test --locked -p opsku-core --test sources webhook_attribution`. Expect red on the missing behavior, not setup failure.
- [ ] Bind encrypted HMAC secret, exact source and immutable digest before durable receipt and proposal. Test branch/tag mismatch, missing signature, stale revision, renamed delivery retry, conflicts and rotation. Build grouping, editor, masked vault, webhook rotation and diff; no disabled links to unimplemented actions.
- [ ] Repeat `cargo test --locked -p opsku-core --test sources webhook_attribution`. Require the named check to run and pass, no skips. Run the whole affected suite and the gates below before integration.
- [ ] Review staged diff and commit locally: `git commit -m "feat(stacks): bind verified webhook deliveries to immutable revisions"`.

### T8. Deploy, build log and verified rollback

**Files:** `crates/opsku-core/src/{deployments,jobs}.rs, crates/opsku-protocol/src/lib.rs, crates/opsku-agent/src/{deploy,lib}.rs, apps/web/src/routes/stacks/[id]/+page.svelte, apps/web/src/lib/DeploymentLog.svelte`. **Test:** `crates/opsku-core/tests/deploy.rs`.

**Interfaces:** Consume stack revision + job ID. Produce stack deploy/action/rollback, GET /deployments and log replay WS; agent handlers git.deploy_compose, docker.compose_apply/down and docker.safe_pull.

- [ ] Write `broken_health` with these behavioral assertions and the failure cases below:

```rust
assert_eq!(active_deploys,1);
assert_eq!(verified_recovery,"rolled_back");
assert_eq!(failed_recovery,"failed");
assert!(!log_contains_secret);
```

- [ ] Run `cargo test --locked -p opsku-core --test deploy broken_health`. Expect red on the missing behavior, not setup failure.
- [ ] Use §4.4 workspace and health rules. Validate resolved Compose and source, run permitted build/pull with scan gate and preview. Test blocked privileged and public-DB configs, denied capability, lock before checkout, >60s stream reconnect, no last-good version and broken rollback health on isolated Linux.
- [ ] Repeat `cargo test --locked -p opsku-core --test deploy broken_health`. Require the named check to run and pass, no skips. Run the whole affected suite and the gates below before integration.
- [ ] Review staged diff and commit locally: `git commit -m "feat(deploy): apply checked revisions and verify recovery"`.

### T9. Managed databases, schedules and verified recovery

**Files:** `crates/opsku-core/migrations/0010_backups.sql, crates/opsku-core/src/{lib,backups}.rs, crates/opsku-protocol/src/lib.rs, crates/opsku-agent/src/{lib,databases,s3}.rs, apps/web/src/routes/databases/+page.svelte`. **Test:** `crates/opsku-core/tests/backups.rs`.

**Interfaces:** Consume T6 jobs and T2 envelope encryption. Produce database/artifact/schedule routes, db.provision, backup.run and backup.restore with authenticated Postgres, MySQL, Redis RDB and directory support.

- [ ] Write `restore_uses_owned_artifact` with these behavioral assertions and the failure cases below:

```rust
assert_eq!(wrong_owner,403);
assert_eq!(tamper_writes,0);
assert_eq!(pre_snapshot_failure_writes,0);
assert_eq!(restored_sentinel,original);
assert_eq!(duplicate_restores,0);
```

- [ ] Run `cargo test --locked -p opsku-core --test backups restore_uses_owned_artifact`. Expect red on the missing behavior, not setup failure.
- [ ] Replace timestamp-based scheduler IDs with due-occurrence claims. Test backfill on copied schedules incl. invalid config, no secret output, due job after restart, loopback binds, port collision, local object storage, interrupted restore and successful engine round trips including AOF incompatibility (§4.5).
- [ ] Repeat `cargo test --locked -p opsku-core --test backups restore_uses_owned_artifact`. Require the named check to run and pass, no skips. Run the whole affected suite and the gates below before integration.
- [ ] Review staged diff and commit locally: `git commit -m "feat(backups): verify artifacts before managed restore"`.

### T10. Owned domains and expiring TCP access

**Files:** `crates/opsku-core/migrations/0011_edge.sql, crates/opsku-core/src/edge.rs, crates/opsku-protocol/src/lib.rs, crates/opsku-agent/src/{lib,edge}.rs, apps/web/src/routes/{domains,firewall}/+page.svelte`. **Test:** `crates/opsku-core/tests/edge.rs`.

**Interfaces:** Consume T4 approvals, T6 jobs and T7 stack. Produce §4.2 domain and firewall routes, edge.route_sync/remove and managed fw.allow_temp/revoke.

- [ ] Write `expiry_offline` with these behavioral assertions and the failure cases below:

```rust
assert!(!permit_after_expiry);
assert!(baseline_still_denies);
assert_eq!(duplicate_port,409);
assert_eq!(reserved_host,403);
assert!(!removed_before_confirmation);
```

- [ ] Run `cargo test --locked -p opsku-core --test edge expiry_offline`. Expect red on the missing behavior, not setup failure.
- [ ] Use §4.5. Verify managed local Caddy and tunnel candidate validation with recovery, separately scoped remote adapter with isolated provider contract. Test uncertain deletion, duplicate hostname, UDP refusal, missing permit vs failed observation, disconnect plus agent process restart and independent lease expiry only in disposable network namespace.
- [ ] Repeat `cargo test --locked -p opsku-core --test edge expiry_offline`. Require the named check to run and pass, no skips. Run the whole affected suite and the gates below before integration.
- [ ] Review staged diff and commit locally: `git commit -m "feat(edge): reconcile owned routes and timed TCP leases"`.

### T11. Alert delivery and audit timeline

**Files:** `crates/opsku-core/migrations/0012_alerts.sql, crates/opsku-core/src/{alerts,main,policy}.rs, apps/web/src/routes/{alerts,audit,dashboard}/+page.svelte`. **Test:** `crates/opsku-core/tests/alerts.rs`.

**Interfaces:** Consume fleet, operation, deployment and backup evidence. Produce alert CRUD, test, events, operations and audit reads (§4.2).

- [ ] Write `cooldown_per_node` with these behavioral assertions and the failure cases below:

```rust
assert_eq!(distinct_node_deliveries,2);
assert_eq!(same_incident_duplicates,0);
assert_eq!(failed_attempts,3);
assert!(final_failure_visible);
```

- [ ] Run `cargo test --locked -p opsku-core --test alerts cooldown_per_node`. Expect red on the missing behavior, not setup failure.
- [ ] Implement boot/30s worker with DB leases and rule-node state. Test synthetic time crossing cooldown, no telemetry, notification after restart with no new activity, blocked destination, no cross-node suppression and no credential leakage. Verify signed webhook and Telegram formatting on isolated receivers.
- [ ] Repeat `cargo test --locked -p opsku-core --test alerts cooldown_per_node`. Require the named check to run and pass, no skips. Run the whole affected suite and the gates below before integration.
- [ ] Review staged diff and commit locally: `git commit -m "feat(alerts): persist per-node cooldowns and delivery outcomes"`.

### T12. Responsive command palette, install and offline behavior

**Files:** `apps/web/src/{app.css,app.html,service-worker.ts}, apps/web/src/routes/{+layout.svelte,offline/+page.svelte,akun/+page.svelte}, apps/web/src/lib/{pwa.svelte.ts,PwaStatusBanner.svelte,CommandPalette.svelte}, apps/web/static/{manifest.webmanifest,icon-192.png,icon-512.png}, apps/web/package.json`. **Test:** `apps/web/tests/console.mjs`.

**Interfaces:** Consume §5 routes. Produce command search for authorized resources and /opsku/ scoped PWA with update/install prompts and private navigation fallback.

- [ ] Write `console` with these behavioral assertions and the failure cases below:

```js
assert.equal(overflow,0);
assert.equal(privateCacheEntries,0);
assert.equal(renderedOfflinePage,true);
assert.equal(forbiddenResults,0);
```

- [ ] Run `npm --prefix apps/web run test:console`. Expect red on the missing behavior, not setup failure.
- [ ] Define test:console as node --test tests/console.mjs. Test actual browser interaction through Core + Web: setup, login, TOTP, session persistence, auth failure, keyboard search and focus return, logout, back, revoke, offline on an unvisited private path and cache separation from siblings. Compare before/after at §7 viewports. Require human visual review.
- [ ] Repeat `npm --prefix apps/web run test:console`. Require the named check to run and pass, no skips. Run the whole affected suite and the gates below before integration.
- [ ] Review staged diff and commit locally: `git commit -m "feat(web): finish Warm Ivory navigation and scoped PWA"`.

### T13. Migration and release rehearsal

**Files:** `crates/opsku-core/tests/upgrade.rs, Dockerfile.web, deploy/docker-compose.yml, .github/workflows/{ci,release}.yml, docs/UPGRADE.md, README.md`. **Test:** `crates/opsku-core/tests/upgrade.rs`.

**Interfaces:** Consume §6. Produce non-root Web image, private Web service, matching amd64/arm64 packages and a runbook with write freeze, integrity and drift checks.

- [ ] Write `old_writer_rejects_new_schema` with these behavioral assertions and the failure cases below:

```rust
assert!(matches!(old_result,Err(MigrateError::VersionMissing(_))));
assert!(old_snapshot_boots);
assert!(new_state_reconciled);
assert_eq!(foreign_key_errors,0);
```

- [ ] Run `cargo test --locked -p opsku-core --test upgrade old_writer_rejects_new_schema`. Expect red on the missing behavior, not setup failure.
- [ ] Exercise real old migrations from v0.1.4 against disposable old/new DBs, pending approvals, leases and a committed WAL change. Confirm old binary starts on restored copy only and traffic stays blocked on drift. Build locally without push and validate CI paths, docs hostname, health and agent compatibility.
- [ ] Repeat `cargo test --locked -p opsku-core --test upgrade old_writer_rejects_new_schema`. Require the named check to run and pass, no skips. Run the whole affected suite and the gates below before integration.
- [ ] Review staged diff and commit locally: `git commit -m "build(release): package the private Web service and verify rollback"`.

## Integration gates

- Rust: `cargo fmt --all -- --check`, `cargo clippy --workspace --locked --all-targets -- -D warnings`, `cargo test --workspace --locked`, `bash -n scripts/install-agent.sh`. Require successful exits, no ignored mandatory integration cases. Independent review of policy, key handling, SQL transaction boundaries and recovery.
- Web: `npm --prefix apps/web ci`, `npm --prefix apps/web run check`, `npm --prefix apps/web run build`, `npm --prefix apps/web run test:console`. Require zero diagnostics, served app through Core, real browser assertions and screenshots per §7. Validate both theme contrasts and PWA scope; a manifest response alone is insufficient.
- Packaging: `docker build --file Dockerfile.web -t opsku-web:review .` on isolated builder. Use disposable config and synthetic runtime keys to check `docker compose -f deploy/docker-compose.yml config --quiet`, both images running and no published Web port. Keep release, new privileges, hosted OAuth registration and provider mutations outside this plan's execution authority.
- Owner handoff: list exercised features, unavailable external services, test evidence, approved screenshots, remaining risks and exact rollback boundary. Do not claim v0.2 live without a separately authorized deployment and post-deploy verification.
