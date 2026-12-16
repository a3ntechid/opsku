use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use chrono::Utc;
use opsku_protocol::{
    Envelope, ErrorCode, FrameKind, JobAckEvent, JobEventEntry, JobProgressEvent, JobResultEvent,
    JobStartAck, JobStartParams, JobStatusParams, JobStatusReply, RpcRequest, RpcResponse,
    redact_sensitive_text,
};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::{AgentConfig, AgentRuntime, deploy, dispatch_rpc_prelocked};

pub type JobExecFuture = Pin<Box<dyn Future<Output = RpcResponse> + Send>>;
pub type JobExecFn = Arc<dyn Fn(JobStartParams) -> JobExecFuture + Send + Sync>;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DurableJobRecord {
    job_id: Uuid,
    attempt: u32,
    idempotency_key: String,
    method: String,
    state: String,
    #[serde(default)]
    last_seq: u64,
    #[serde(default)]
    acked_seq: u64,
    #[serde(default)]
    events: Vec<JobEventEntry>,
    #[serde(default)]
    terminal: Option<JobResultEvent>,
    #[serde(default)]
    result: Option<RpcResponse>,
    created_at_unix: i64,
    updated_at_unix: i64,
}

#[derive(Clone, Default)]
pub struct AgentJobManager {
    pub custom_exec: Option<JobExecFn>,
    journal_lock: Arc<Mutex<()>>,
}

struct JobEmitCtx<'a> {
    cfg: &'a AgentConfig,
    job_id: Uuid,
    attempt: u32,
    out_tx: &'a mpsc::Sender<Envelope>,
}

impl AgentJobManager {
    pub fn with_executor(exec: JobExecFn) -> Self {
        Self {
            custom_exec: Some(exec),
            journal_lock: Arc::new(Mutex::new(())),
        }
    }

    fn jobs_dir(cfg: &AgentConfig) -> PathBuf {
        cfg.state_dir.join("jobs")
    }

    fn job_path(cfg: &AgentConfig, job_id: Uuid) -> PathBuf {
        Self::jobs_dir(cfg).join(format!("{job_id}.json"))
    }

    fn load_record(&self, cfg: &AgentConfig, job_id: Uuid) -> Option<DurableJobRecord> {
        let _guard = self.journal_lock.lock().ok()?;
        let raw = std::fs::read_to_string(Self::job_path(cfg, job_id)).ok()?;
        serde_json::from_str(&raw).ok()
    }

    fn save_record(&self, cfg: &AgentConfig, rec: &DurableJobRecord) -> Result<(), String> {
        let _guard = self
            .journal_lock
            .lock()
            .map_err(|_| "journal lock poisoned".to_string())?;
        Self::write_atomic(&Self::jobs_dir(cfg), &Self::job_path(cfg, rec.job_id), rec)
    }

    fn write_atomic(dir: &Path, path: &Path, rec: &DurableJobRecord) -> Result<(), String> {
        std::fs::create_dir_all(dir).map_err(|e| format!("create jobs dir failed: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        }
        let tmp = dir.join(format!("{}.{}.tmp", rec.job_id, Uuid::new_v4()));
        let bytes =
            serde_json::to_vec_pretty(rec).map_err(|e| format!("serialize job journal: {e}"))?;
        std::fs::write(&tmp, &bytes).map_err(|e| format!("write temp job journal: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        }
        std::fs::rename(&tmp, path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            format!("rename job journal: {e}")
        })?;
        Ok(())
    }

    pub async fn handle_job_start(
        &self,
        cfg: &AgentConfig,
        rt: &AgentRuntime,
        req: RpcRequest,
        out_tx: mpsc::Sender<Envelope>,
    ) -> RpcResponse {
        let Ok(params) = serde_json::from_value::<JobStartParams>(req.params) else {
            return RpcResponse::failure(
                ErrorCode::ValidationFailed,
                "expected JobStartParams",
                false,
            );
        };
        if params.attempt == 0 || params.idempotency_key.trim().is_empty() {
            return RpcResponse::failure(
                ErrorCode::ValidationFailed,
                "invalid job attempt or idempotency_key",
                false,
            );
        }

        // Durable idempotency guard: if this job/attempt (or idempotency key) was already accepted,
        // return acknowledgement without spawning another execution.
        if let Some(existing) = self.load_record(cfg, params.job_id)
            && (existing.attempt >= params.attempt
                || existing.idempotency_key == params.idempotency_key)
        {
            return RpcResponse::success(
                serde_json::to_value(JobStartAck {
                    job_id: params.job_id,
                    attempt: existing.attempt,
                    accepted: true,
                    already_recorded: true,
                    current_state: Some(existing.state),
                })
                .unwrap_or_default(),
            );
        }

        // Acquire per-node deploy lock BEFORE any file, Git, env, or workspace work.
        let Ok(permit) = rt.deploy_lock.clone().try_acquire_owned() else {
            return RpcResponse::failure(
                ErrorCode::ConcurrencyBusy,
                "another deploy is already in progress on this node",
                true,
            );
        };

        let now = Utc::now().timestamp();
        let initial = DurableJobRecord {
            job_id: params.job_id,
            attempt: params.attempt,
            idempotency_key: params.idempotency_key.clone(),
            method: params.method.clone(),
            state: "running".to_string(),
            last_seq: 0,
            acked_seq: 0,
            events: Vec::new(),
            terminal: None,
            result: None,
            created_at_unix: now,
            updated_at_unix: now,
        };
        if let Err(e) = self.save_record(cfg, &initial) {
            return RpcResponse::failure(ErrorCode::InternalError, e, true);
        }

        let mgr = self.clone();
        let cfg_owned = cfg.clone();
        let deploy_runner = rt.deploy_runner.clone();
        let actor = req.actor;
        tokio::spawn(async move {
            let _permit = permit;
            mgr.execute_job(&cfg_owned, deploy_runner, params, actor, out_tx)
                .await;
        });

        RpcResponse::success(
            serde_json::to_value(JobStartAck {
                job_id: initial.job_id,
                attempt: initial.attempt,
                accepted: true,
                already_recorded: false,
                current_state: Some("running".to_string()),
            })
            .unwrap_or_default(),
        )
    }

    async fn append_progress(&self, ctx: &JobEmitCtx<'_>, seq: u64, step: &str, summary: &str) {
        let clean_summary = redact_sensitive_text(summary);
        let ts = Utc::now();
        {
            let _guard = self.journal_lock.lock().expect("journal lock");
            let path = Self::job_path(ctx.cfg, ctx.job_id);
            if let Ok(raw) = std::fs::read_to_string(&path)
                && let Ok(mut rec) = serde_json::from_str::<DurableJobRecord>(&raw)
                && rec.attempt == ctx.attempt
                && !rec.events.iter().any(|e| e.seq == seq)
            {
                rec.events.push(JobEventEntry {
                    seq,
                    step: Some(step.to_string()),
                    kind: "progress".to_string(),
                    summary: clean_summary.clone(),
                    ts,
                });
                rec.last_seq = rec.last_seq.max(seq);
                rec.updated_at_unix = ts.timestamp();
                let _ = Self::write_atomic(&Self::jobs_dir(ctx.cfg), &path, &rec);
            }
        }
        let frame = Envelope::new(
            FrameKind::Event,
            "job.progress",
            serde_json::to_value(JobProgressEvent {
                job_id: ctx.job_id,
                attempt: ctx.attempt,
                seq,
                step: Some(step.to_string()),
                summary: clean_summary,
            })
            .unwrap_or_default(),
        );
        let _ = ctx.out_tx.send(frame).await;
    }

    async fn record_terminal(&self, ctx: &JobEmitCtx<'_>, seq: u64, step: &str, resp: RpcResponse) {
        let status = if resp.ok {
            "succeeded"
        } else if resp
            .error
            .as_ref()
            .is_some_and(|e| e.code == ErrorCode::RollbackTriggered)
        {
            "rolled_back"
        } else {
            "failed"
        };
        let raw_summary = if resp.ok {
            format!("job finished ({status})")
        } else {
            resp.error
                .as_ref()
                .map(|e| format!("{:?}: {}", e.code, e.message))
                .unwrap_or_else(|| "job failed".to_string())
        };
        let clean_summary = redact_sensitive_text(&raw_summary);
        let clean_resp = if let Some(mut err) = resp.error.clone() {
            err.message = redact_sensitive_text(&err.message);
            RpcResponse {
                ok: resp.ok,
                data: resp.data.clone(),
                error: Some(err),
            }
        } else {
            resp
        };

        let term_ev = JobResultEvent {
            job_id: ctx.job_id,
            attempt: ctx.attempt,
            seq,
            status: status.to_string(),
            step: Some(step.to_string()),
            summary: clean_summary.clone(),
            result: clean_resp.data.clone(),
            error: clean_resp.error.clone(),
        };

        let ts = Utc::now();
        {
            let _guard = self.journal_lock.lock().expect("journal lock");
            let path = Self::job_path(ctx.cfg, ctx.job_id);
            if let Ok(raw) = std::fs::read_to_string(&path)
                && let Ok(mut rec) = serde_json::from_str::<DurableJobRecord>(&raw)
                && rec.attempt == ctx.attempt
            {
                if !rec.events.iter().any(|e| e.seq == seq) {
                    rec.events.push(JobEventEntry {
                        seq,
                        step: Some(step.to_string()),
                        kind: "result".to_string(),
                        summary: clean_summary,
                        ts,
                    });
                }
                rec.state = status.to_string();
                rec.last_seq = rec.last_seq.max(seq);
                rec.terminal = Some(term_ev.clone());
                rec.result = Some(clean_resp);
                rec.updated_at_unix = ts.timestamp();
                let _ = Self::write_atomic(&Self::jobs_dir(ctx.cfg), &path, &rec);
            }
        }

        let frame = Envelope::new(
            FrameKind::Event,
            "job.result",
            serde_json::to_value(term_ev).unwrap_or_default(),
        );
        let _ = ctx.out_tx.send(frame).await;
    }

    async fn execute_job(
        &self,
        cfg: &AgentConfig,
        deploy_runner: Option<deploy::CmdRunnerFn>,
        params: JobStartParams,
        actor: String,
        out_tx: mpsc::Sender<Envelope>,
    ) {
        let next_seq = Arc::new(AtomicU64::new(1));
        let rpc_req = RpcRequest {
            idempotency_key: params.idempotency_key.clone(),
            actor,
            timeout_ms: 60_000,
            dry_run: params.dry_run,
            approval_id: params.approval_id.clone(),
            params: params.params.clone(),
        };

        let is_stack_deploy = self.custom_exec.is_none()
            && matches!(
                params.method.as_str(),
                "git.deploy_compose"
                    | "docker.compose_apply"
                    | "docker.compose_down"
                    | "docker.safe_pull"
            )
            && params.params.get("stack_id").is_some();

        let is_db_or_backup = self.custom_exec.is_none()
            && matches!(
                params.method.as_str(),
                "db.provision" | "backup.run" | "backup.restore"
            );

        let resp = if let Some(ref custom) = self.custom_exec {
            let ctx = JobEmitCtx {
                cfg,
                job_id: params.job_id,
                attempt: params.attempt,
                out_tx: &out_tx,
            };
            self.append_progress(
                &ctx,
                next_seq.fetch_add(1, Ordering::SeqCst),
                "linting",
                &format!("validating {}", params.method),
            )
            .await;
            let r = custom(params.clone()).await;
            self.append_progress(
                &ctx,
                next_seq.fetch_add(1, Ordering::SeqCst),
                "deploying",
                &format!("completed {}", params.method),
            )
            .await;
            r
        } else if is_stack_deploy {
            let mgr_cb = self.clone();
            let cfg_cb = cfg.clone();
            let out_cb = out_tx.clone();
            let seq_cb = next_seq.clone();
            let jid = params.job_id;
            let att = params.attempt;
            let progress_fn: deploy::ProgressFn = Arc::new(move |step, summary| {
                let mgr_inner = mgr_cb.clone();
                let cfg_inner = cfg_cb.clone();
                let out_inner = out_cb.clone();
                let seq = seq_cb.fetch_add(1, Ordering::SeqCst);
                Box::pin(async move {
                    let ctx = JobEmitCtx {
                        cfg: &cfg_inner,
                        job_id: jid,
                        attempt: att,
                        out_tx: &out_inner,
                    };
                    mgr_inner.append_progress(&ctx, seq, &step, &summary).await;
                })
            });
            deploy::execute_stack_job(cfg, deploy_runner.as_ref(), rpc_req, Some(progress_fn)).await
        } else if is_db_or_backup {
            let ctx = JobEmitCtx {
                cfg,
                job_id: params.job_id,
                attempt: params.attempt,
                out_tx: &out_tx,
            };
            self.append_progress(
                &ctx,
                next_seq.fetch_add(1, Ordering::SeqCst),
                "linting",
                &format!("validating {}", params.method),
            )
            .await;
            let r = match params.method.as_str() {
                "db.provision" => {
                    crate::databases::handle_db_provision(cfg, deploy_runner.as_ref(), rpc_req)
                        .await
                }
                "backup.run" => {
                    crate::databases::handle_backup_run_with_runner(
                        cfg,
                        deploy_runner.as_ref(),
                        rpc_req,
                    )
                    .await
                }
                "backup.restore" => {
                    crate::databases::handle_backup_restore_with_runner(
                        cfg,
                        deploy_runner.as_ref(),
                        rpc_req,
                    )
                    .await
                }
                _ => unreachable!(),
            };
            self.append_progress(
                &ctx,
                next_seq.fetch_add(1, Ordering::SeqCst),
                "deploying",
                &format!("completed {}", params.method),
            )
            .await;
            r
        } else {
            let ctx = JobEmitCtx {
                cfg,
                job_id: params.job_id,
                attempt: params.attempt,
                out_tx: &out_tx,
            };
            self.append_progress(
                &ctx,
                next_seq.fetch_add(1, Ordering::SeqCst),
                "linting",
                &format!("validating {}", params.method),
            )
            .await;
            let r = dispatch_rpc_prelocked(cfg, &params.method, rpc_req).await;
            self.append_progress(
                &ctx,
                next_seq.fetch_add(1, Ordering::SeqCst),
                "deploying",
                &format!("completed {}", params.method),
            )
            .await;
            r
        };

        let ctx = JobEmitCtx {
            cfg,
            job_id: params.job_id,
            attempt: params.attempt,
            out_tx: &out_tx,
        };
        let final_seq = next_seq.fetch_add(1, Ordering::SeqCst);
        self.record_terminal(&ctx, final_seq, "verifying", resp)
            .await;
    }

    pub async fn handle_job_status(&self, cfg: &AgentConfig, req: RpcRequest) -> RpcResponse {
        let Ok(params) = serde_json::from_value::<JobStatusParams>(req.params) else {
            return RpcResponse::failure(
                ErrorCode::ValidationFailed,
                "expected JobStatusParams",
                false,
            );
        };
        let reply = match self.load_record(cfg, params.job_id) {
            Some(rec) if rec.attempt == params.attempt => {
                let replayed_events: Vec<JobEventEntry> = rec
                    .events
                    .into_iter()
                    .filter(|e| e.seq > params.after_seq)
                    .collect();
                JobStatusReply {
                    job_id: params.job_id,
                    attempt: params.attempt,
                    state: rec.state.clone(),
                    last_seq: rec.last_seq,
                    replayed_events,
                    result: rec.result,
                    terminal_status: rec.terminal.map(|t| t.status),
                }
            }
            _ => JobStatusReply {
                job_id: params.job_id,
                attempt: params.attempt,
                state: "unknown".to_string(),
                last_seq: 0,
                replayed_events: Vec::new(),
                result: None,
                terminal_status: None,
            },
        };
        RpcResponse::success(serde_json::to_value(reply).unwrap_or_default())
    }

    pub async fn handle_job_ack(&self, cfg: &AgentConfig, ack: JobAckEvent) {
        let _guard = match self.journal_lock.lock() {
            Ok(g) => g,
            Err(_) => return,
        };
        let path = Self::job_path(cfg, ack.job_id);
        let Ok(raw) = std::fs::read_to_string(&path) else {
            return;
        };
        let Ok(mut rec) = serde_json::from_str::<DurableJobRecord>(&raw) else {
            return;
        };
        if rec.attempt != ack.attempt {
            return;
        }
        if ack.acked_seq > rec.acked_seq {
            rec.acked_seq = ack.acked_seq;
            rec.updated_at_unix = Utc::now().timestamp();
            let _ = Self::write_atomic(&Self::jobs_dir(cfg), &path, &rec);
        }
    }

    pub async fn replay_unacked(&self, cfg: &AgentConfig, out_tx: &mpsc::Sender<Envelope>) {
        let records = {
            let _guard = match self.journal_lock.lock() {
                Ok(g) => g,
                Err(_) => return,
            };
            let Ok(entries) = std::fs::read_dir(Self::jobs_dir(cfg)) else {
                return;
            };
            let mut list = Vec::new();
            for entry in entries.flatten() {
                let p = entry.path();
                if p.extension().and_then(|e| e.to_str()) != Some("json") {
                    continue;
                }
                if let Ok(raw) = std::fs::read_to_string(&p)
                    && let Ok(rec) = serde_json::from_str::<DurableJobRecord>(&raw)
                    && rec.last_seq > rec.acked_seq
                {
                    list.push(rec);
                }
            }
            list
        };

        for rec in records {
            let term_seq = rec.terminal.as_ref().map(|t| t.seq);
            for ev in &rec.events {
                if ev.seq <= rec.acked_seq {
                    continue;
                }
                if term_seq == Some(ev.seq) {
                    continue;
                }
                let frame = Envelope::new(
                    FrameKind::Event,
                    "job.progress",
                    serde_json::to_value(JobProgressEvent {
                        job_id: rec.job_id,
                        attempt: rec.attempt,
                        seq: ev.seq,
                        step: ev.step.clone(),
                        summary: ev.summary.clone(),
                    })
                    .unwrap_or_default(),
                );
                let _ = out_tx.send(frame).await;
            }
            if let Some(term) = rec.terminal
                && term.seq > rec.acked_seq
            {
                let frame = Envelope::new(
                    FrameKind::Event,
                    "job.result",
                    serde_json::to_value(term).unwrap_or_default(),
                );
                let _ = out_tx.send(frame).await;
            }
        }
    }
}
