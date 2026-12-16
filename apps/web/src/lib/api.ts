const API_BASE = '/opsku/api/v1';

let csrfToken: string | null = null;

export function setCsrfToken(token: string | null): void {
	csrfToken = token;
}

export function getCsrfToken(): string | null {
	return csrfToken;
}

export class ApiError extends Error {
	status: number;
	retryAfter: number | null;
	code: string | null;

	constructor(
		status: number,
		message: string,
		retryAfter: number | null = null,
		code: string | null = null
	) {
		super(message);
		this.name = 'ApiError';
		this.status = status;
		this.retryAfter = retryAfter;
		this.code = code;
	}
}

function buildUrl(path: string): string {
	if (path.startsWith('/opsku/api/v1')) return path;
	const clean = path.startsWith('/') ? path : `/${path}`;
	return `${API_BASE}${clean}`;
}

export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
	const method = (init.method ?? 'GET').toUpperCase();
	const headers = new Headers(init.headers);
	if (!headers.has('Accept')) {
		headers.set('Accept', 'application/json');
	}
	if (init.body !== undefined && !headers.has('Content-Type')) {
		headers.set('Content-Type', 'application/json');
	}
	if (method !== 'GET' && method !== 'HEAD' && csrfToken) {
		headers.set('X-Opsku-Csrf', csrfToken);
	}

	const res = await fetch(buildUrl(path), {
		...init,
		method,
		headers,
		credentials: 'same-origin'
	});

	if (res.status === 204) {
		return undefined as T;
	}

	let payload: unknown = null;
	const ct = res.headers.get('content-type') ?? '';
	if (ct.includes('application/json')) {
		payload = await res.json().catch(() => null);
	}

	if (!res.ok) {
		const retryRaw = res.headers.get('retry-after');
		const retryAfter = retryRaw ? Number.parseInt(retryRaw, 10) : null;
		let message = `Permintaan gagal (${res.status})`;
		let code: string | null = null;
		if (payload && typeof payload === 'object' && 'error' in payload) {
			const errField = (payload as { error: unknown }).error;
			if (typeof errField === 'string' && errField.trim()) {
				message = errField;
			} else if (errField && typeof errField === 'object') {
				if (
					'code' in errField &&
					typeof (errField as { code: unknown }).code === 'string'
				) {
					code = (errField as { code: string }).code;
				}
				if (
					'message' in errField &&
					typeof (errField as { message: unknown }).message === 'string'
				) {
					message = (errField as { message: string }).message;
				}
			}
		}
		throw new ApiError(res.status, message, Number.isFinite(retryAfter) ? retryAfter : null, code);
	}

	return payload as T;
}

export interface DiskUsage {
	mount: string;
	used_gb: number;
	total_gb: number;
}

export interface NodeSummary {
	id: string;
	name: string;
	env: string;
	capabilities: string[];
	detected_modules: string[];
	features?: string[];
	metrics_interval_secs?: number | null;
	metrics_stale?: boolean;
	connected?: boolean;
	revoked_at?: number | null;
	agent_version: string | null;
	status: string;
	last_seen_at: string | null;
	last_metrics: {
		cpu_pct?: number | null;
		load_avg?: [number, number, number] | null;
		mem_used_mb?: number | null;
		mem_total_mb?: number | null;
		disks?: DiskUsage[] | null;
		uptime_sec?: number | null;
		net_rx_bps?: number | null;
		net_tx_bps?: number | null;
	} | null;
}

export interface NodeMetricPoint {
	recorded_at: number;
	cpu_pct: number;
	mem_used_mb: number;
	mem_total_mb: number;
	disk_mount: string | null;
	disk_used_gb: number | null;
	disk_total_gb: number | null;
	net_rx_bps: number | null;
	net_tx_bps: number | null;
}

export interface NodeMetricsResponse {
	node_id: string;
	window: '1h' | '6h' | '24h' | string;
	status: string;
	connected: boolean;
	metrics_stale: boolean;
	disk_mount: string | null;
	interval_secs: number | null;
	features: string[];
	last_seen_at: string | null;
	revoked_at: number | null;
	points: NodeMetricPoint[];
}

export interface RpcErrorInfo {
	code: string;
	message: string;
	retryable: boolean;
}

export interface RpcResponse<T = Record<string, unknown>> {
	ok: boolean;
	data?: T | null;
	error?: RpcErrorInfo | null;
}

export interface ContainerSummary {
	id: string;
	name: string;
	image: string;
	state: string;
	status: string;
	ports: string;
}

export interface SystemdUnitSummary {
	unit: string;
	load: string;
	active: string;
	sub: string;
}

export interface SysSnapshotData {
	hostname?: string;
	os?: string;
	arch?: string;
	kernel?: string | null;
	detected_modules?: string[];
	capabilities?: string[];
	metrics?: NodeSummary['last_metrics'];
}

export interface ComposeLintFinding {
	line: number;
	severity: 'error' | 'warn' | string;
	rule: string;
	message: string;
}

export interface ComposeLintReport {
	passed: boolean;
	error_count: number;
	warn_count: number;
	findings: ComposeLintFinding[];
}

export async function findApprovedGrant(
	nodeId: string,
	actionScope: string,
	resourceId: string
): Promise<string | null> {
	const res = await api<{
		action_requests: Array<{
			node_id: string | null;
			action_scope: string;
			resource_id: string;
			status: string;
			approval_id: string | null;
			approval_expires_at: number | null;
			approval_consumed_at: number | null;
		}>;
	}>('/action-requests?status=approved&limit=50');
	const now = Math.floor(Date.now() / 1000);
	const match = (res.action_requests ?? []).find(
		(r) =>
			r.status === 'approved' &&
			r.node_id === nodeId &&
			r.action_scope === actionScope &&
			r.resource_id === resourceId &&
			typeof r.approval_id === 'string' &&
			r.approval_id.length > 0 &&
			r.approval_consumed_at === null &&
			(r.approval_expires_at === null || r.approval_expires_at > now)
	);
	return match?.approval_id ?? null;
}

export interface AuthMeResponse {
	user: App.OpsKuUser;
	csrf: string;
	reauthenticated_at: number | null;
	totp_enabled: boolean;
	sso_linked: boolean;
}

export interface AuthStatusResponse {
	initialized: boolean;
	sso_enabled: boolean;
}

export interface ApiKeySummary {
	id: string;
	name: string;
	prefix: string;
	scopes: string[];
	max_role: string;
	created_at: number;
	expires_at: number;
	last_used_at: number | null;
	revoked_at: number | null;
}

export interface UserSummary {
	id: string;
	name: string;
	email: string;
	email_verified: boolean;
	role: 'viewer' | 'operator' | 'admin' | string;
	active: boolean;
	allow_shell: boolean;
	sso_linked: boolean;
	totp_enabled: boolean;
	created_at: number;
}

export interface ProjectEnvironmentSummary {
	id: string;
	project_id: string;
	name: 'dev' | 'staging' | 'prod' | string;
	stack_count: number;
	created_at: number;
}

export interface ProjectSummary {
	id: string;
	slug: string;
	name: string;
	description: string;
	created_by: string;
	created_at: number;
	updated_at: number;
	environments: ProjectEnvironmentSummary[];
}

export interface StackRevisionSummary {
	id: string;
	revision_no: number;
	source_type: 'compose_inline' | 'git_repo' | 'ghcr_image' | string;
	commit_sha: string | null;
	image_digest: string | null;
	manifest_hash: string;
	env_version: number;
	source_timestamp: number | null;
	created_by: string;
	created_at: number;
}

export interface StackDeploymentSummary {
	id: string;
	revision_id: string;
	job_id: string | null;
	request_id: string | null;
	trigger_type: string;
	actor: string;
	status: string;
	created_at: number;
	finished_at: number | null;
}

export interface StackSummary {
	id: string;
	project_id: string;
	environment_id: string;
	node_id: string;
	node_name: string | null;
	project_name: string | null;
	name: string;
	env: 'dev' | 'staging' | 'prod' | string;
	source_type: 'compose_inline' | 'git_repo' | 'ghcr_image' | string;
	approved_workspace: string | null;
	compose_path: string | null;
	has_compose_inline: boolean;
	compose_inline: string | null;
	git_repo_id: number | null;
	git_repo_url: string | null;
	git_branch: string | null;
	has_git_token: boolean;
	image_ref: string | null;
	ghcr_owner_id: number | null;
	ghcr_owner: string | null;
	ghcr_package: string | null;
	ghcr_tag: string | null;
	has_registry_auth: boolean;
	env_keys: string[];
	env_var_count: number;
	env_version: number;
	webhook_key_version: number;
	webhook_url: string;
	auto_deploy: boolean;
	healthcheck_url: string | null;
	revision: number;
	last_good_revision_id: string | null;
	last_good_commit_sha: string | null;
	last_good_digest: string | null;
	status: string;
	created_by: string;
	created_at: number;
	updated_at: number;
	webhook_secret?: string;
}

export interface StackDetailResponse extends StackSummary {
	revisions: StackRevisionSummary[];
	deployments: StackDeploymentSummary[];
}

export interface RotateWebhookResponse {
	stack_id: string;
	webhook_key_version: number;
	webhook_secret: string;
	webhook_url: string;
}

export interface DeploymentEventEntry {
	id?: number;
	job_id?: string;
	attempt?: number;
	seq: number;
	step: string | null;
	kind: string;
	summary: string;
	created_at: number;
}

export interface DeploymentDetailResponse {
	id: string;
	stack_id: string;
	stack_name: string;
	env: string;
	node_id: string;
	node_name: string;
	revision_id: string;
	revision_no: number;
	source_type: string;
	commit_sha: string | null;
	image_digest: string | null;
	manifest_hash: string;
	job_id: string | null;
	request_id: string | null;
	trigger_type: string;
	actor: string;
	status: string;
	step: string | null;
	attempt: number;
	last_seq: number;
	has_gaps: boolean;
	truncated_before_seq: number | null;
	error_code: string | null;
	error_message: string | null;
	result: Record<string, unknown> | null;
	events: DeploymentEventEntry[] | null;
	created_at: number;
	finished_at: number | null;
}

export interface DryRunDeployResponse {
	dry_run: true;
	stack_id: string;
	revision_id: string;
	revision_no: number;
	action: string;
	compose_lint: ComposeLintReport | null;
	preview: Record<string, unknown> | null;
}

export interface StackDeployActionResponse {
	id: string;
	deployment_id: string;
	job_id: string;
	request_id: string | null;
	revision_id: string;
	revision_no: number;
	status: string;
	deduplicated: boolean;
}

export interface ManagedDatabaseSummary {
	id: string;
	node_id: string;
	node_name: string;
	name: string;
	engine: 'postgres' | 'mysql' | 'redis' | string;
	version: string;
	env: 'dev' | 'staging' | 'prod' | string;
	container_name: string;
	host: string;
	port: number;
	data_dir: string;
	database_name: string | null;
	username: string | null;
	status: 'provisioning' | 'running' | 'stopped' | 'failed' | 'restore_blocked' | 'quarantined' | string;
	schedule_id: string | null;
	blocked_reason: string | null;
	last_restore_at: number | null;
	last_backup_at: number | null;
	artifact_count: number;
	created_by: string;
	created_at: number;
	updated_at: number;
}

export interface BackupArtifactSummary {
	id: string;
	run_id: string | null;
	database_id: string | null;
	node_id: string;
	target: string;
	engine: string;
	engine_version: string;
	local_path: string;
	s3_bucket: string | null;
	s3_key: string | null;
	s3_version_id: string | null;
	s3_etag: string | null;
	bytes: number;
	sha256: string;
	gzip_verified: boolean;
	engine_verified: boolean;
	quarantined: boolean;
	quarantine_reason: string | null;
	created_by: string;
	created_at: number;
}

export interface BackupRestoreSummary {
	id: string;
	artifact_id: string;
	job_id: string | null;
	request_id: string | null;
	pre_snapshot_artifact_id: string | null;
	status: string;
	sentinel_verified: boolean;
	error_message: string | null;
	actor: string;
	created_at: number;
	finished_at: number | null;
}

export interface BackupScheduleSummary {
	id: string;
	node_id: string;
	database_id: string | null;
	name: string;
	interval_secs: number;
	params: Record<string, unknown>;
	enabled: boolean;
	backfill_status: 'pending' | 'done' | 'quarantined' | string;
	quarantine_reason: string | null;
	last_run_at: string | null;
	last_status: string | null;
	next_run_at: string;
}

export interface EdgeDomainSummary {
	id: string;
	node_id: string;
	node_name: string;
	stack_id: string;
	stack_name: string;
	hostname: string;
	target_port: number;
	provider: 'caddy' | 'cloudflare_local' | 'cloudflare_remote' | string;
	tunnel_id: string | null;
	cf_account_id: string | null;
	has_cf_token: boolean;
	revision: number;
	desired_state: 'pending' | 'active' | 'deleting' | string;
	observed_state: 'unapplied' | 'active' | 'syncing' | 'error' | 'deleting' | 'deleted' | 'unsupported' | string;
	last_synced_at: number | null;
	last_error: string | null;
	created_by: string;
	created_at: number;
	updated_at: number;
}

export interface FirewallRuleSummary {
	id: string;
	node_id: string;
	node_name: string;
	rule_name: string;
	iface: string;
	dest_ip: string;
	port: number;
	protocol: string;
	source_ips: string[];
	ttl_secs: number;
	expires_at: number;
	state: 'awaiting_approval' | 'pending' | 'active' | 'revoke_pending' | 'revoked' | 'expired' | 'error' | string;
	request_id: string | null;
	created_by: string;
	attempts: number;
	next_retry_at: number | null;
	last_error: string | null;
	last_observed_at: number | null;
	created_at: number;
	updated_at: number;
	revoked_at: number | null;
}

export interface FirewallRulesResponse {
	rules: FirewallRuleSummary[];
	detected_ip: string | null;
	quick_allow_available: boolean;
	quick_allow_reason: string | null;
}

export interface AlertRuleSummary {
	id: string;
	name: string;
	kind: 'offline' | 'high_cpu' | 'high_mem' | 'high_disk' | 'failed_deploy' | 'failed_backup' | string;
	node_id: string | null;
	node_name: string | null;
	threshold: number | null;
	channel: 'webhook' | 'telegram' | string;
	destination_hint: string;
	cooldown_secs: number;
	enabled: boolean;
	created_by: string;
	created_at: number;
	updated_at: number;
}

export interface AlertEventSummary {
	id: string;
	rule_id: string;
	rule_name: string;
	node_id: string | null;
	node_name: string | null;
	kind: string;
	channel: string;
	dedup_key: string;
	summary: string;
	payload: Record<string, unknown>;
	delivery_status: 'pending' | 'sending' | 'sent' | 'failed' | string;
	attempts: number;
	next_retry_at: number | null;
	sent_at: number | null;
	last_error: string | null;
	is_test: boolean;
	created_at: number;
	updated_at: number;
}

export interface AlertTestResult {
	event_id: string;
	delivery_status: string;
	attempts: number;
	sent_at: number | null;
	last_error: string | null;
}

export interface OperationSummary {
	id: string;
	node_id: string;
	actor: string;
	method: string;
	idempotency_key: string;
	dry_run: boolean;
	approval_id: string | null;
	status: string;
	ok: boolean | null;
	created_at: string;
	finished_at: string | null;
}

export interface AuditLogSummary {
	id: string;
	actor: string;
	node_id: string | null;
	action: string;
	metadata: Record<string, unknown>;
	created_at: string;
}

export interface FleetDeploymentSummary {
	id: string;
	stack_id: string;
	stack_name: string;
	env: string;
	node_id: string;
	node_name: string;
	revision_id: string;
	revision_no: number;
	source_type: string;
	commit_sha: string | null;
	image_digest: string | null;
	job_id: string | null;
	request_id: string | null;
	trigger_type: string;
	actor: string;
	status: string;
	step: string | null;
	last_seq: number;
	has_gaps: boolean;
	truncated_before_seq: number | null;
	error_code: string | null;
	error_message: string | null;
	created_at: number;
	finished_at: number | null;
}
