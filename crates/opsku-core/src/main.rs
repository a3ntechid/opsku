use opsku_core::{
    AppState, auth, build_router_with_config, config::CoreConfig, init_db, spawn_backup_scheduler,
};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

    let cfg = match CoreConfig::from_env() {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = %e, "opsku-core refused to start (fail-closed)");
            std::process::exit(1);
        }
    };

    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if !args.is_empty() && (args.len() != 1 || args[0] != "setup-code") {
        eprintln!("usage: opsku-core [setup-code]");
        std::process::exit(2);
    }
    let db = init_db(&cfg.database_url)
        .await
        .expect("failed to initialize opsku-core database");

    if !args.is_empty() {
        match auth::issue_setup_code(&db).await {
            Ok(code) => println!("{code}"),
            Err(_) => {
                eprintln!("setup code unavailable: check database or initialization status");
                std::process::exit(1);
            }
        }
        return;
    }

    let _ = opsku_core::fleet::mark_online_unconfirmed(&db).await;
    let _ = opsku_core::jobs::reconcile_on_boot(&db, chrono::Utc::now().timestamp()).await;

    let state = AppState::new(db, cfg.admin_token.clone())
        .with_browser_config(cfg.public_origin.clone(), cfg.trusted_proxy_cidrs.clone())
        .with_security_config(&cfg.signing_key, cfg.sso.clone())
        .expect("failed to initialize security configuration");
    spawn_backup_scheduler(state.clone());
    opsku_core::spawn_edge_firewall_reconciler(state.clone());
    opsku_core::spawn_alert_worker(state.clone());
    opsku_core::jobs::spawn_job_worker(state.clone());
    let app = build_router_with_config(state, &cfg);
    let listener = tokio::net::TcpListener::bind(cfg.bind_addr)
        .await
        .expect("failed to bind listener");

    tracing::info!(addr = %cfg.bind_addr, base_path = %cfg.base_path, "opsku-core listening");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .await
    .expect("opsku-core server exited with error");
}
