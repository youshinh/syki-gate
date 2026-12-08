use syki_gate_cli::{config, fetch_ort, mcp_bridge, server, win_sec};

use clap::{Parser, Subcommand};
use config::SykiGateConfig;
use std::net::SocketAddr;
use std::path::PathBuf;
use syki_filter_core::layer2_ort::PiiEngineConfig;
use syki_gate_engines::worker::PiiWorkerHandle;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(name = "syki-gate", version, about = "syki::gate local PII protection MCP server")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the local HTTP/MCP daemon on 127.0.0.1:8787
    Serve {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        token_path: Option<PathBuf>,
    },
    /// Stateless stdio <-> HTTP MCP bridge (does not initialize ONNX Runtime)
    Mcp {
        #[arg(long, default_value = "http://127.0.0.1:8787")]
        url: String,
        #[arg(long)]
        token_path: Option<PathBuf>,
    },
    /// Download and verify onnxruntime.dll (v1.23.2) into executable directory
    FetchOrt {
        #[arg(long)]
        dest_dir: Option<PathBuf>,
    },
}

fn resolve_token_path(cli_path: Option<PathBuf>) -> PathBuf {
    cli_path
        .or_else(|| {
            std::env::var_os("SYKI_TOKEN_PATH")
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
        })
        .unwrap_or_else(win_sec::default_token_path)
}

fn main() {
    let cli = Cli::parse();

    match cli.command {
        Commands::FetchOrt { dest_dir } => {
            if let Err(e) = fetch_ort::run_fetch_ort(dest_dir) {
                eprintln!("[fetch-ort] ERROR: {e}");
                std::process::exit(1);
            }
        }
        Commands::Mcp { url, token_path } => {
            let tok_path = resolve_token_path(token_path);
            if let Err(e) = mcp_bridge::run_mcp_bridge(&url, &tok_path) {
                eprintln!("[syki-gate mcp] ERROR: {e}");
                std::process::exit(1);
            }
        }
        Commands::Serve { config, token_path } => {
            tracing_subscriber::fmt()
                .with_env_filter(EnvFilter::from_default_env())
                .with_writer(std::io::stderr)
                .init();

            if let Err(e) = win_sec::harden_dll_search_path() {
                eprintln!("[syki-gate serve] DLL hardening failed: {e}");
                std::process::exit(1);
            }

            let cfg = match SykiGateConfig::load_or_default(config.as_deref()) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("[syki-gate serve] Config error: {e}");
                    std::process::exit(1);
                }
            };

            let addr: SocketAddr = match cfg.listen.parse::<SocketAddr>() {
                Ok(a) if a.ip().is_loopback() => a,
                Ok(a) => {
                    eprintln!("[syki-gate serve] Refusing non-loopback listen address: {a}");
                    std::process::exit(1);
                }
                Err(e) => {
                    eprintln!("[syki-gate serve] Invalid listen address {}: {e}", cfg.listen);
                    std::process::exit(1);
                }
            };

            if let Err(e) = cfg.validate_startup() {
                eprintln!("[syki-gate serve] Upstream URL validation failed (Fail-Closed): {e}");
                std::process::exit(1);
            }

            if cfg.routing.enabled
                && cfg.routing.offload_target == config::OffloadTarget::LocalOpenAi
            {
                if let Err(e) = cfg.routing.effective_local_openai_url() {
                    eprintln!("[syki-gate serve] Routing config error (Fail-Closed): {e}");
                    std::process::exit(1);
                }
            }

            let ort_dll = fetch_ort::resolve_ort_dll(cfg.ort_dll_path.as_deref());
            if let (Some(ref dll_path), Some(ref expected_sha)) =
                (&ort_dll, &cfg.ort_expected_sha256)
            {
                if let Err(e) = win_sec::verify_file_sha256(dll_path, expected_sha) {
                    eprintln!("[syki-gate serve] ORT DLL verification failed (Fail-Closed): {e}");
                    std::process::exit(1);
                }
            }

            let worker = if cfg.enable_layer2
                && syki_filter_core::EnabledGroups::from_preset(cfg.preset).needs_layer2()
            {
                let engine_cfg = PiiEngineConfig::from_dir(&cfg.model_dir, ort_dll);
                match PiiWorkerHandle::spawn_pool(
                    engine_cfg,
                    cfg.worker_queue_capacity,
                    cfg.worker_count,
                ) {
                    Ok(w) => Some(w),
                    Err(e) => {
                        eprintln!("[syki-gate serve] Layer 2 worker init failed (Fail-Closed): {e}");
                        std::process::exit(1);
                    }
                }
            } else {
                None
            };

            let token = win_sec::generate_session_token();
            let tok_path = resolve_token_path(token_path);
            if let Err(e) = win_sec::write_session_token_atomic(&tok_path, &token) {
                eprintln!("[syki-gate serve] Failed to write session token: {e}");
                std::process::exit(1);
            }

            let state = server::AppState::new(cfg, addr.port(), token, worker);
            let app = server::build_router(state);

            let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
            rt.block_on(async move {
                let listener = tokio::net::TcpListener::bind(addr)
                    .await
                    .expect("bind loopback address");
                eprintln!("[syki-gate serve] Listening on http://{addr}");
                axum::serve(listener, app).await.expect("serve");
            });
        }
    }
}
