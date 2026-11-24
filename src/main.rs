use alloyguard::mcp::AlloyGuardServer;
use alloyguard::policy::{PolicyConfig, PolicyEngine};
use alloyguard::simulator::{EvmSimulator, SandboxState};
use anyhow::{bail, Context, Result};
use rmcp::transport::stdio;
use rmcp::ServiceExt;
use std::path::PathBuf;
use tracing_subscriber::EnvFilter;

struct CliArgs {
    policy_path: PathBuf,
    rpc_url: Option<String>,
}

fn parse_cli_args() -> Result<CliArgs> {
    let mut policy_path = std::env::var("ALLOYGUARD_POLICY")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("policy.toml"));
    let mut rpc_url = std::env::var("ALLOYGUARD_RPC_URL")
        .ok()
        .filter(|s| !s.trim().is_empty());

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--rpc-url" => {
                let val = args
                    .next()
                    .context("--rpc-url requires a URL argument")?;
                rpc_url = Some(val);
            }
            "--policy" => {
                let val = args
                    .next()
                    .context("--policy requires a file path argument")?;
                policy_path = PathBuf::from(val);
            }
            other if other.starts_with("--rpc-url=") => {
                rpc_url = Some(other.trim_start_matches("--rpc-url=").to_string());
            }
            other if other.starts_with("--policy=") => {
                policy_path = PathBuf::from(other.trim_start_matches("--policy="));
            }
            other => bail!("unknown CLI argument: {other}"),
        }
    }

    Ok(CliArgs {
        policy_path,
        rpc_url,
    })
}

#[tokio::main]
async fn main() -> Result<()> {
    // CRITICAL FOR MCP STDIO SERVERS: all logs MUST go to stderr so stdout stays pure JSON-RPC.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_ansi(false)
        .init();

    let cli = parse_cli_args()?;

    tracing::info!(path = %cli.policy_path.display(), "Loading AlloyGuard policy");
    let config = PolicyConfig::from_file(&cli.policy_path)
        .with_context(|| format!("failed to load policy from {}", cli.policy_path.display()))?;

    let simulator = match cli.rpc_url {
        Some(url) => {
            tracing::info!(rpc_url = %url, "Starting AlloyGuard in RPC Fork mode (AlloyDB + isolated CacheDB)");
            EvmSimulator::new_rpc_fork(url)?
        }
        None => {
            tracing::info!("Starting AlloyGuard in offline in-memory sandbox mode");
            EvmSimulator::new(SandboxState::default_seeded())
        }
    };

    let policy_engine = PolicyEngine::new(config);
    let server = AlloyGuardServer::new(simulator, policy_engine);

    tracing::info!("Starting AlloyGuard MCP server on stdio");
    let service = server
        .serve(stdio())
        .await
        .map_err(|e| anyhow::anyhow!("MCP server initialization failed: {e}"))?;

    service
        .waiting()
        .await
        .map_err(|e| anyhow::anyhow!("MCP server terminated with error: {e}"))?;

    Ok(())
}
