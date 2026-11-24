use alloyguard::mcp::AlloyGuardServer;
use alloyguard::policy::{PolicyConfig, PolicyEngine};
use alloyguard::simulator::{EvmSimulator, SandboxState};
use anyhow::{Context, Result};
use rmcp::transport::stdio;
use rmcp::ServiceExt;
use std::path::PathBuf;
use tracing_subscriber::EnvFilter;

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

    let policy_path = std::env::var("ALLOYGUARD_POLICY")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("policy.toml"));

    tracing::info!(path = %policy_path.display(), "Loading AlloyGuard policy");
    let config = PolicyConfig::from_file(&policy_path)
        .with_context(|| format!("failed to load policy from {}", policy_path.display()))?;

    let simulator = EvmSimulator::new(SandboxState::default_seeded());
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
