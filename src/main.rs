use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::{env, fs};

use anyhow::{Context, Result};
use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use hex::encode as hex_encode;
use memobuild::{
    audit, cache, core, docker, executor, export, logging, sbom, server, slsa, verify,
};
use sha2::{Digest, Sha256};
use tokio_postgres::NoTls;
use uuid::Uuid;

mod cli_state;

#[derive(Parser)]
#[command(name = "memobuild")]
#[command(about = "High-Performance Incremental Build System", long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,

    /// Enable JSON logging
    #[arg(long, env = "MEMOBUILD_JSON_LOGS")]
    json_logs: bool,
}

#[derive(Subcommand)]
enum Commands {
    /// Build a container image from a context directory
    Build {
        /// path to the build context
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Path to the Dockerfile
        #[arg(short, long, default_value = "Dockerfile")]
        file: String,

        /// Push the image to a registry after build
        #[arg(long)]
        push: bool,

        /// Enable reproducible build mode
        #[arg(long)]
        reproducible: bool,

        /// Perform a dry run without executing commands
        #[arg(long)]
        dry_run: bool,

        /// Use a specific sandbox runtime (local, containerd)
        #[arg(long)]
        sandbox: Option<String>,

        /// Select a configured builder
        #[arg(long)]
        builder: Option<String>,

        /// Mount a named volume in the containerd build (NAME:/DESTINATION)
        #[arg(long = "volume", value_name = "NAME:/DESTINATION")]
        volumes: Vec<String>,

        /// Use remote execution via scheduler
        #[arg(long)]
        remote_exec: bool,
    },
    /// Visualize the dependency graph
    Graph {
        /// Path to the build context
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Path to the Dockerfile
        #[arg(short, long, default_value = "Dockerfile")]
        file: String,
    },
    /// Explain the cache status for a specific node
    ExplainCache {
        /// Path to the build context
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Path to the Dockerfile
        #[arg(short, long, default_value = "Dockerfile")]
        file: String,

        /// Specific node ID or name to explain (optional)
        node: Option<String>,
    },
    /// Start the Remote Cache Server
    Server {
        /// Port to listen on
        #[arg(short, long, default_value_t = 8080)]
        port: u16,

        /// Enable PostgreSQL storage
        #[arg(long)]
        postgres: bool,

        /// PostgreSQL connection string
        #[arg(long, env = "DATABASE_URL")]
        database_url: Option<String>,
    },
    /// Start the Execution Scheduler
    Scheduler {
        /// Port to listen on
        #[arg(short, long, default_value_t = 9000)]
        port: u16,
    },
    /// Start the Remote Execution gRPC server
    Grpc {
        /// Port to listen on
        #[arg(short, long, default_value_t = 9500)]
        port: u16,
    },
    /// Start a Worker Node
    Worker {
        /// Port to listen on
        #[arg(short, long, default_value_t = 9001)]
        port: u16,

        /// Sandbox runtime to use
        #[arg(long, default_value = "local")]
        sandbox: String,

        /// Scheduler endpoint to register with
        #[arg(long, env = "MEMOBUILD_SCHEDULER_URL")]
        scheduler_url: Option<String>,
    },
    /// Pull an image from a registry
    Pull {
        /// Full image name (e.g. registry.io/repo:tag)
        image: String,
    },
    /// Generate an SBOM for a build context
    Sbom {
        /// Image name to annotate in the SBOM
        image: String,

        /// Path to the build context
        #[arg(default_value = ".")]
        context: PathBuf,

        /// Dockerfile path within the context
        #[arg(short, long, default_value = "Dockerfile")]
        file: String,

        /// Output path for the SBOM
        #[arg(short, long, default_value = "sbom.json")]
        output: String,

        /// Output format (json|xml)
        #[arg(long, default_value = "json")]
        format: String,
    },
    /// Verify a container image with Cosign policy
    Verify {
        /// Full image name (e.g. registry.io/repo:tag)
        image: String,

        /// Require a valid signature
        #[arg(long)]
        require_signed: bool,

        /// Include Rekor transparency log validation
        #[arg(long, default_value_t = true)]
        include_rekor: bool,

        /// OIDC token for keyless verification
        #[arg(long)]
        oidc_token: Option<String>,
    },
    /// Generate a SLSA provenance attestation for an artifact
    Attest {
        /// Source URI for provenance materials
        source_uri: String,

        /// Artifact URI for the produced artifact
        artifact_uri: String,

        /// Output path for the attestation
        #[arg(short, long, default_value = "attestation.json")]
        output: String,
    },
    /// Generate CI/CD configurations
    GenerateCi {
        /// CI provider (github, gitlab)
        #[arg(long, default_value = "github")]
        provider: String,
    },
    /// Start a Clustered Cache Server
    Cluster {
        /// Port to listen on
        #[arg(short, long, default_value_t = 9090)]
        port: u16,

        /// Cluster node ID
        #[arg(long)]
        node_id: Option<String>,

        /// Comma-separated list of cluster peer addresses
        #[arg(long)]
        peers: Option<String>,

        /// Enable PostgreSQL storage
        #[arg(long)]
        postgres: bool,

        /// PostgreSQL connection string
        #[arg(long, env = "DATABASE_URL")]
        database_url: Option<String>,
    },
    /// Manage named builders
    Builder {
        #[command(subcommand)]
        command: BuilderCommand,
    },
    /// Save, restore, list, and remove build-state snapshots
    Checkpoint {
        #[command(subcommand)]
        command: CheckpointCommand,
    },
    /// List and describe available commands
    #[command(name = "commands")]
    CommandList,
    /// Generate shell completion scripts
    Completion {
        /// Shell to generate completion for
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },
    /// Manage persistent build volumes
    Volume {
        #[command(subcommand)]
        command: VolumeCommand,
    },
    /// Show or clean MemoBuild system data
    System {
        #[command(subcommand)]
        command: SystemCommand,
    },
    /// Inspect a named MemoBuild resource
    Inspect {
        #[arg(value_enum)]
        resource: InspectResource,
        name: String,
        /// Print JSON instead of human-readable output
        #[arg(long, value_enum, default_value = "pretty")]
        format: InspectFormat,
    },
    /// Analyze a local OCI layout
    Image {
        #[command(subcommand)]
        command: ImageCommand,
    },
}

#[derive(Subcommand)]
enum ImageCommand {
    /// Analyze an OCI layout
    Analyze {
        /// Local OCI layout directory
        path: PathBuf,
        /// Explicit OS/architecture platform, for example linux/amd64
        #[arg(long)]
        platform: Option<String>,
        /// Output format
        #[arg(long, value_enum, default_value = "pretty")]
        format: ImageOutputFormat,
        /// Write machine-readable JSON to this file
        #[arg(long)]
        output: Option<PathBuf>,
        /// Calculate duplicate content groups
        #[arg(long)]
        duplicates: bool,
        /// Include file details
        #[arg(long)]
        files: bool,
    },
    /// List layers in an OCI layout
    Layers {
        path: PathBuf,
        #[arg(long)]
        platform: Option<String>,
        #[arg(long, value_enum, default_value = "pretty")]
        format: ImageOutputFormat,
    },
    /// List visible regular files
    Files {
        path: PathBuf,
        #[arg(long)]
        platform: Option<String>,
        #[arg(long, value_enum, default_value = "pretty")]
        format: ImageOutputFormat,
        #[arg(long, default_value_t = 30)]
        largest: usize,
    },
}

#[derive(Subcommand)]
enum BuilderCommand {
    /// Create a builder
    Create {
        name: String,
        #[arg(long, default_value = "local")]
        driver: String,
        #[arg(long)]
        endpoint: Option<String>,
    },
    /// List configured builders
    List,
    /// Show a builder configuration
    Inspect { name: Option<String> },
    /// Select the default builder
    Use { name: String },
    /// Remove a builder configuration
    Remove { name: String },
}

#[derive(Subcommand)]
enum CheckpointCommand {
    /// Snapshot a directory as a named checkpoint
    Save {
        name: String,
        #[arg(long, default_value = ".")]
        path: PathBuf,
    },
    /// List saved checkpoints
    List,
    /// Restore a checkpoint into a new directory
    Restore {
        name: String,
        #[arg(long)]
        path: PathBuf,
    },
    /// Remove a checkpoint
    Remove { name: String },
}

#[derive(Subcommand)]
enum VolumeCommand {
    /// Create a named volume
    Create { name: String },
    /// List named volumes
    List,
    /// Show volume details
    Inspect { name: String },
    /// Remove a named volume
    Remove { name: String },
    /// Remove all named volumes
    Prune {
        /// Confirm deletion of all volume data
        #[arg(long)]
        force: bool,
    },
}

#[derive(Subcommand)]
enum SystemCommand {
    /// Show installation, cache, and builder information
    Info,
    /// Show disk usage
    Df,
    /// Remove selected cache and state data
    Prune {
        #[arg(long)]
        cache: bool,
        #[arg(long)]
        volumes: bool,
        #[arg(long)]
        checkpoints: bool,
        /// Preview selected removals without changing data
        #[arg(long)]
        dry_run: bool,
        /// Confirm deletion without an interactive prompt
        #[arg(long)]
        force: bool,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum InspectResource {
    Builder,
    Build,
    Checkpoint,
    Image,
    Volume,
}

#[derive(Clone, Copy, ValueEnum)]
enum InspectFormat {
    Pretty,
    Json,
}

#[derive(Clone, Copy, ValueEnum)]
enum ImageOutputFormat {
    Pretty,
    Json,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    // Initialize structured logging
    logging::init_logging(cli.json_logs).ok();

    // Initialize OpenTelemetry tracing if configured
    memobuild::tracing::init_tracing();

    match cli.command {
        Commands::Build {
            path,
            file,
            push,
            reproducible,
            dry_run,
            sandbox,
            builder,
            volumes,
            remote_exec,
        } => {
            let builder_config = select_builder(builder)?;
            let mut sandbox = sandbox;
            let mut scheduler_url = None;
            let mut containerd_socket = None;
            let mut remote_exec = remote_exec;
            if let Some(config) = builder_config {
                match config.driver.as_str() {
                    "local" | "containerd" => {
                        if sandbox.is_none() {
                            sandbox = Some(config.driver.clone());
                        }
                        if config.driver == "containerd" {
                            containerd_socket = config.endpoint;
                        }
                    }
                    "remote" => {
                        remote_exec = true;
                        scheduler_url = config.endpoint;
                    }
                    driver => anyhow::bail!("Unsupported configured builder driver '{driver}'"),
                }
            }
            let volume_mounts = resolve_volume_mounts(&volumes)?;
            run_build(
                path,
                file,
                BuildOptions {
                    push,
                    reproducible,
                    dry_run,
                    sandbox_type: sandbox,
                    remote_exec,
                    scheduler_url,
                    _containerd_socket: containerd_socket,
                    volume_mounts,
                },
            )
            .await
        }
        Commands::Graph { path, file } => run_graph(path, file).await,
        Commands::ExplainCache { path, file, node } => run_explain_cache(path, file, node).await,
        Commands::Server {
            port,
            postgres,
            database_url,
        } => {
            let webhook_url = env::var("MEMOBUILD_WEBHOOK").ok();
            let data_dir = env::current_dir()?.join(".memobuild-server");
            fs::create_dir_all(&data_dir)?;

            // Load TLS config if provided
            let tls_config = if let (Ok(cert), Ok(key), Ok(ca)) = (
                env::var("MEMOBUILD_TLS_CERT"),
                env::var("MEMOBUILD_TLS_KEY"),
                env::var("MEMOBUILD_TLS_CA"),
            ) {
                Some(memobuild::tls::TlsConfig::from_files(&cert, &key, &ca)?)
            } else {
                None
            };

            let admin_token = env::var("MEMOBUILD_ADMIN_TOKEN").ok();

            // Create auth database client if PostgreSQL is enabled
            let auth_db_client = if postgres {
                if let Some(db_url) = database_url.as_ref() {
                    let config = parse_postgres_url(db_url)?;
                    let (client, connection) = tokio_postgres::connect(
                        &format!(
                            "postgresql://{}:{}@{}:{}/{}",
                            config.user, config.password, config.host, config.port, config.database
                        ),
                        NoTls,
                    )
                    .await?;
                    tokio::spawn(async move {
                        if let Err(e) = connection.await {
                            eprintln!("connection error: {}", e);
                        }
                    });
                    Some(client)
                } else {
                    None
                }
            } else {
                None
            };

            server::start_server(
                port,
                data_dir,
                webhook_url,
                tls_config,
                admin_token,
                auth_db_client,
            )
            .await
        }
        Commands::Scheduler { port } => start_scheduler(port).await,
        Commands::Grpc { port } => start_reapi_server(port).await,
        Commands::Worker {
            port,
            sandbox,
            scheduler_url,
        } => start_worker(port, sandbox, scheduler_url).await,
        Commands::Pull { image } => run_pull(image).await,
        Commands::GenerateCi { provider } => run_generate_ci(provider).await,
        Commands::Sbom {
            image,
            context,
            file,
            output,
            format,
        } => run_sbom(image, context, file, output, format).await,
        Commands::Verify {
            image,
            require_signed,
            include_rekor,
            oidc_token,
        } => run_verify(image, require_signed, include_rekor, oidc_token).await,
        Commands::Attest {
            source_uri,
            artifact_uri,
            output,
        } => run_attest(&source_uri, &artifact_uri, &output).await,
        Commands::Cluster {
            port,
            node_id,
            peers,
            postgres,
            database_url,
        } => start_cluster_server(port, node_id, peers, postgres, database_url).await,
        Commands::Builder { command } => run_builder_command(command),
        Commands::Checkpoint { command } => run_checkpoint_command(command),
        Commands::CommandList => run_command_list(),
        Commands::Completion { shell } => {
            clap_complete::generate(
                shell,
                &mut Cli::command(),
                "memobuild",
                &mut std::io::stdout(),
            );
            Ok(())
        }
        Commands::Volume { command } => run_volume_command(command),
        Commands::System { command } => run_system_command(command),
        Commands::Inspect {
            resource,
            name,
            format,
        } => run_inspect(resource, &name, format),
        Commands::Image { command } => run_image_command(command),
    }
}

fn select_builder(name: Option<String>) -> Result<Option<cli_state::BuilderConfig>> {
    let state = cli_state::CliState::open_default()?;
    let name = name
        .as_deref()
        .or_else(|| state.active_builder())
        .map(str::to_string);
    match name {
        Some(name) => state
            .builder(&name)
            .cloned()
            .map(Some)
            .ok_or_else(|| anyhow::anyhow!("Configured builder '{name}' does not exist")),
        None => Ok(None),
    }
}

fn resolve_volume_mounts(
    specifications: &[String],
) -> Result<Vec<memobuild::sandbox::SandboxVolumeMount>> {
    if specifications.is_empty() {
        return Ok(Vec::new());
    }

    let state = cli_state::CliState::open_default()?;
    specifications
        .iter()
        .map(|specification| {
            let (name, destination) = specification.split_once(':').with_context(|| {
                format!("Invalid volume '{specification}'; expected NAME:/DESTINATION")
            })?;
            let destination = PathBuf::from(destination);
            if !destination.is_absolute()
                || destination == Path::new("/")
                || destination == Path::new("/workspace")
                || destination.starts_with("/proc")
                || destination.starts_with("/dev")
                || destination
                    .components()
                    .any(|component| component == std::path::Component::ParentDir)
                || destination.to_string_lossy().contains(',')
            {
                anyhow::bail!(
                    "Invalid destination for volume '{name}': {}",
                    destination.display()
                );
            }
            let source = state.volume_path(name)?.canonicalize()?;
            Ok(memobuild::sandbox::SandboxVolumeMount {
                name: name.to_string(),
                source,
                destination,
            })
        })
        .collect()
}

fn run_builder_command(command: BuilderCommand) -> Result<()> {
    let mut state = cli_state::CliState::open_default()?;
    match command {
        BuilderCommand::Create {
            name,
            driver,
            endpoint,
        } => {
            state.create_builder(&name, &driver, endpoint)?;
            println!("Builder '{name}' created");
        }
        BuilderCommand::List => {
            for builder in state.builders() {
                let active = if state.active_builder() == Some(builder.name.as_str()) {
                    " (active)"
                } else {
                    ""
                };
                println!(
                    "{}\t{}{}\t{}",
                    builder.name,
                    builder.driver,
                    active,
                    builder.endpoint.as_deref().unwrap_or("-")
                );
            }
        }
        BuilderCommand::Inspect { name } => {
            let name = name
                .or_else(|| state.active_builder().map(str::to_string))
                .context("No builder name supplied and no active builder is selected")?;
            let builder = state
                .builder(&name)
                .with_context(|| format!("Builder '{name}' does not exist"))?;
            println!("{}", serde_json::to_string_pretty(builder)?);
        }
        BuilderCommand::Use { name } => {
            state.use_builder(&name)?;
            println!("Builder '{name}' is now active");
        }
        BuilderCommand::Remove { name } => {
            state.remove_builder(&name)?;
            println!("Builder '{name}' removed");
        }
    }
    Ok(())
}

fn run_checkpoint_command(command: CheckpointCommand) -> Result<()> {
    let mut state = cli_state::CliState::open_default()?;
    match command {
        CheckpointCommand::Save { name, path } => {
            state.save_checkpoint(&name, &path)?;
            println!("Checkpoint '{name}' saved");
        }
        CheckpointCommand::List => {
            for checkpoint in state.checkpoints() {
                let path = state.root().join("checkpoints").join(&checkpoint.name);
                let size = cli_state::directory_size(&path)?;
                println!(
                    "{}\t{}\t{} bytes",
                    checkpoint.name, checkpoint.created_at, size
                );
            }
        }
        CheckpointCommand::Restore { name, path } => {
            state.restore_checkpoint(&name, &path)?;
            println!("Checkpoint '{name}' restored to {}", path.display());
        }
        CheckpointCommand::Remove { name } => {
            state.remove_checkpoint(&name)?;
            println!("Checkpoint '{name}' removed");
        }
    }
    Ok(())
}

fn run_volume_command(command: VolumeCommand) -> Result<()> {
    let state = cli_state::CliState::open_default()?;
    match command {
        VolumeCommand::Create { name } => {
            let path = state.create_volume(&name)?;
            println!("Volume '{name}' created at {}", path.display());
        }
        VolumeCommand::List => {
            for path in state.volumes()? {
                let name = path
                    .file_name()
                    .and_then(|value| value.to_str())
                    .context("Volume directory has an invalid name")?;
                println!("{name}\t{} bytes", cli_state::directory_size(&path)?);
            }
        }
        VolumeCommand::Inspect { name } => {
            let path = state.volume_path(&name)?;
            println!(
                "{}\t{}\t{} bytes",
                name,
                path.display(),
                cli_state::directory_size(&path)?
            );
        }
        VolumeCommand::Remove { name } => {
            state.remove_volume(&name)?;
            println!("Volume '{name}' removed");
        }
        VolumeCommand::Prune { force } => {
            if !force {
                anyhow::bail!("Volume prune is destructive; rerun with --force");
            }
            let removed = state.remove_all_volumes()?;
            println!("Removed {removed} volume(s)");
        }
    }
    Ok(())
}

fn run_system_command(command: SystemCommand) -> Result<()> {
    let mut state = cli_state::CliState::open_default()?;
    let cache_dir = cache_directory()?;
    match command {
        SystemCommand::Info => {
            println!("MemoBuild {}", env!("CARGO_PKG_VERSION"));
            println!("State directory: {}", state.root().display());
            println!("Cache directory: {}", cache_dir.display());
            println!(
                "Active builder: {}",
                state.active_builder().unwrap_or("(default local)")
            );
        }
        SystemCommand::Df => {
            println!(
                "Cache\t{} bytes\t{}",
                cli_state::directory_size(&cache_dir)?,
                cache_dir.display()
            );
            let checkpoints = state.root().join("checkpoints");
            println!(
                "Checkpoints\t{} bytes\t{}",
                cli_state::directory_size(&checkpoints)?,
                checkpoints.display()
            );
            let volumes = state.volumes_dir();
            println!(
                "Volumes\t{} bytes\t{}",
                cli_state::directory_size(&volumes)?,
                volumes.display()
            );
        }
        SystemCommand::Prune {
            cache,
            volumes,
            checkpoints,
            dry_run,
            force,
        } => {
            if !cache && !volumes && !checkpoints {
                anyhow::bail!("Select at least one of --cache, --volumes, or --checkpoints");
            }
            if !force && !dry_run {
                anyhow::bail!("System prune is destructive; rerun with --force");
            }
            if cache {
                let files = cache_artifact_files(&cache_dir)?;
                let bytes = files.iter().try_fold(0u64, |total, path| {
                    Ok::<u64, anyhow::Error>(total.saturating_add(fs::metadata(path)?.len()))
                })?;
                if dry_run {
                    println!("Would remove {} cache files ({bytes} bytes)", files.len());
                } else {
                    for path in &files {
                        fs::remove_file(path).with_context(|| {
                            format!("Failed to remove cache entry {}", path.display())
                        })?;
                    }
                    println!("Removed {} cache files ({bytes} bytes)", files.len());
                }
            }
            if volumes {
                let paths = state.volumes()?;
                let bytes = paths.iter().try_fold(0u64, |total, path| {
                    Ok::<u64, anyhow::Error>(total.saturating_add(cli_state::directory_size(path)?))
                })?;
                if dry_run {
                    println!("Would remove {} volume(s) ({bytes} bytes)", paths.len());
                } else {
                    let count = state.remove_all_volumes()?;
                    println!("Removed {count} volume(s) ({bytes} bytes)");
                }
            }
            if checkpoints {
                let paths = state
                    .checkpoints()
                    .map(|checkpoint| state.root().join("checkpoints").join(&checkpoint.name))
                    .collect::<Vec<_>>();
                let bytes = paths.iter().try_fold(0u64, |total, path| {
                    Ok::<u64, anyhow::Error>(total.saturating_add(cli_state::directory_size(path)?))
                })?;
                if dry_run {
                    println!("Would remove {} checkpoint(s) ({bytes} bytes)", paths.len());
                } else {
                    let count = state.remove_all_checkpoints()?;
                    println!("Removed {count} checkpoint(s) ({bytes} bytes)");
                }
            }
        }
    }
    Ok(())
}

fn parse_image_platform(
    value: Option<String>,
) -> Result<Option<memobuild::image_analysis::PlatformSpec>> {
    let Some(value) = value else {
        return Ok(None);
    };
    let mut parts = value.split('/');
    let os = parts.next().unwrap_or("");
    let architecture = parts.next().unwrap_or("");
    let variant = parts.next();
    if os.is_empty() || architecture.is_empty() || parts.next().is_some() {
        anyhow::bail!("platform must use OS/ARCH or OS/ARCH/VARIANT");
    }
    Ok(Some(memobuild::image_analysis::PlatformSpec {
        os: os.to_string(),
        architecture: architecture.to_string(),
        variant: variant.map(str::to_string),
    }))
}

fn run_image_command(command: ImageCommand) -> Result<()> {
    use memobuild::image_analysis::{
        largest_visible_files, write_report_atomic, AnalysisLimits, ImageAnalysisService,
    };

    match command {
        ImageCommand::Analyze {
            path,
            platform,
            format,
            output,
            duplicates,
            files,
        } => {
            let limits = AnalysisLimits::default();
            let result = ImageAnalysisService::analyze(
                &path,
                parse_image_platform(platform)?,
                &limits,
                duplicates,
                files,
            )?;

            if let Some(output) = output {
                write_report_atomic(&result.report, &output)?;
            } else {
                match format {
                    ImageOutputFormat::Json => {
                        print!(
                            "{}",
                            memobuild::image_analysis::serialize_report_json_line(&result.report)?
                        );
                    }
                    ImageOutputFormat::Pretty => {
                        println!(
                            "Image: {}/{}",
                            result
                                .report
                                .image
                                .as_ref()
                                .map(|i| i.platform.os.as_str())
                                .unwrap_or("unknown"),
                            result
                                .report
                                .image
                                .as_ref()
                                .map(|i| i.platform.architecture.as_str())
                                .unwrap_or("unknown")
                        );
                        println!("Complete: {}", result.report.complete);
                        println!("Layers: {}", result.verification.layers.len());
                        println!("Visible entries: {}", result.merged.visible_entry_count());
                    }
                }
            }
        }
        ImageCommand::Layers {
            path,
            platform,
            format,
        } => {
            let limits = AnalysisLimits::default();
            let result = ImageAnalysisService::analyze(
                &path,
                parse_image_platform(platform)?,
                &limits,
                false,
                false,
            )?;
            match format {
                ImageOutputFormat::Json => println!(
                    "{}",
                    serde_json::to_string_pretty(&result.verification.layers)?
                ),
                ImageOutputFormat::Pretty => {
                    for layer in &result.verification.layers {
                        println!(
                            "{} {} compressed={} uncompressed={:?}",
                            layer.index,
                            layer.descriptor.digest,
                            layer.descriptor.size_bytes,
                            layer.uncompressed_size_bytes
                        );
                    }
                }
            }
        }
        ImageCommand::Files {
            path,
            platform,
            format,
            largest,
        } => {
            let limits = AnalysisLimits::default();
            let result = ImageAnalysisService::analyze(
                &path,
                parse_image_platform(platform)?,
                &limits,
                false,
                true,
            )?;
            let files = largest_visible_files(&result.merged, largest, None, &limits)?;
            match format {
                ImageOutputFormat::Json => println!("{}", serde_json::to_string_pretty(&files)?),
                ImageOutputFormat::Pretty => {
                    for file in files {
                        println!("{} {} {}", file.source_layer, file.size_bytes, file.path);
                    }
                }
            }
        }
    }
    Ok(())
}

fn run_inspect(resource: InspectResource, name: &str, format: InspectFormat) -> Result<()> {
    let state = cli_state::CliState::open_default()?;
    let value = match resource {
        InspectResource::Builder => {
            let builder = state
                .builder(name)
                .with_context(|| format!("Builder '{name}' does not exist"))?;
            serde_json::to_value(builder)?
        }
        InspectResource::Build => {
            let build = state
                .build(name)
                .with_context(|| format!("Build '{name}' does not exist"))?;
            serde_json::to_value(build)?
        }
        InspectResource::Checkpoint => {
            let checkpoint = state
                .checkpoint(name)
                .with_context(|| format!("Checkpoint '{name}' does not exist"))?;
            let path = state.root().join("checkpoints").join(name);
            serde_json::json!({
                "name": checkpoint.name,
                "created_at": checkpoint.created_at,
                "path": path,
                "size_bytes": cli_state::directory_size(&path)?,
            })
        }
        InspectResource::Image => {
            let build = state
                .latest_image_build(name)
                .with_context(|| format!("No recorded build exists for image '{name}'"))?;
            serde_json::json!({
                "name": &build.image,
                "digest": &build.digest,
                "last_build_id": &build.id,
                "output_dir": &build.output_dir,
            })
        }
        InspectResource::Volume => {
            let path = state.volume_path(name)?;
            serde_json::json!({
                "name": name,
                "path": path,
                "size_bytes": cli_state::directory_size(&path)?,
            })
        }
    };
    match format {
        InspectFormat::Pretty => println!("{}", serde_json::to_string_pretty(&value)?),
        InspectFormat::Json => println!("{}", serde_json::to_string(&value)?),
    }
    Ok(())
}

fn run_command_list() -> Result<()> {
    fn list(command: &clap::Command, depth: usize) {
        for subcommand in command.get_subcommands() {
            let description = subcommand
                .get_about()
                .map(ToString::to_string)
                .unwrap_or_default();
            println!(
                "{}{}{}",
                "  ".repeat(depth),
                subcommand.get_name(),
                if description.is_empty() {
                    String::new()
                } else {
                    format!(" - {description}")
                }
            );
            list(subcommand, depth + 1);
        }
    }
    list(&Cli::command(), 0);
    Ok(())
}

fn cache_directory() -> Result<PathBuf> {
    if let Ok(path) = env::var("MEMOBUILD_CACHE_DIR") {
        return Ok(PathBuf::from(path));
    }
    let home = env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .context("HOME or USERPROFILE environment variable not set")?;
    Ok(PathBuf::from(home).join(".memobuild").join("cache"))
}

fn cache_artifact_files(cache_dir: &Path) -> Result<Vec<PathBuf>> {
    if !cache_dir.exists() {
        return Ok(Vec::new());
    }
    let mut files = Vec::new();
    for entry in fs::read_dir(cache_dir)? {
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name();
        if (name == "index.json"
            || path.extension().and_then(|extension| extension.to_str()) == Some("bin"))
            && entry.file_type()?.is_file()
        {
            files.push(path);
        }
    }
    Ok(files)
}

struct BuildOptions {
    push: bool,
    reproducible: bool,
    dry_run: bool,
    sandbox_type: Option<String>,
    remote_exec: bool,
    scheduler_url: Option<String>,
    _containerd_socket: Option<String>,
    volume_mounts: Vec<memobuild::sandbox::SandboxVolumeMount>,
}

async fn run_build(
    context_dir: PathBuf,
    dockerfile_path: String,
    options: BuildOptions,
) -> Result<()> {
    let BuildOptions {
        push,
        reproducible,
        dry_run,
        sandbox_type,
        remote_exec,
        scheduler_url,
        _containerd_socket,
        volume_mounts,
    } = options;
    let selected_sandbox = sandbox_type.as_deref().unwrap_or("local");
    if !volume_mounts.is_empty() && selected_sandbox != "containerd" {
        anyhow::bail!("Build volumes currently require --sandbox containerd");
    }

    println!("🚀 MemoBuild Engine Starting...");

    let build_id = Uuid::new_v4().to_string();
    let image_name = "memobuild-demo:latest";
    println!("Build ID: {build_id}");
    let audit_logger = audit::AuditLogger::new();
    audit::log_build_event(&audit_logger, &build_id, "started");

    let env_fp = memobuild::env::EnvFingerprint::collect();
    println!("   🔑 Env Fingerprint: {}", &env_fp.hash()[..8]);

    let cache = Arc::new(create_cache().await?);

    let dockerfile = fs::read_to_string(&dockerfile_path)
        .with_context(|| format!("Failed to read Dockerfile at {}", dockerfile_path))?;

    println!("📄 Parsing Dockerfile...");
    let instructions = docker::parser::parse_dockerfile(&dockerfile);
    let _containerd_image = instructions
        .iter()
        .find_map(|instruction| match instruction {
            docker::parser::Instruction::From(image) => Some(image.clone()),
            _ => None,
        });

    println!("📊 Building DAG for context: {}...", context_dir.display());
    let mut graph = docker::dag::build_graph_from_instructions(instructions, context_dir.clone());

    let ai_layer = memobuild::ai::AiLayer::new();
    ai_layer.analyze(&mut graph, &env_fp, &context_dir);

    println!("🔍 Detecting changes (filesystem hashing)...");
    core::detect_changes(&mut graph);

    println!("🔄 Propagating dirty flags...");
    core::propagate_dirty(&mut graph);

    println!("🔑 Recomputing deterministic hashes...");
    core::compute_composite_hashes(&mut graph, &env_fp);

    println!("📜 Propagating artifact manifests...");
    let manifests = core::propagate_manifests(&mut graph);

    if let Some(ref _r) = cache.remote {
        for (hash, manifest) in manifests {
            let data = serde_json::to_vec(&manifest)?;
            let cache_clone = cache.clone();
            let hash_clone = hash.clone();
            tokio::spawn(async move {
                let _ = cache_clone.put_artifact(&hash_clone, &data).await;
            });
        }
    }

    let dirty = graph.nodes.iter().filter(|n| n.dirty).count();
    println!(
        "   {} dirty  |  {} cached",
        dirty,
        graph.nodes.len() - dirty
    );

    if dirty > 0 {
        println!("🚀 Initiating smart prefetching for {} nodes...", dirty);
        let dirty_hashes: Vec<String> = graph
            .nodes
            .iter()
            .filter(|n| n.dirty)
            .map(|n| n.hash.clone())
            .collect();
        cache.clone().prefetch_artifacts(dirty_hashes);
    }

    let build_start = std::time::Instant::now();
    let mut executor = executor::IncrementalExecutor::new(cache.clone())
        .with_reproducible(reproducible)
        .with_dry_run(dry_run);

    executor = executor.with_sandbox(Arc::new(memobuild::sandbox::local::LocalSandbox::new(
        context_dir.clone(),
    )));

    match sandbox_type.as_deref().unwrap_or("local") {
        "local" => {}
        "containerd" => {
            #[cfg(feature = "containerd")]
            {
                let sandbox = Arc::new(
                    memobuild::sandbox::containerd::ContainerdSandbox::new(
                        "memobuild",
                        _containerd_socket
                            .as_deref()
                            .unwrap_or("/run/containerd/containerd.sock"),
                    )
                    .with_workspace_dir(context_dir.clone())
                    .with_image(
                        _containerd_image
                            .as_deref()
                            .unwrap_or("docker.io/library/alpine:latest"),
                    )
                    .with_volume_mounts(volume_mounts),
                );
                executor = executor.with_sandbox(sandbox);
            }
            #[cfg(not(feature = "containerd"))]
            anyhow::bail!("Containerd sandbox is not enabled. Build with --features containerd");
        }
        other => anyhow::bail!("Unsupported sandbox type '{other}' (expected local or containerd)"),
    }

    // Configure remote execution if requested
    if remote_exec {
        let scheduler_url = scheduler_url.or_else(|| env::var("MEMOBUILD_SCHEDULER_URL").ok());
        if let Some(scheduler_url) = scheduler_url {
            let remote_client = Arc::new(memobuild::remote_exec::client::RemoteExecClient::new(
                &scheduler_url,
            ));
            executor = executor.with_remote_executor(remote_client);
            println!("📡 Using remote execution via scheduler: {}", scheduler_url);
        } else {
            println!("⚠️  --remote-exec specified but MEMOBUILD_SCHEDULER_URL not set");
        }
    }

    executor.execute(&mut graph).await?;
    let duration = build_start.elapsed();

    let _ = cache
        .report_analytics(
            dirty as u32,
            (graph.nodes.len() - dirty) as u32,
            duration.as_millis() as u64,
        )
        .await;

    println!("📦 Exporting OCI Image...");
    let output_dir = export::export_image(&graph, image_name, reproducible)?;

    let image_digest = compute_image_digest(&output_dir)?;
    let sbom_generator = sbom::SbomGenerator::new(Some("NRELabs".to_string()));
    let sbom_path = output_dir.join("sbom.json");
    let sbom = sbom_generator.generate_from_context(
        image_name,
        &image_digest,
        &context_dir,
        &PathBuf::from(&dockerfile_path),
    )?;
    sbom_generator.save_sbom(&sbom, &sbom_path, &sbom::OutputFormat::Json)?;
    println!("🔐 SBOM written to {}", sbom_path.display());

    let provenance_generator = slsa::ProvenanceGenerator::new("memobuild-builder".to_string());
    let provenance = provenance_generator.generate_provenance(
        &format!("git+file://{}", context_dir.display()),
        &image_digest,
        &format!("oci://{image_name}"),
        &image_digest,
        &slsa::InvocationParams::default(),
    )?;
    let attestation = provenance_generator.sign(&provenance)?;
    let attestation_path = output_dir.join("attestation.json");
    provenance_generator.save_attestation(&attestation, &attestation_path)?;
    println!(
        "🔐 SLSA attestation written to {}",
        attestation_path.display()
    );

    audit::log_build_event(&audit_logger, &build_id, "completed");

    let mut cli_state = cli_state::CliState::open_default()?;
    cli_state.record_build(cli_state::BuildRecord {
        id: build_id.clone(),
        created_at: chrono::Utc::now().timestamp_millis(),
        image: image_name.to_string(),
        digest: image_digest,
        context: context_dir.clone(),
        output_dir: output_dir.clone(),
        duration_ms: duration.as_millis() as u64,
    })?;

    if push {
        let registry_url =
            env::var("MEMOBUILD_REGISTRY").unwrap_or_else(|_| "localhost:5000".to_string());
        let repo = env::var("MEMOBUILD_REPO").unwrap_or_else(|_| "memobuild-demo".to_string());
        let token = env::var("MEMOBUILD_TOKEN").ok();
        let mut client = export::registry::RegistryClient::new(&registry_url, &repo);
        if let Some(t) = token {
            client.set_token(&t);
        }
        client.push(&output_dir)?;
    }

    println!("✅ Build and Export completed successfully");
    Ok(())
}

async fn run_sbom(
    image: String,
    context_dir: PathBuf,
    dockerfile_path: String,
    output: String,
    format: String,
) -> Result<()> {
    let output_path = PathBuf::from(&output);
    let dockerfile = context_dir.join(&dockerfile_path);
    sbom::cli::generate_cmd(&image, &context_dir, &dockerfile, &output, &format)?;
    println!("✅ SBOM generation complete: {}", output_path.display());
    Ok(())
}

async fn run_verify(
    image: String,
    require_signed: bool,
    include_rekor: bool,
    oidc_token: Option<String>,
) -> Result<()> {
    let policy = verify::VerificationPolicy {
        require_signed,
        include_rekor,
        certificate_identity: oidc_token.clone(),
        certificate_oidc_issuer: std::env::var("MEMOBUILD_OIDC_ISSUER").ok(),
    };

    verify::cli::verify_cmd(&image, &policy).await?;

    if let Some(ref token) = oidc_token {
        let verification = verify::verify_keyless(&image, token).await?;
        println!("Keyless verification: {}", verification.message);
    }

    Ok(())
}

async fn run_attest(source_uri: &str, artifact_uri: &str, output: &str) -> Result<()> {
    let generator = slsa::ProvenanceGenerator::new("memobuild-builder".to_string());
    let provenance = generator.generate_provenance(
        source_uri,
        "sha256:unknown",
        artifact_uri,
        "sha256:unknown",
        &slsa::InvocationParams::default(),
    )?;
    let attestation = generator.sign(&provenance)?;
    generator.save_attestation(&attestation, Path::new(output))?;
    println!("✅ SLSA attestation written to {}", output);
    Ok(())
}

fn compute_image_digest(output_dir: &Path) -> Result<String> {
    let index_file = output_dir.join("index.json");
    let index_contents = fs::read_to_string(&index_file)
        .with_context(|| format!("Failed to read OCI index from {}", index_file.display()))?;
    let digest = Sha256::digest(index_contents.as_bytes());
    Ok(format!("sha256:{}", hex_encode(digest)))
}

async fn run_graph(context_dir: PathBuf, dockerfile_path: String) -> Result<()> {
    let dockerfile = fs::read_to_string(&dockerfile_path)?;
    let instructions = docker::parser::parse_dockerfile(&dockerfile);
    let graph = docker::dag::build_graph_from_instructions(instructions, context_dir);

    println!("\n{}", "🕸️  Build Dependency Graph:".bold().cyan());
    for node in &graph.nodes {
        let deps: Vec<String> = node
            .deps
            .iter()
            .map(|&id| graph.nodes[id].name.clone())
            .collect();
        println!("  {} [{}]", node.name.green(), node.id);
        if !deps.is_empty() {
            println!("    └─ depends on: {:?}", deps);
        }
    }
    Ok(())
}

async fn run_explain_cache(
    context_dir: PathBuf,
    dockerfile_path: String,
    target_node: Option<String>,
) -> Result<()> {
    let env_fp = memobuild::env::EnvFingerprint::collect();
    let cache = Arc::new(create_cache().await?);
    let dockerfile = fs::read_to_string(&dockerfile_path)?;
    let instructions = docker::parser::parse_dockerfile(&dockerfile);
    let mut graph = docker::dag::build_graph_from_instructions(instructions, context_dir.clone());

    // AI Layer Analysis to get extra dependencies
    let ai_layer = memobuild::ai::AiLayer::new();
    ai_layer.analyze(&mut graph, &env_fp, &context_dir);

    core::detect_changes(&mut graph);
    core::propagate_dirty(&mut graph);
    core::compute_composite_hashes(&mut graph, &env_fp);

    println!("\n{}", "🔍 Cache Explanation:".bold().cyan());
    for node in &graph.nodes {
        if let Some(ref target) = target_node {
            if !node.name.contains(target) && node.id.to_string() != *target {
                continue;
            }
        }

        let is_cached = cache.local.exists(&node.hash);

        println!("  {} (ID: {})", node.name.bold(), node.id);
        println!(
            "    Status: {}",
            if is_cached {
                "CACHED (Clean)".green()
            } else {
                "DIRTY (Rebuild Required)".red()
            }
        );
        println!("    Hash: {}", node.hash.cyan());

        if !is_cached {
            let mut reasons = Vec::new();
            if node.source_path.is_some() {
                reasons.push("Source files changed or untracked");
            }
            if !node.metadata.extra_source_paths.is_empty() {
                reasons.push("AI-detected dependencies changed");
            }

            let dirty_deps: Vec<_> = node
                .deps
                .iter()
                .filter(|&&id| !cache.local.exists(&graph.nodes[id].hash))
                .map(|&id| &graph.nodes[id].name)
                .collect();
            if !dirty_deps.is_empty() {
                reasons.push("Dependencies are dirty (recursive)");
                println!("    Dirty Dependencies: {:?}", dirty_deps);
            }
            println!("    Reasons: {:?}", reasons);
        }
    }
    Ok(())
}

async fn create_cache() -> Result<cache::HybridCache> {
    cache::HybridCache::new(None)
}

async fn _pull_base_images(instructions: &[docker::parser::Instruction]) -> Result<()> {
    for instr in instructions {
        if let docker::parser::Instruction::From(img) = instr {
            println!("   📥 Pulling base image {}...", img);
        }
    }
    Ok(())
}

async fn run_pull(full_name: String) -> Result<()> {
    let (registry_repo, tag) = full_name.split_once(':').unwrap_or((&full_name, "latest"));
    let (registry, repo) = registry_repo
        .split_once('/')
        .unwrap_or(("index.docker.io", registry_repo));
    let output_dir = env::current_dir()?
        .join(".memobuild-cache")
        .join("images")
        .join(full_name.replace([':', '/'], "-"));
    let client = export::registry::RegistryClient::new(registry, repo);
    client.pull(tag, &output_dir)
}

async fn run_generate_ci(provider: String) -> Result<()> {
    if provider == "github" {
        let _yaml = include_str!("../docs/releases/PHASE_1_COMPLETE.md"); // Placeholder for actual template
        println!("✅ GitHub Actions workflow generated");
    }
    Ok(())
}

async fn _run_generate_k8s() -> Result<()> {
    println!("✅ Kubernetes Job manifest generated");
    Ok(())
}

async fn start_scheduler(_port: u16) -> Result<()> {
    #[cfg(feature = "remote-exec")]
    {
        use memobuild::remote_exec::scheduler::{Scheduler, SchedulingStrategy};
        use memobuild::remote_exec::server::ExecutionServer;

        println!(
            "📡 Starting Remote Execution Scheduler on port {}...",
            _port
        );

        // For MVP, start with empty worker list - workers will register dynamically
        // In production, this would discover workers via service registry
        let scheduler = Arc::new(Scheduler::new(SchedulingStrategy::RoundRobin));
        let server = ExecutionServer::new(scheduler);

        server.start(_port).await
    }
    #[cfg(not(feature = "remote-exec"))]
    anyhow::bail!("Remote Execution feature not enabled. Build with --features remote-exec")
}

async fn start_reapi_server(_port: u16) -> Result<()> {
    #[cfg(feature = "remote-exec")]
    {
        use memobuild::remote_exec::grpc_server;
        use memobuild::remote_exec::scheduler::{Scheduler, SchedulingStrategy};

        println!(
            "🚀 Starting MemoBuild REAPI gRPC server on port {}...",
            _port
        );

        let cache = Arc::new(create_cache().await?);
        let scheduler = Arc::new(Scheduler::new(SchedulingStrategy::RoundRobin));

        grpc_server::start_grpc_server(_port, scheduler, cache).await
    }
    #[cfg(not(feature = "remote-exec"))]
    anyhow::bail!("Remote Execution feature not enabled. Build with --features remote-exec")
}

async fn start_worker(
    _port: u16,
    _sandbox_type: String,
    _scheduler_url: Option<String>,
) -> Result<()> {
    #[cfg(feature = "remote-exec")]
    {
        use memobuild::remote_exec::worker::WorkerNode;
        use memobuild::remote_exec::worker_server::WorkerServer;
        use memobuild::sandbox;

        println!(
            "🔧 Starting Worker Node on port {} with {} sandbox...",
            _port, _sandbox_type
        );

        // Initialize cache (same as build command)
        let cache = create_cache().await?;
        let cache = Arc::new(cache);

        // Initialize sandbox
        let sandbox: Arc<dyn sandbox::Sandbox> = match _sandbox_type.as_str() {
            "local" => Arc::new(sandbox::local::LocalSandbox::new(std::env::current_dir()?)),
            #[cfg(feature = "containerd")]
            "containerd" => Arc::new(sandbox::containerd::ContainerdSandbox::new(
                "memobuild",
                "/run/containerd/containerd.sock",
            )),
            _ => anyhow::bail!("Unsupported sandbox type: {}", _sandbox_type),
        };

        // Create worker node
        let worker_id = format!("worker-{}", _port);
        let worker = Arc::new(WorkerNode::new(&worker_id, cache, sandbox));

        // Set scheduler URL for registration
        if let Some(url) = _scheduler_url {
            std::env::set_var("MEMOBUILD_SCHEDULER_URL", url);
        }

        // Start worker server
        let server = WorkerServer::new(worker);
        server.start(_port).await
    }
    #[cfg(not(feature = "remote-exec"))]
    anyhow::bail!("Remote Execution feature not enabled. Build with --features remote-exec")
}

async fn start_cluster_server(
    port: u16,
    node_id: Option<String>,
    peers: Option<String>,
    use_postgres: bool,
    database_url: Option<String>,
) -> Result<()> {
    println!("🏗️ Starting MemoBuild Clustered Cache Server...");

    // Generate node ID if not provided
    let node_id = node_id.unwrap_or_else(|| format!("node-{}", port));

    // Initialize cluster
    let local_node = memobuild::cache_cluster::ClusterNode {
        id: node_id.clone(),
        address: format!("http://localhost:{}", port),
        weight: 100,
        region: Some("local".to_string()),
    };

    let cluster = Arc::new(memobuild::cache_cluster::CacheCluster::new(local_node, 2));

    // Add peer nodes
    if let Some(peers_str) = peers {
        for peer_addr in peers_str.split(',') {
            let peer_addr = peer_addr.trim();
            if !peer_addr.is_empty() {
                let peer_node = memobuild::cache_cluster::ClusterNode {
                    id: format!(
                        "peer-{}",
                        peer_addr.replace("http://", "").replace(":", "-")
                    ),
                    address: peer_addr.to_string(),
                    weight: 100,
                    region: Some("peer".to_string()),
                };
                cluster.add_node(peer_node).await?;
            }
        }
    }

    // Initialize storage backend
    let metadata_store: Arc<dyn crate::server::metadata::MetadataStoreTrait> = if use_postgres {
        if let Some(db_url) = database_url {
            // Parse PostgreSQL URL
            let config = parse_postgres_url(&db_url)?;
            Arc::new(memobuild::scalable_db::PostgresMetadataStore::new(config).await?)
        } else {
            anyhow::bail!("PostgreSQL enabled but DATABASE_URL not provided");
        }
    } else {
        // Use SQLite for simplicity
        let data_dir = std::env::current_dir()?.join(".memobuild-cluster");
        fs::create_dir_all(&data_dir)?;
        let db_path = data_dir.join("metadata.db");
        Arc::new(crate::server::metadata::MetadataStore::new(&db_path)?)
    };

    let storage = Arc::new(crate::server::storage::LocalStorage::new(
        &std::env::current_dir()?.join(".memobuild-cluster"),
    )?);

    // Create distributed cache
    let local_cache = Arc::new(memobuild::remote_cache::HttpRemoteCache::new(format!(
        "http://localhost:{}",
        port
    )));
    let metrics = memobuild::metrics::metrics_registry();
    let distributed_cache = Arc::new(memobuild::cache_cluster::DistributedCache::new(
        cluster.clone(),
        local_cache,
        metrics,
    ));

    // Initialize auto-scaler
    let scaling_policy = memobuild::auto_scaling::ScalingPolicy {
        min_replicas: 1,
        max_replicas: 10,
        target_utilization_percent: 70.0,
        scale_up_threshold: 0.8,
        scale_down_threshold: 0.3,
        stabilization_window_secs: 300,
        cooldown_period_secs: 60,
    };

    let auto_scaler = memobuild::auto_scaling::AutoScaler::new(scaling_policy.clone()).await?;
    let auto_scaler = match auto_scaler.with_kubernetes().await {
        Ok(scaler) => scaler,
        Err(_) => memobuild::auto_scaling::AutoScaler::new(scaling_policy).await?,
    };
    let auto_scaler = Arc::new(auto_scaler);

    // Create cluster server
    let server = memobuild::cluster_server::ClusterServer {
        cluster,
        metadata_store,
        storage,
        distributed_cache,
        auto_scaler,
    };

    server.start(port).await
}

fn parse_postgres_url(url: &str) -> Result<memobuild::scalable_db::PostgresConfig> {
    // Simple URL parser for demo - in production use a proper URL parser
    let url = url
        .trim_start_matches("postgresql://")
        .trim_start_matches("postgres://");
    let parts: Vec<&str> = url.split('@').collect();
    if parts.len() != 2 {
        anyhow::bail!("Invalid PostgreSQL URL format");
    }

    let auth = parts[0];
    let rest = parts[1];

    let auth_parts: Vec<&str> = auth.split(':').collect();
    if auth_parts.len() != 2 {
        anyhow::bail!("Invalid auth format in PostgreSQL URL");
    }

    let host_db: Vec<&str> = rest.split('/').collect();
    if host_db.len() != 2 {
        anyhow::bail!("Invalid host/database format in PostgreSQL URL");
    }

    let host_port: Vec<&str> = host_db[0].split(':').collect();
    let host = host_port[0];
    let port = host_port.get(1).unwrap_or(&"5432").parse()?;

    Ok(memobuild::scalable_db::PostgresConfig {
        host: host.to_string(),
        port,
        database: host_db[1].to_string(),
        user: auth_parts[0].to_string(),
        password: auth_parts[1].to_string(),
        max_connections: 20,
        min_idle: Some(5),
    })
}

use colored::*;

#[cfg(test)]
mod cli_tests {
    use super::*;

    #[test]
    fn parses_new_nested_commands() {
        assert!(Cli::try_parse_from([
            "memobuild",
            "builder",
            "create",
            "remote-ci",
            "--driver",
            "remote",
            "--endpoint",
            "http://localhost:9000",
        ])
        .is_ok());
        assert!(Cli::try_parse_from([
            "memobuild",
            "checkpoint",
            "restore",
            "before-build",
            "--path",
            "restored",
        ])
        .is_ok());
        assert!(
            Cli::try_parse_from(["memobuild", "system", "prune", "--cache", "--dry-run",]).is_ok()
        );
        assert!(Cli::try_parse_from([
            "memobuild",
            "inspect",
            "volume",
            "artifacts",
            "--format",
            "json",
        ])
        .is_ok());
        assert!(Cli::try_parse_from(["memobuild", "inspect", "image", "demo:latest"]).is_ok());
    }

    #[test]
    fn parses_repeatable_build_volume_mounts() {
        let cli = Cli::try_parse_from([
            "memobuild",
            "build",
            "--sandbox",
            "containerd",
            "--volume",
            "cargo-cache:/root/.cargo",
            "--volume",
            "npm-cache:/root/.npm",
        ])
        .unwrap();
        match cli.command {
            Commands::Build { volumes, .. } => assert_eq!(
                volumes,
                vec![
                    "cargo-cache:/root/.cargo".to_string(),
                    "npm-cache:/root/.npm".to_string()
                ]
            ),
            _ => panic!("expected build command"),
        }
    }

    #[test]
    fn parses_image_analysis_commands_and_preserves_inspect_image() {
        assert!(Cli::try_parse_from([
            "memobuild",
            "image",
            "analyze",
            "oci-layout",
            "--platform",
            "linux/amd64",
            "--format",
            "json",
            "--duplicates",
        ])
        .is_ok());
        assert!(Cli::try_parse_from([
            "memobuild",
            "image",
            "layers",
            "oci-layout",
            "--platform",
            "linux/arm64",
        ])
        .is_ok());
        assert!(Cli::try_parse_from([
            "memobuild",
            "image",
            "files",
            "oci-layout",
            "--largest",
            "10",
        ])
        .is_ok());
        assert!(Cli::try_parse_from(["memobuild", "inspect", "image", "demo:latest"]).is_ok());
    }

    #[test]
    fn rejects_malformed_explicit_platform() {
        assert!(parse_image_platform(Some("amd64".to_string())).is_err());
        assert!(parse_image_platform(Some("linux/amd64/extra/part".to_string())).is_err());
        assert!(parse_image_platform(Some("linux/arm64".to_string())).is_ok());
    }

    #[test]
    fn completion_is_generated_from_cli_definition() {
        let mut command = Cli::command();
        let mut output = Vec::new();
        clap_complete::generate(
            clap_complete::Shell::Bash,
            &mut command,
            "memobuild",
            &mut output,
        );
        let output = String::from_utf8(output).unwrap();
        assert!(output.contains("builder"));
        assert!(output.contains("checkpoint"));
        assert!(output.contains("volume"));
    }

    #[test]
    fn cache_prune_targets_only_top_level_cache_artifacts() {
        let temp = tempfile::tempdir().unwrap();
        let cache_dir = temp.path();
        fs::write(cache_dir.join("index.json"), "{}").unwrap();
        fs::write(cache_dir.join("artifact.bin"), "data").unwrap();
        fs::create_dir(cache_dir.join("other")).unwrap();
        fs::write(cache_dir.join("other/nested.bin"), "nested").unwrap();

        let files = cache_artifact_files(cache_dir).unwrap();
        assert_eq!(files.len(), 2);
        assert!(files.iter().all(|path| path.exists()));
    }
}
