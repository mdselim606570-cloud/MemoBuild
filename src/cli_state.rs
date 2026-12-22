use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BuilderConfig {
    pub name: String,
    pub driver: String,
    pub endpoint: Option<String>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Checkpoint {
    pub name: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BuildRecord {
    pub id: String,
    pub created_at: i64,
    pub image: String,
    pub digest: String,
    pub context: PathBuf,
    pub output_dir: PathBuf,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct StateData {
    #[serde(default)]
    builders: BTreeMap<String, BuilderConfig>,
    #[serde(default)]
    active_builder: Option<String>,
    #[serde(default)]
    checkpoints: BTreeMap<String, Checkpoint>,
    #[serde(default)]
    builds: BTreeMap<String, BuildRecord>,
}

pub struct CliState {
    root: PathBuf,
    data: StateData,
}

impl CliState {
    pub fn open_default() -> Result<Self> {
        let root = if let Ok(home) = env::var("MEMOBUILD_HOME") {
            PathBuf::from(home)
        } else {
            let home = env::var_os("HOME")
                .or_else(|| env::var_os("USERPROFILE"))
                .context("HOME or USERPROFILE environment variable not set")?;
            PathBuf::from(home).join(".memobuild")
        };
        Self::open(root)
    }

    pub fn open(root: PathBuf) -> Result<Self> {
        let path = root.join("cli-state.json");
        let data = if path.exists() {
            let bytes = fs::read(&path)
                .with_context(|| format!("Failed to read CLI state at {}", path.display()))?;
            serde_json::from_slice(&bytes)
                .with_context(|| format!("Invalid CLI state at {}", path.display()))?
        } else {
            StateData::default()
        };
        Ok(Self { root, data })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn active_builder(&self) -> Option<&str> {
        self.data.active_builder.as_deref()
    }

    pub fn builders(&self) -> impl Iterator<Item = &BuilderConfig> {
        self.data.builders.values()
    }

    pub fn builder(&self, name: &str) -> Option<&BuilderConfig> {
        self.data.builders.get(name)
    }

    pub fn create_builder(
        &mut self,
        name: &str,
        driver: &str,
        endpoint: Option<String>,
    ) -> Result<()> {
        validate_name(name)?;
        if !matches!(driver, "local" | "containerd" | "remote") {
            bail!("Unsupported builder driver '{driver}' (expected local, containerd, or remote)");
        }
        if driver == "remote" && matches!(endpoint.as_deref(), None | Some("")) {
            bail!("The remote builder driver requires --endpoint");
        }
        if driver == "local" && endpoint.is_some() {
            bail!("The local builder driver does not accept --endpoint");
        }
        if self.data.builders.contains_key(name) {
            bail!("Builder '{name}' already exists");
        }

        self.data.builders.insert(
            name.to_string(),
            BuilderConfig {
                name: name.to_string(),
                driver: driver.to_string(),
                endpoint,
                created_at: chrono::Utc::now().timestamp(),
            },
        );
        self.save()
    }

    pub fn use_builder(&mut self, name: &str) -> Result<()> {
        if !self.data.builders.contains_key(name) {
            bail!("Builder '{name}' does not exist");
        }
        self.data.active_builder = Some(name.to_string());
        self.save()
    }

    pub fn remove_builder(&mut self, name: &str) -> Result<()> {
        if self.data.builders.remove(name).is_none() {
            bail!("Builder '{name}' does not exist");
        }
        if self.data.active_builder.as_deref() == Some(name) {
            self.data.active_builder = None;
        }
        self.save()
    }

    pub fn checkpoints(&self) -> impl Iterator<Item = &Checkpoint> {
        self.data.checkpoints.values()
    }

    pub fn checkpoint(&self, name: &str) -> Option<&Checkpoint> {
        self.data.checkpoints.get(name)
    }

    pub fn record_build(&mut self, record: BuildRecord) -> Result<()> {
        validate_name(&record.id)?;
        if self.data.builds.contains_key(&record.id) {
            bail!("Build '{}' is already recorded", record.id);
        }
        self.data.builds.insert(record.id.clone(), record);
        self.save()
    }

    pub fn build(&self, id: &str) -> Option<&BuildRecord> {
        self.data.builds.get(id)
    }

    pub fn latest_image_build(&self, image: &str) -> Option<&BuildRecord> {
        self.data
            .builds
            .values()
            .filter(|record| record.image == image)
            .max_by_key(|record| record.created_at)
    }

    pub fn save_checkpoint(&mut self, name: &str, source: &Path) -> Result<()> {
        validate_name(name)?;
        if self.data.checkpoints.contains_key(name) {
            bail!("Checkpoint '{name}' already exists");
        }
        let source = source
            .canonicalize()
            .with_context(|| format!("Checkpoint source does not exist: {}", source.display()))?;
        if !source.is_dir() {
            bail!(
                "Checkpoint source must be a directory: {}",
                source.display()
            );
        }

        let checkpoints_dir = self.root.join("checkpoints");
        fs::create_dir_all(&checkpoints_dir)?;
        let state_root = self.root.canonicalize()?;
        if state_root.starts_with(&source) {
            bail!("Checkpoint source cannot contain the MemoBuild state directory");
        }
        let destination = checkpoints_dir.join(name);
        if destination.exists() {
            bail!(
                "Checkpoint data already exists at {}",
                destination.display()
            );
        }

        let temporary = checkpoints_dir.join(format!(".tmp-{}", Uuid::new_v4()));
        if let Err(error) = copy_directory(&source, &temporary) {
            return match fs::remove_dir_all(&temporary) {
                Ok(()) => Err(error),
                Err(cleanup_error) if temporary.exists() => Err(error.context(format!(
                    "Checkpoint staging cleanup failed at {}: {}",
                    temporary.display(),
                    cleanup_error
                ))),
                Err(_) => Err(error),
            };
        }
        fs::rename(&temporary, &destination).with_context(|| {
            format!("Failed to finalize checkpoint at {}", destination.display())
        })?;
        self.data.checkpoints.insert(
            name.to_string(),
            Checkpoint {
                name: name.to_string(),
                created_at: chrono::Utc::now().timestamp(),
            },
        );
        if let Err(error) = self.save() {
            self.data.checkpoints.remove(name);
            return match fs::remove_dir_all(&destination) {
                Ok(()) => Err(error),
                Err(cleanup_error) if destination.exists() => Err(error.context(format!(
                    "Checkpoint rollback cleanup failed at {}: {}",
                    destination.display(),
                    cleanup_error
                ))),
                Err(_) => Err(error),
            };
        }
        Ok(())
    }

    pub fn restore_checkpoint(&self, name: &str, destination: &Path) -> Result<()> {
        if !self.data.checkpoints.contains_key(name) {
            bail!("Checkpoint '{name}' does not exist");
        }
        if destination.exists() {
            bail!(
                "Restore destination already exists: {}",
                destination.display()
            );
        }
        let source = self.root.join("checkpoints").join(name);
        if !source.is_dir() {
            bail!(
                "Checkpoint data is missing for '{name}' at {}",
                source.display()
            );
        }
        let parent = destination
            .parent()
            .context("Restore destination must have a parent directory")?
            .canonicalize()
            .with_context(|| {
                format!(
                    "Restore destination parent does not exist: {}",
                    destination.display()
                )
            })?;
        if parent.starts_with(&source) {
            bail!("Restore destination cannot be inside the checkpoint data");
        }
        if let Err(error) = copy_directory(&source, destination) {
            return match fs::remove_dir_all(destination) {
                Ok(()) => Err(error),
                Err(cleanup_error) if destination.exists() => Err(error.context(format!(
                    "Restore rollback cleanup failed at {}: {}",
                    destination.display(),
                    cleanup_error
                ))),
                Err(_) => Err(error),
            };
        }
        Ok(())
    }

    pub fn remove_checkpoint(&mut self, name: &str) -> Result<()> {
        if !self.data.checkpoints.contains_key(name) {
            bail!("Checkpoint '{name}' does not exist");
        }
        let path = self.root.join("checkpoints").join(name);
        if path.exists() {
            fs::remove_dir_all(&path).with_context(|| {
                format!("Failed to remove checkpoint data at {}", path.display())
            })?;
        }
        self.data.checkpoints.remove(name);
        self.save()
    }

    pub fn volumes_dir(&self) -> PathBuf {
        self.root.join("volumes")
    }

    pub fn create_volume(&self, name: &str) -> Result<PathBuf> {
        validate_name(name)?;
        let root = self.volumes_dir();
        fs::create_dir_all(&root)?;
        let path = root.join(name);
        fs::create_dir(&path)
            .with_context(|| format!("Failed to create volume '{name}' at {}", path.display()))?;
        Ok(path)
    }

    pub fn volume_path(&self, name: &str) -> Result<PathBuf> {
        validate_name(name)?;
        let path = self.volumes_dir().join(name);
        let metadata = fs::symlink_metadata(&path)
            .with_context(|| format!("Volume '{name}' does not exist"))?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            bail!("Volume '{name}' does not exist");
        }
        Ok(path)
    }

    pub fn volumes(&self) -> Result<Vec<PathBuf>> {
        let root = self.volumes_dir();
        if !root.exists() {
            return Ok(Vec::new());
        }
        let mut volumes = Vec::new();
        for entry in fs::read_dir(root)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                volumes.push(entry.path());
            }
        }
        volumes.sort();
        Ok(volumes)
    }

    pub fn remove_volume(&self, name: &str) -> Result<()> {
        let path = self.volume_path(name)?;
        fs::remove_dir_all(&path)
            .with_context(|| format!("Failed to remove volume data at {}", path.display()))
    }

    pub fn remove_all_volumes(&self) -> Result<usize> {
        let volumes = self.volumes()?;
        for path in &volumes {
            fs::remove_dir_all(path)
                .with_context(|| format!("Failed to remove volume data at {}", path.display()))?;
        }
        Ok(volumes.len())
    }

    pub fn remove_all_checkpoints(&mut self) -> Result<usize> {
        let names = self.data.checkpoints.keys().cloned().collect::<Vec<_>>();
        for name in &names {
            let path = self.root.join("checkpoints").join(name);
            if path.exists() {
                fs::remove_dir_all(&path).with_context(|| {
                    format!("Failed to remove checkpoint data at {}", path.display())
                })?;
            }
        }
        self.data.checkpoints.clear();
        self.save()?;
        Ok(names.len())
    }

    fn save(&self) -> Result<()> {
        fs::create_dir_all(&self.root)?;
        let path = self.root.join("cli-state.json");
        let temporary = self.root.join(format!(".cli-state-{}.tmp", Uuid::new_v4()));
        let bytes = serde_json::to_vec_pretty(&self.data)?;
        fs::write(&temporary, bytes)
            .with_context(|| format!("Failed to write CLI state at {}", temporary.display()))?;
        fs::rename(&temporary, &path)
            .with_context(|| format!("Failed to replace CLI state at {}", path.display()))
    }
}

pub fn validate_name(name: &str) -> Result<()> {
    if name.is_empty()
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        || name == "."
        || name == ".."
    {
        bail!("Invalid name '{name}': use only letters, numbers, '.', '_' or '-'");
    }
    Ok(())
}

pub fn directory_size(path: &Path) -> Result<u64> {
    if !path.exists() {
        return Ok(0);
    }
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() {
        return Ok(metadata.len());
    }
    if metadata.is_file() {
        return Ok(metadata.len());
    }
    if !metadata.is_dir() {
        return Ok(0);
    }
    let mut total = 0u64;
    for entry in fs::read_dir(path)? {
        total = total.saturating_add(directory_size(&entry?.path())?);
    }
    Ok(total)
}

fn copy_directory(source: &Path, destination: &Path) -> Result<()> {
    fs::create_dir(destination)
        .with_context(|| format!("Failed to create directory {}", destination.display()))?;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let source_path = entry.path();
        let destination_path = destination.join(entry.file_name());
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            copy_directory(&source_path, &destination_path)?;
        } else if file_type.is_file() {
            fs::copy(&source_path, &destination_path).with_context(|| {
                format!(
                    "Failed to copy {} to {}",
                    source_path.display(),
                    destination_path.display()
                )
            })?;
        } else {
            bail!(
                "Checkpoint does not support symlinks or special files: {}",
                source_path.display()
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builder_selection_persists_and_removal_clears_active_builder() {
        let temp = tempfile::tempdir().unwrap();
        let mut state = CliState::open(temp.path().to_path_buf()).unwrap();

        state.create_builder("local-dev", "local", None).unwrap();
        state.use_builder("local-dev").unwrap();

        let reopened = CliState::open(temp.path().to_path_buf()).unwrap();
        assert_eq!(reopened.active_builder(), Some("local-dev"));
        assert_eq!(reopened.builder("local-dev").unwrap().driver, "local");

        let mut reopened = reopened;
        reopened.remove_builder("local-dev").unwrap();
        assert_eq!(reopened.active_builder(), None);
    }

    #[test]
    fn checkpoint_round_trip_copies_regular_files() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source");
        fs::create_dir(&source).unwrap();
        fs::write(source.join("input.txt"), "snapshot").unwrap();
        let mut state = CliState::open(temp.path().join("state")).unwrap();

        state.save_checkpoint("before-build", &source).unwrap();
        let restored = temp.path().join("restored");
        state.restore_checkpoint("before-build", &restored).unwrap();

        assert_eq!(
            fs::read_to_string(restored.join("input.txt")).unwrap(),
            "snapshot"
        );
        assert!(state.checkpoint("before-build").is_some());
    }

    #[test]
    fn names_reject_paths_and_volume_lifecycle_is_scoped() {
        assert!(validate_name("../outside").is_err());
        let temp = tempfile::tempdir().unwrap();
        let state = CliState::open(temp.path().join("state")).unwrap();

        let volume = state.create_volume("cache-data").unwrap();
        fs::write(volume.join("artifact"), "data").unwrap();
        assert_eq!(state.volumes().unwrap().len(), 1);
        assert_eq!(directory_size(&volume).unwrap(), 4);
        state.remove_volume("cache-data").unwrap();
        assert!(state.volumes().unwrap().is_empty());
    }

    #[test]
    fn remote_builder_requires_endpoint() {
        let temp = tempfile::tempdir().unwrap();
        let mut state = CliState::open(temp.path().to_path_buf()).unwrap();

        assert!(state.create_builder("remote-ci", "remote", None).is_err());
    }

    #[test]
    fn checkpoint_cannot_snapshot_the_state_directory() {
        let temp = tempfile::tempdir().unwrap();
        let state_root = temp.path().join(".memobuild");
        fs::create_dir(&state_root).unwrap();
        let mut state = CliState::open(state_root).unwrap();

        assert!(state.save_checkpoint("recursive", temp.path()).is_err());
    }

    #[test]
    fn build_records_persist_and_resolve_latest_image() {
        let temp = tempfile::tempdir().unwrap();
        let mut state = CliState::open(temp.path().to_path_buf()).unwrap();
        let record = BuildRecord {
            id: "build-1".to_string(),
            created_at: 10,
            image: "demo:latest".to_string(),
            digest: "sha256:abc".to_string(),
            context: PathBuf::from("."),
            output_dir: PathBuf::from(".memobuild-output/demo"),
            duration_ms: 42,
        };
        state.record_build(record).unwrap();
        state
            .record_build(BuildRecord {
                id: "build-2".to_string(),
                created_at: 20,
                image: "demo:latest".to_string(),
                digest: "sha256:def".to_string(),
                context: PathBuf::from("."),
                output_dir: PathBuf::from(".memobuild-output/demo"),
                duration_ms: 50,
            })
            .unwrap();

        let reopened = CliState::open(temp.path().to_path_buf()).unwrap();
        assert_eq!(reopened.build("build-1").unwrap().digest, "sha256:abc");
        assert_eq!(
            reopened.latest_image_build("demo:latest").unwrap().id,
            "build-2"
        );
    }
}
