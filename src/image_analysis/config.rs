use serde::{Deserialize, Serialize};

use crate::image_analysis::error::{ImageAnalysisError, ImageAnalysisErrorKind};

pub const MAX_LAYERS: usize = 512;
pub const MAX_ENTRIES_PER_LAYER: usize = 2_000_000;
pub const MAX_TOTAL_ENTRIES: usize = 10_000_000;
pub const MAX_COMPRESSED_BYTES: u64 = 64 * 1024 * 1024 * 1024;
pub const MAX_UNCOMPRESSED_BYTES: u64 = 256 * 1024 * 1024 * 1024;
pub const MAX_SINGLE_FILE_BYTES: u64 = 16 * 1024 * 1024 * 1024;
pub const MAX_PATH_BYTES: usize = 4096;
pub const MAX_DUPLICATE_HASH_BYTES: u64 = 64 * 1024 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardCeiling {
    pub max_layers: usize,
    pub max_entries_per_layer: usize,
    pub max_total_entries: usize,
    pub max_compressed_bytes: u64,
    pub max_uncompressed_bytes: u64,
    pub max_single_file_bytes: u64,
    pub max_path_bytes: usize,
    pub max_duplicate_hash_bytes: u64,
}

pub const HARD_CEILING: HardCeiling = HardCeiling {
    max_layers: MAX_LAYERS,
    max_entries_per_layer: MAX_ENTRIES_PER_LAYER,
    max_total_entries: MAX_TOTAL_ENTRIES,
    max_compressed_bytes: MAX_COMPRESSED_BYTES,
    max_uncompressed_bytes: MAX_UNCOMPRESSED_BYTES,
    max_single_file_bytes: MAX_SINGLE_FILE_BYTES,
    max_path_bytes: MAX_PATH_BYTES,
    max_duplicate_hash_bytes: MAX_DUPLICATE_HASH_BYTES,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisLimits {
    pub max_layers: usize,
    pub max_entries_per_layer: usize,
    pub max_total_entries: usize,
    pub max_compressed_bytes: u64,
    pub max_uncompressed_bytes: u64,
    pub max_single_file_bytes: u64,
    pub max_path_bytes: usize,
    pub max_duplicate_hash_bytes: u64,
}

impl Default for AnalysisLimits {
    fn default() -> Self {
        Self {
            max_layers: 128,
            max_entries_per_layer: 500_000,
            max_total_entries: 2_000_000,
            max_compressed_bytes: 16 * 1024 * 1024 * 1024,
            max_uncompressed_bytes: 64 * 1024 * 1024 * 1024,
            max_single_file_bytes: 4 * 1024 * 1024 * 1024,
            max_path_bytes: 1024,
            max_duplicate_hash_bytes: 16 * 1024 * 1024 * 1024,
        }
    }
}

impl AnalysisLimits {
    pub fn validate(&self) -> Result<(), LimitViolation> {
        if self.max_layers == 0
            || self.max_entries_per_layer == 0
            || self.max_total_entries == 0
            || self.max_compressed_bytes == 0
            || self.max_uncompressed_bytes == 0
            || self.max_single_file_bytes == 0
            || self.max_path_bytes == 0
            || self.max_duplicate_hash_bytes == 0
        {
            return Err(LimitViolation::ZeroLimit);
        }

        if self.max_layers > HARD_CEILING.max_layers
            || self.max_entries_per_layer > HARD_CEILING.max_entries_per_layer
            || self.max_total_entries > HARD_CEILING.max_total_entries
            || self.max_compressed_bytes > HARD_CEILING.max_compressed_bytes
            || self.max_uncompressed_bytes > HARD_CEILING.max_uncompressed_bytes
            || self.max_single_file_bytes > HARD_CEILING.max_single_file_bytes
            || self.max_path_bytes > HARD_CEILING.max_path_bytes
            || self.max_duplicate_hash_bytes > HARD_CEILING.max_duplicate_hash_bytes
        {
            return Err(LimitViolation::ExceedsHardCeiling);
        }

        if self.max_entries_per_layer > self.max_total_entries {
            return Err(LimitViolation::InconsistentLimit);
        }

        Ok(())
    }

    pub fn checked(&self) -> Result<Self, ImageAnalysisError> {
        self.validate()
            .map_err(|violation| {
                ImageAnalysisError::new(ImageAnalysisErrorKind::InvalidLimit, violation.to_string())
            })
            .map(|_| *self)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimitViolation {
    ZeroLimit,
    ExceedsHardCeiling,
    InconsistentLimit,
}

impl std::fmt::Display for LimitViolation {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ZeroLimit => write!(formatter, "analysis limits must be greater than zero"),
            Self::ExceedsHardCeiling => {
                write!(
                    formatter,
                    "analysis limits exceed the documented hard ceiling"
                )
            }
            Self::InconsistentLimit => write!(
                formatter,
                "per-layer entry limit cannot exceed the total entry limit"
            ),
        }
    }
}

impl std::error::Error for LimitViolation {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_limits_are_valid() {
        assert!(AnalysisLimits::default().validate().is_ok());
    }

    #[test]
    fn rejects_zero_limits() {
        let limits = AnalysisLimits {
            max_layers: 0,
            ..AnalysisLimits::default()
        };
        assert_eq!(limits.validate(), Err(LimitViolation::ZeroLimit));
    }

    #[test]
    fn rejects_limits_above_hard_ceiling() {
        let limits = AnalysisLimits {
            max_layers: MAX_LAYERS + 1,
            ..AnalysisLimits::default()
        };
        assert_eq!(limits.validate(), Err(LimitViolation::ExceedsHardCeiling));
    }

    #[test]
    fn rejects_per_layer_limit_above_total_limit() {
        let limits = AnalysisLimits {
            max_entries_per_layer: 2_000,
            max_total_entries: 1_000,
            ..AnalysisLimits::default()
        };
        assert_eq!(limits.validate(), Err(LimitViolation::InconsistentLimit));
    }
}
