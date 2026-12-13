use std::{error::Error, fmt, thread};

/// Scanner work profile. `QuickTriage` intentionally limits content parsing to
/// streaming curated indicators, filename and database evidence; `SmartScan`
/// adds script heuristics from the same read. The deep profile enables the full
/// bounded format and disassembly pipeline.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ScanProfile {
    QuickTriage,
    SmartScan,
    #[default]
    DeepForensics,
}

impl ScanProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::QuickTriage => "quick",
            Self::SmartScan => "smart",
            Self::DeepForensics => "deep",
        }
    }
}

/// Hard worker ceiling for the two-core, low-memory deployment target.
pub const MAX_THREADS: usize = 2;
pub const MAX_READ_BUFFER_SIZE: usize = 1024 * 1024;
pub const MAX_DEPTH: usize = 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScanConfig {
    /// Analysis depth used after the bounded hashing pass.
    pub profile: ScanProfile,
    /// Worker count, between 1 and 2 inclusive.
    pub threads: usize,
    /// Maximum bytes hashed per file. Zero permits empty files only.
    pub max_file_size: u64,
    /// One reusable input buffer per worker, between 1 byte and 1 MiB.
    pub read_buffer_size: usize,
    /// Maximum path depth relative to the root (root = 0), capped at 1024.
    /// Entries beyond the limit are reported as skipped, never traversed.
    pub max_depth: usize,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            profile: ScanProfile::DeepForensics,
            threads: thread::available_parallelism()
                .map_or(1, |count| count.get().min(MAX_THREADS)),
            max_file_size: 100 * 1024 * 1024,
            // One-MiB reads reduce per-chunk overhead on large files while two
            // workers still use only two MiB of reusable input buffers.
            read_buffer_size: 1024 * 1024,
            max_depth: 128,
        }
    }
}

impl ScanConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if !(1..=MAX_THREADS).contains(&self.threads) {
            return Err(ConfigError::Threads(self.threads));
        }
        if !(1..=MAX_READ_BUFFER_SIZE).contains(&self.read_buffer_size) {
            return Err(ConfigError::ReadBufferSize(self.read_buffer_size));
        }
        if self.max_depth > MAX_DEPTH {
            return Err(ConfigError::Depth(self.max_depth));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConfigError {
    Threads(usize),
    ReadBufferSize(usize),
    Depth(usize),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Threads(value) => {
                write!(formatter, "threads must be 1..={MAX_THREADS}, got {value}")
            }
            Self::ReadBufferSize(value) => write!(
                formatter,
                "read buffer size must be 1..={MAX_READ_BUFFER_SIZE} bytes, got {value}"
            ),
            Self::Depth(value) => write!(
                formatter,
                "maximum depth must be 0..={MAX_DEPTH}, got {value}"
            ),
        }
    }
}

impl Error for ConfigError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid_and_fit_resource_budget() {
        let config = ScanConfig::default();
        assert_eq!(config.validate(), Ok(()));
        assert_eq!(config.read_buffer_size, 1024 * 1024);
        assert!(config.threads * config.read_buffer_size <= 2 * 1024 * 1024);
    }

    #[test]
    fn rejects_invalid_resource_settings() {
        for threads in [0, MAX_THREADS + 1, usize::MAX] {
            assert_eq!(
                ScanConfig {
                    threads,
                    ..ScanConfig::default()
                }
                .validate(),
                Err(ConfigError::Threads(threads))
            );
        }
        for read_buffer_size in [0, MAX_READ_BUFFER_SIZE + 1, usize::MAX] {
            assert_eq!(
                ScanConfig {
                    read_buffer_size,
                    ..ScanConfig::default()
                }
                .validate(),
                Err(ConfigError::ReadBufferSize(read_buffer_size))
            );
        }
        assert_eq!(
            ScanConfig {
                profile: ScanProfile::DeepForensics,
                max_depth: MAX_DEPTH + 1,
                ..ScanConfig::default()
            }
            .validate(),
            Err(ConfigError::Depth(MAX_DEPTH + 1))
        );
    }

    #[test]
    fn accepts_inclusive_limits_and_empty_only_scans() {
        assert!(
            ScanConfig {
                profile: ScanProfile::DeepForensics,
                threads: MAX_THREADS,
                read_buffer_size: MAX_READ_BUFFER_SIZE,
                max_depth: MAX_DEPTH,
                max_file_size: 0
            }
            .validate()
            .is_ok()
        );
        assert!(
            ScanConfig {
                profile: ScanProfile::DeepForensics,
                threads: 1,
                read_buffer_size: 1,
                max_depth: 0,
                max_file_size: u64::MAX
            }
            .validate()
            .is_ok()
        );
    }
}
