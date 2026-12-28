//! Checked, read-only executable and archive analyzers.

pub mod archive;
mod binary;
mod deflate;
pub mod dex;
pub mod elf;
pub mod java;
pub mod macho;
pub(crate) mod markup;
mod network;
pub mod office;
pub mod pdf;
pub mod pe;
pub mod script;

pub use binary::{AnalysisError, AnalysisErrorKind, Endian};

#[cfg(test)]
mod test_support;

#[cfg(test)]
mod sprint_tests;

#[cfg(test)]
mod iteration56_tests;

#[cfg(test)]
mod iteration60_tests;
