//! Explainable static indicators. An indicator describes structure, not behavior observed at runtime.

pub(crate) mod assembly;
pub mod entropy;
pub mod filename;
pub mod imports;
pub(crate) mod pe_context;
pub mod scorer;

#[cfg(test)]
mod calibration_tests;

#[cfg(test)]
mod sprint82_tests;

#[cfg(test)]
mod sprint84_tests;

#[cfg(test)]
mod sprint86_tests;

#[cfg(test)]
mod sprint90_tests;

#[cfg(test)]
mod sprint92_tests;

#[cfg(test)]
mod sprint94_tests;
