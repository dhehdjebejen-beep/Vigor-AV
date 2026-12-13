//! Cross-format regressions use the same scanner, corpus and fixture builders.
#[path = "../support/corpus.rs"]
mod corpus;
#[path = "../../src/parsers/test_support.rs"]
mod fixture;
#[allow(dead_code)]
#[path = "../support/pe.rs"]
mod pe_fixture;
#[path = "../support/mod.rs"]
mod support;

mod deep_scanning;
mod deepening_scanning;
mod iteration25;
mod iteration3_scanning;
mod iteration43_scanning;
mod iteration45_scanning;
mod iteration47_scanning;
mod iteration51_scanning;
mod iteration55_scanning;
mod iteration57_scanning;
mod iteration7_scanning;
mod iteration9_scanning;
