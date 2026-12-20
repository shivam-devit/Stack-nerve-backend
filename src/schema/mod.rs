//! Schema intelligence: the metadata model, relationship graph and drift comparison.
//! Pure (no I/O); discovery lives in the connector adapters, persistence in `catalog`.

pub mod drift;
pub mod graph;
pub mod model;
