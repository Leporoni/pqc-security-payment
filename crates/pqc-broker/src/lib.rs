//! HSM broker: the only crate that knows HSM protocols and commands.
//!
//! Fase 0 skeleton. Backends: `payshield` (to implement), `luna` (future).

pub mod backend;
pub mod commands;
pub mod transport;
