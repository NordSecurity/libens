//! Thin cdylib wrapper around `ens-core`.
//!
//! All API is implemented in the `ens-core` sibling crate; this crate
//! exists solely to produce the FFI-exposed dynamic library (`cdylib`) with
//! the UniFFI scaffolding compiled in.

use std::net::SocketAddr;

use ens_core::panics::catch_panic;
use telio_utils::memtrack::TrackingAllocator;

pub use ens_core::*;

// Counts Rust heap allocations made by libens
#[global_allocator]
static ALLOC: TrackingAllocator = TrackingAllocator::new();

/// Get number of bytes currently allocated on the Rust heap by libens
#[must_use]
pub fn get_memory_usage() -> u64 {
    catch_panic(|| ALLOC.allocated(), 0)
}

#[cfg(doc)]
pub mod integration_guide {
    #![doc = include_str!("../doc/integrating_libens.md")]
    #![doc = include_str!("../doc/multi-code.html")]
}

uniffi::include_scaffolding!("ens");

impl UniffiCustomTypeConverter for SocketAddr {
    type Builtin = String;

    fn into_custom(val: Self::Builtin) -> uniffi::Result<Self> {
        Ok(val.parse().map_err(|e| EnsError::InvalidInput {
            reason: format!("Invalid IpAddr address: '{val}': {e}"),
        })?)
    }

    fn from_custom(obj: Self) -> Self::Builtin {
        obj.to_string()
    }
}

impl UniffiCustomTypeConverter for HiddenString {
    type Builtin = String;

    fn into_custom(val: Self::Builtin) -> uniffi::Result<Self> {
        Ok(Hidden(val))
    }

    fn from_custom(obj: Self) -> Self::Builtin {
        obj.0.clone()
    }
}

impl UniffiCustomTypeConverter for HiddenBytes {
    type Builtin = Vec<u8>;

    fn into_custom(val: Self::Builtin) -> uniffi::Result<Self> {
        Ok(Hidden(val))
    }

    fn from_custom(obj: Self) -> Self::Builtin {
        obj.0.clone()
    }
}
