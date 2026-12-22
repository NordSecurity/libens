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

#[cfg(test)]
mod tests {
    use super::*;

    // Do rough test of allocation/deallocation
    // It cannot be precise because our allocator tracing all allocations
    // not only from the test, but as well from all used libs by Rust
    // So - we are using huge buffer to alloc/release and expecting change in size of half ot it
    const BLOCK: usize = 256 * 1024 * 1024;
    const MIN_CHANGE: u64 = (BLOCK / 2) as u64;

    #[test]
    fn memory_usage_tracks_allocations() {
        let before = get_memory_usage();
        let block: Vec<u8> = std::hint::black_box(Vec::with_capacity(BLOCK));
        let allocated = get_memory_usage();

        drop(block);
        let freed = get_memory_usage();

        assert!(
            allocated >= before + MIN_CHANGE,
            "memory usage should grow after allocation: before {before}, after {allocated}"
        );
        assert!(
            freed + MIN_CHANGE <= allocated,
            "memory usage should drop after free: allocated {allocated}, freed {freed}"
        );
    }
}
