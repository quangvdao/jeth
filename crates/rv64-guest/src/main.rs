#![cfg_attr(target_arch = "riscv64", no_std, no_main, feature(alloc_error_handler))]

#[cfg(target_arch = "riscv64")]
mod runtime;

#[cfg(any(target_arch = "riscv64", test))]
mod block_allocator;

#[cfg(target_arch = "riscv64")]
extern crate alloc;
#[cfg(any(target_arch = "riscv64", test))]
mod kzg;
#[cfg(all(feature = "xbigint", any(target_arch = "riscv64", test)))]
mod secp_bigint;
#[cfg(any(all(target_arch = "riscv64", not(feature = "xbigint")), test))]
mod secp_software;

// The runtime installs one signature backend, chosen at build time.
#[cfg(all(target_arch = "riscv64", feature = "xbigint"))]
use secp_bigint as secp_backend;
#[cfg(all(target_arch = "riscv64", not(feature = "xbigint")))]
use secp_software as secp_backend;

#[cfg(not(target_arch = "riscv64"))]
fn main() {}
