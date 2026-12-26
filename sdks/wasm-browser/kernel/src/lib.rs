//! Linear-memory C ABI shim exposing [`kernel::dispatch`] to WebAssembly hosts.
//!
//! All domain logic, Microsoft `regorus` policy evaluation, FIPS 204 `ML-DSA-87` verification,
//! and RFC 9162 Merkle verification live inside `#![forbid(unsafe_code)]` [`kernel`].

pub mod kernel;

use std::slice;

/// Allocates `len` uninitialized bytes in WASM linear memory for host UTF-8 writes.
#[unsafe(no_mangle)]
pub extern "C" fn wasm_alloc(len: usize) -> *mut u8 {
    let mut buf = vec![0u8; len].into_boxed_slice();
    let ptr = buf.as_mut_ptr();
    std::mem::forget(buf);
    ptr
}

/// Frees a byte buffer previously returned by `wasm_alloc` or `wasm_call`.
///
/// # Safety
/// `ptr` and `len` must match an exact live allocation created by `wasm_alloc` / `wasm_call`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wasm_dealloc(ptr: *mut u8, len: usize) {
    if ptr.is_null() {
        return;
    }
    // SAFETY: Caller passes the exact `(ptr, len)` owned boxed slice previously forgotten.
    let _ = unsafe { Vec::from_raw_parts(ptr, len, len) };
}

/// Invokes a kernel operation and returns `((out_ptr as u64) << 32) | (out_len as u64)`.
///
/// # Safety
/// `op_ptr[..op_len]` and `in_ptr[..in_len]` must point to readable UTF-8 slices in linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wasm_call(
    op_ptr: *const u8,
    op_len: usize,
    in_ptr: *const u8,
    in_len: usize,
) -> u64 {
    let op = if op_len > 128 {
        return {
            let resp_str = format!(
                "{{\"ok\":false,\"verified\":false,\"valid\":false,\"admitted\":false,\"error\":\"WASM op exceeds max length ({op_len} > 128)\"}}"
            );
            let resp = resp_str.into_bytes().into_boxed_slice();
            let out_len = resp.len() as u64;
            let out_ptr = Box::into_raw(resp).cast::<u8>() as usize as u64;
            (out_ptr << 32) | (out_len & 0xffff_ffff)
        };
    } else if op_ptr.is_null() || op_len == 0 {
        ""
    } else {
        // SAFETY: Validated by host allocator contract.
        let bytes = unsafe { slice::from_raw_parts(op_ptr, op_len) };
        std::str::from_utf8(bytes).unwrap_or("")
    };
    let resp_str = if in_len > kernel::MAX_WASM_INPUT_BYTES {
        format!(
            "{{\"ok\":false,\"verified\":false,\"valid\":false,\"admitted\":false,\"error\":\"WASM input exceeds MAX_WASM_INPUT_BYTES ({} > {})\"}}",
            in_len,
            kernel::MAX_WASM_INPUT_BYTES
        )
    } else {
        let input = if in_ptr.is_null() || in_len == 0 {
            "{}"
        } else {
            // SAFETY: Validated by host allocator contract.
            let bytes = unsafe { slice::from_raw_parts(in_ptr, in_len) };
            std::str::from_utf8(bytes).unwrap_or("{}")
        };
        kernel::dispatch(op, input)
    };

    let resp = resp_str.into_bytes().into_boxed_slice();
    let out_len = resp.len() as u64;
    let out_ptr = Box::into_raw(resp).cast::<u8>() as usize as u64;
    (out_ptr << 32) | (out_len & 0xffff_ffff)
}
