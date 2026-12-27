//! Linear-memory C ABI shim exposing [`kernel::dispatch`] to WebAssembly hosts.
//!
//! All domain logic, Microsoft `regorus` policy evaluation, FIPS 204 `ML-DSA-87` verification,
//! and RFC 9162 Merkle verification live inside `#![forbid(unsafe_code)]` [`kernel`].

pub mod kernel;

use std::slice;

/// Allocates `len` zeroed bytes in WASM linear memory for host UTF-8 writes.
/// Returns NULL if `len == 0` or `len > kernel::MAX_WASM_INPUT_BYTES`.
#[unsafe(no_mangle)]
pub extern "C" fn wasm_alloc(len: usize) -> *mut u8 {
    if len == 0 || len > kernel::MAX_WASM_INPUT_BYTES {
        return std::ptr::null_mut();
    }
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
    unsafe {
        let slice = slice::from_raw_parts_mut(ptr, len);
        drop(Box::from_raw(slice));
    }
}

/// Dispatches raw UTF-8 byte slices without truncating pointers (safe on 32-bit WASM and 64-bit hosts).
#[must_use]
pub fn dispatch_bytes(op_bytes: &[u8], in_bytes: &[u8]) -> String {
    if op_bytes.len() > 128 {
        return format!(
            "{{\"ok\":false,\"verified\":false,\"valid\":false,\"admitted\":false,\"error\":\"WASM op exceeds max length ({} > 128)\"}}",
            op_bytes.len()
        );
    }
    let op = if op_bytes.is_empty() {
        ""
    } else {
        match std::str::from_utf8(op_bytes) {
            Ok(s) => s,
            Err(_) => {
                return "{\"ok\":false,\"verified\":false,\"valid\":false,\"admitted\":false,\"error\":\"invalid UTF-8 in WASM op\"}"
                    .to_string();
            }
        }
    };
    if in_bytes.len() > kernel::MAX_WASM_INPUT_BYTES {
        return format!(
            "{{\"ok\":false,\"verified\":false,\"valid\":false,\"admitted\":false,\"error\":\"WASM input exceeds MAX_WASM_INPUT_BYTES ({} > {})\"}}",
            in_bytes.len(),
            kernel::MAX_WASM_INPUT_BYTES
        );
    }
    let input = if in_bytes.is_empty() {
        "{}"
    } else {
        match std::str::from_utf8(in_bytes) {
            Ok(s) => s,
            Err(_) => {
                return "{\"ok\":false,\"verified\":false,\"valid\":false,\"admitted\":false,\"error\":\"invalid UTF-8 in WASM input\"}"
                    .to_string();
            }
        }
    };
    kernel::dispatch(op, input)
}

/// Invokes a kernel operation and returns `((out_ptr as u64) << 32) | (out_len as u64)`.
///
/// # Safety
/// `op_ptr[..op_len]` and `in_ptr[..in_len]` must point to readable bytes in linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wasm_call(
    op_ptr: *const u8,
    op_len: usize,
    in_ptr: *const u8,
    in_len: usize,
) -> u64 {
    let op_bytes = if op_ptr.is_null() || op_len == 0 {
        &[]
    } else {
        // SAFETY: Validated by host allocator contract.
        unsafe { slice::from_raw_parts(op_ptr, op_len) }
    };
    let in_bytes = if in_ptr.is_null() || in_len == 0 {
        &[]
    } else {
        // SAFETY: Validated by host allocator contract.
        unsafe { slice::from_raw_parts(in_ptr, in_len) }
    };
    pack_response(dispatch_bytes(op_bytes, in_bytes))
}

fn pack_response(resp_str: String) -> u64 {
    let resp = resp_str.into_bytes().into_boxed_slice();
    let Ok(out_len) = u32::try_from(resp.len()) else {
        return 0;
    };
    let raw = Box::into_raw(resp);
    let Ok(out_ptr) = u32::try_from(raw.cast::<u8>() as usize) else {
        // SAFETY: `raw` was just returned by `Box::into_raw` and has not been aliased or freed.
        unsafe { drop(Box::from_raw(raw)) };
        return 0;
    };
    (u64::from(out_ptr) << 32) | u64::from(out_len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wasm_alloc_rejects_zero_and_oversized() {
        assert!(wasm_alloc(0).is_null());
        assert!(wasm_alloc(kernel::MAX_WASM_INPUT_BYTES + 1).is_null());
    }

    #[test]
    fn dispatch_bytes_rejects_invalid_utf8_in_op_and_input() {
        let bad_utf8 = [0xffu8, 0xfe];
        let msg_op = dispatch_bytes(&bad_utf8, b"{}");
        assert!(msg_op.contains("invalid UTF-8 in WASM op"));

        let msg_in = dispatch_bytes(b"kernel_info", &bad_utf8);
        assert!(msg_in.contains("invalid UTF-8 in WASM input"));

        let long_op = [b'a'; 129];
        let msg_long = dispatch_bytes(&long_op, b"{}");
        assert!(msg_long.contains("exceeds max length"));
    }
}
