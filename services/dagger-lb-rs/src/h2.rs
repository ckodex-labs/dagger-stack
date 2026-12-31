#![forbid(unsafe_code)]
//! Bounded RFC 9113 HTTP/2 + RFC 7541 HPACK initial-request inspector and
//! full-duplex non-blocking bidirectional streaming pump for gRPC Dagger sessions.

use std::collections::VecDeque;
use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::thread;
use std::time::{Duration, Instant};

use libdagger_adapters::{Cnsa2TlsClientStream, Cnsa2TlsServerStream};

pub const HTTP2_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

const MAX_H2_INITIAL_BYTES: usize = 128 * 1024;
const MAX_H2_FRAME_PAYLOAD: usize = 64 * 1024;
const MAX_H2_FRAME_WRITE_PAYLOAD: usize = 16 * 1024;
const MAX_U24_FRAME_LEN: usize = 0x00ff_ffff;
const MAX_DYNAMIC_TABLE_BYTES: usize = 4096;
pub const MAX_H2_HEADER_COUNT: usize = 128;
pub const MAX_H2_HEADER_BYTES: usize = 64 * 1024;
const PUMP_BUF_CAP: usize = 64 * 1024;

const FRAME_HEADERS: u8 = 0x01;
const FRAME_SETTINGS: u8 = 0x04;
const FRAME_GOAWAY: u8 = 0x07;
const FRAME_CONTINUATION: u8 = 0x09;

const FLAG_END_STREAM: u8 = 0x01;
const FLAG_END_HEADERS: u8 = 0x04;
const FLAG_PADDED: u8 = 0x08;
const FLAG_PRIORITY: u8 = 0x20;

/// Error returned by [`read_initial_h2_request`], carrying the exact HTTP/2 stream ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct H2ReadError {
    pub stream_id: u32,
    pub message: &'static str,
}

/// Parsed initial HTTP/2 request headers along with the exact raw bytes
/// (preface + frames read so far) and pre-HEADERS prefix frames for safe header rewriting.
#[derive(Debug, Clone)]
pub struct H2InitialRequest {
    pub stream_id: u32,
    pub end_stream: bool,
    pub headers: Vec<(String, String)>,
    pub prefix_frames: Vec<u8>,
    pub raw_bytes: Vec<u8>,
}

impl H2InitialRequest {
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// RFC 7541 Appendix A static table (1-indexed; index 0 unused).
const STATIC_TABLE: &[(&str, &str)] = &[
    ("", ""),
    (":authority", ""),
    (":method", "GET"),
    (":method", "POST"),
    (":path", "/"),
    (":path", "/index.html"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "200"),
    (":status", "204"),
    (":status", "206"),
    (":status", "304"),
    (":status", "400"),
    (":status", "404"),
    (":status", "500"),
    ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""),
    ("accept-ranges", ""),
    ("accept", ""),
    ("access-control-allow-origin", ""),
    ("age", ""),
    ("allow", ""),
    ("authorization", ""),
    ("cache-control", ""),
    ("content-disposition", ""),
    ("content-encoding", ""),
    ("content-language", ""),
    ("content-length", ""),
    ("content-location", ""),
    ("content-range", ""),
    ("content-type", ""),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("expect", ""),
    ("expires", ""),
    ("from", ""),
    ("host", ""),
    ("if-match", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("if-range", ""),
    ("if-unmodified-since", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("max-forwards", ""),
    ("proxy-authenticate", ""),
    ("proxy-authorization", ""),
    ("range", ""),
    ("referer", ""),
    ("refresh", ""),
    ("retry-after", ""),
    ("server", ""),
    ("set-cookie", ""),
    ("strict-transport-security", ""),
    ("transfer-encoding", ""),
    ("user-agent", ""),
    ("vary", ""),
    ("via", ""),
    ("www-authenticate", ""),
];

fn read_hpack_int(data: &[u8], pos: &mut usize, prefix_bits: u8) -> Result<usize, &'static str> {
    if prefix_bits == 0 || prefix_bits > 8 {
        return Err("HPACK integer prefix width must be in 1..=8");
    }
    let first = *data.get(*pos).ok_or("HPACK integer truncated")?;
    *pos += 1;
    let mask = ((1u16 << prefix_bits) - 1) as u8;
    let mut val = usize::from(first & mask);
    if val < usize::from(mask) {
        return Ok(val);
    }
    let mut shift = 0u32;
    loop {
        let b = *data
            .get(*pos)
            .ok_or("HPACK integer continuation truncated")?;
        *pos += 1;
        let add = usize::from(b & 0x7f)
            .checked_shl(shift)
            .ok_or("HPACK integer overflow")?;
        val = val.checked_add(add).ok_or("HPACK integer overflow")?;
        if (b & 0x80) == 0 {
            return Ok(val);
        }
        shift += 7;
        if shift > 28 {
            return Err("HPACK integer too large");
        }
    }
}

fn write_hpack_int(out: &mut Vec<u8>, mut val: usize, prefix_bits: u8, high_bits: u8) {
    let clamped = prefix_bits.clamp(1, 8);
    let mask = (1usize << clamped) - 1;
    if val < mask {
        out.push(high_bits | (val as u8));
        return;
    }
    out.push(high_bits | (mask as u8));
    val -= mask;
    while val >= 128 {
        out.push(((val & 0x7f) as u8) | 0x80);
        val >>= 7;
    }
    out.push(val as u8);
}

fn write_hpack_string(out: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    write_hpack_int(out, bytes.len(), 7, 0x00);
    out.extend_from_slice(bytes);
}

/// Encodes a single header field using RFC 7541 literal without indexing (0000xxxx).
pub fn encode_hpack_literal_without_indexing(out: &mut Vec<u8>, name: &str, value: &str) {
    out.push(0x00);
    write_hpack_string(out, name);
    write_hpack_string(out, value);
}

/// Minimal RFC 7541 Appendix B Huffman codes for ASCII header strings used in gRPC/HTTP/2.
/// Returns `None` for uncommon symbols outside the fast ASCII decode set so callers can
/// reject or fall back gracefully on unknown Huffman codes.
fn hpack_huffman_table() -> &'static [(u32, u8); 256] {
    static TABLE: [(u32, u8); 256] = [
        (0x1ff8, 13),
        (0x7fffd8, 23),
        (0xfffffe2, 28),
        (0xfffffe3, 28),
        (0xfffffe4, 28),
        (0xfffffe5, 28),
        (0xfffffe6, 28),
        (0xfffffe7, 28),
        (0xfffffe8, 28),
        (0xffffea, 24),
        (0x3ffffffc, 30),
        (0xfffffe9, 28),
        (0xfffffea, 28),
        (0x3ffffffd, 30),
        (0xfffffeb, 28),
        (0xfffffec, 28),
        (0xfffffed, 28),
        (0xfffffee, 28),
        (0xfffffef, 28),
        (0xffffff0, 28),
        (0xffffff1, 28),
        (0xffffff2, 28),
        (0x3ffffffe, 30),
        (0xffffff3, 28),
        (0xffffff4, 28),
        (0xffffff5, 28),
        (0xffffff6, 28),
        (0xffffff7, 28),
        (0xffffff8, 28),
        (0xffffff9, 28),
        (0xffffffa, 28),
        (0xffffffb, 28),
        (0x14, 6),
        (0x3f8, 10),
        (0x3f9, 10),
        (0xffa, 12),
        (0x1ff9, 13),
        (0x15, 6),
        (0xf8, 8),
        (0x7fa, 11),
        (0x3fa, 10),
        (0x3fb, 10),
        (0xf9, 8),
        (0x7fb, 11),
        (0xfa, 8),
        (0x16, 6),
        (0x17, 6),
        (0x18, 6),
        (0x0, 5),
        (0x1, 5),
        (0x2, 5),
        (0x19, 6),
        (0x1a, 6),
        (0x1b, 6),
        (0x1c, 6),
        (0x1d, 6),
        (0x1e, 6),
        (0x1f, 6),
        (0x5c, 7),
        (0xfb, 8),
        (0x7ffc, 15),
        (0x20, 6),
        (0xffb, 12),
        (0x3fc, 10),
        (0x1ffa, 13),
        (0x21, 6),
        (0x5d, 7),
        (0x5e, 7),
        (0x5f, 7),
        (0x60, 7),
        (0x61, 7),
        (0x62, 7),
        (0x63, 7),
        (0x64, 7),
        (0x65, 7),
        (0x66, 7),
        (0x67, 7),
        (0x68, 7),
        (0x69, 7),
        (0x6a, 7),
        (0x6b, 7),
        (0x6c, 7),
        (0x6d, 7),
        (0x6e, 7),
        (0x6f, 7),
        (0x70, 7),
        (0x71, 7),
        (0x72, 7),
        (0xfc, 8),
        (0x73, 7),
        (0xfd, 8),
        (0x1ffb, 13),
        (0x7fff0, 19),
        (0x1ffc, 13),
        (0x3ffc, 14),
        (0x22, 6),
        (0x7ffd, 15),
        (0x3, 5),
        (0x23, 6),
        (0x4, 5),
        (0x24, 6),
        (0x5, 5),
        (0x25, 6),
        (0x26, 6),
        (0x27, 6),
        (0x6, 5),
        (0x74, 7),
        (0x75, 7),
        (0x28, 6),
        (0x29, 6),
        (0x2a, 6),
        (0x7, 5),
        (0x2b, 6),
        (0x76, 7),
        (0x2c, 6),
        (0x8, 5),
        (0x9, 5),
        (0x2d, 6),
        (0x77, 7),
        (0x78, 7),
        (0x79, 7),
        (0x7a, 7),
        (0x7b, 7),
        (0x7ffe, 15),
        (0x7fc, 11),
        (0x3ffd, 14),
        (0x1ffd, 13),
        (0xffffffc, 28),
        (0xfffe6, 20),
        (0x3fffd2, 22),
        (0xfffe7, 20),
        (0xfffe8, 20),
        (0x3fffd3, 22),
        (0x3fffd4, 22),
        (0x3fffd5, 22),
        (0x7fffd9, 23),
        (0x3fffd6, 22),
        (0x7fffda, 23),
        (0x7fffdb, 23),
        (0x7fffdc, 23),
        (0x7fffdd, 23),
        (0x7fffde, 23),
        (0xffffeb, 24),
        (0x7fffdf, 23),
        (0xffffec, 24),
        (0xffffed, 24),
        (0x3fffd7, 22),
        (0x7fffe0, 23),
        (0xffffee, 24),
        (0x7fffe1, 23),
        (0x7fffe2, 23),
        (0x7fffe3, 23),
        (0x7fffe4, 23),
        (0x1fffdc, 21),
        (0x3fffd8, 22),
        (0x7fffe5, 23),
        (0x3fffd9, 22),
        (0x7fffe6, 23),
        (0x7fffe7, 23),
        (0xffffef, 24),
        (0x3fffda, 22),
        (0x1fffdd, 21),
        (0xfffe9, 20),
        (0x3fffdb, 22),
        (0x3fffdc, 22),
        (0x7fffe8, 23),
        (0x7fffe9, 23),
        (0x1fffde, 21),
        (0x7fffea, 23),
        (0x3fffdd, 22),
        (0x3fffde, 22),
        (0xfffff0, 24),
        (0x1fffdf, 21),
        (0x3fffdf, 22),
        (0x7fffeb, 23),
        (0x7fffec, 23),
        (0x1fffe0, 21),
        (0x1fffe1, 21),
        (0x3fffe0, 22),
        (0x1fffe2, 21),
        (0x7fffed, 23),
        (0x3fffe1, 22),
        (0x7fffee, 23),
        (0x7fffef, 23),
        (0xfffea, 20),
        (0x3fffe2, 22),
        (0x3fffe3, 22),
        (0x3fffe4, 22),
        (0x7ffff0, 23),
        (0x3fffe5, 22),
        (0x3fffe6, 22),
        (0x7ffff1, 23),
        (0x3ffffe0, 26),
        (0x3ffffe1, 26),
        (0xfffeb, 20),
        (0x7fff1, 19),
        (0x3fffe7, 22),
        (0x7ffff2, 23),
        (0x3fffe8, 22),
        (0x1ffffec, 25),
        (0x3ffffe2, 26),
        (0x3ffffe3, 26),
        (0x3ffffe4, 26),
        (0x7ffffde, 27),
        (0x7ffffdf, 27),
        (0x3ffffe5, 26),
        (0xfffff1, 24),
        (0x1ffffed, 25),
        (0x7fff2, 19),
        (0x1fffe3, 21),
        (0x3ffffe6, 26),
        (0x7ffffe0, 27),
        (0x7ffffe1, 27),
        (0x3ffffe7, 26),
        (0x7ffffe2, 27),
        (0xfffff2, 24),
        (0x1fffe4, 21),
        (0x1fffe5, 21),
        (0x3ffffe8, 26),
        (0x3ffffe9, 26),
        (0xffffffd, 28),
        (0x7ffffe3, 27),
        (0x7ffffe4, 27),
        (0x7ffffe5, 27),
        (0xfffec, 20),
        (0xfffff3, 24),
        (0xfffed, 20),
        (0x1fffe6, 21),
        (0x3fffe9, 22),
        (0x1fffe7, 21),
        (0x1fffe8, 21),
        (0x7ffff3, 23),
        (0x3fffea, 22),
        (0x3fffeb, 22),
        (0x1ffffee, 25),
        (0x1ffffef, 25),
        (0xfffff4, 24),
        (0xfffff5, 24),
        (0x3ffffea, 26),
        (0x7ffff4, 23),
        (0x3ffffeb, 26),
        (0x7ffffe6, 27),
        (0x3ffffec, 26),
        (0x3ffffed, 26),
        (0x7ffffe7, 27),
        (0x7ffffe8, 27),
        (0x7ffffe9, 27),
        (0x7ffffea, 27),
        (0x7ffffeb, 27),
        (0xffffffe, 28),
        (0x7ffffec, 27),
        (0x7ffffed, 27),
        (0x7ffffee, 27),
        (0x7ffffef, 27),
        (0x7fffff0, 27),
        (0x3ffffee, 26),
    ];
    &TABLE
}

fn decode_hpack_huffman(input: &[u8]) -> Result<String, &'static str> {
    let table = hpack_huffman_table();
    let mut out = Vec::with_capacity(input.len() * 2);
    let mut cur: u64 = 0;
    let mut cur_bits: u8 = 0;

    for &byte in input {
        cur = (cur << 8) | u64::from(byte);
        cur_bits += 8;

        loop {
            let mut matched = None;
            if cur_bits >= 5 {
                for (sym, &(code, len)) in table.iter().enumerate() {
                    if len <= cur_bits {
                        let shift = cur_bits - len;
                        if ((cur >> shift) & ((1u64 << len) - 1)) == u64::from(code) {
                            matched = Some((sym as u8, len));
                            break;
                        }
                    }
                }
            }
            if let Some((sym, len)) = matched {
                out.push(sym);
                cur_bits -= len;
                if cur_bits == 0 {
                    cur = 0;
                } else {
                    cur &= (1u64 << cur_bits) - 1;
                }
            } else {
                break;
            }
        }
        // RFC 7541 Section 5.2: max code length is 30 bits; accumulating >= 30 bits without
        // matching a symbol implies an invalid code or EOS (0x3fffffff) and prevents u64 shift overflow.
        if cur_bits >= 30 {
            return Err("invalid HPACK Huffman code or EOS symbol");
        }
    }

    // RFC 7541 Section 5.2: trailing padding must be <= 7 bits and all 1s.
    if cur_bits > 7 {
        return Err("invalid HPACK Huffman trailing bits");
    }
    if cur_bits > 0 {
        let eos_mask = (1u64 << cur_bits) - 1;
        if cur != eos_mask {
            return Err("invalid HPACK Huffman padding");
        }
    }
    String::from_utf8(out).map_err(|_| "HPACK Huffman decoded non-UTF-8 string")
}

fn read_hpack_string(data: &[u8], pos: &mut usize) -> Result<String, &'static str> {
    let first = *data.get(*pos).ok_or("HPACK string length truncated")?;
    let huffman = (first & 0x80) != 0;
    let len = read_hpack_int(data, pos, 7)?;
    let end = pos.checked_add(len).ok_or("HPACK string length overflow")?;
    let slice = data.get(*pos..end).ok_or("HPACK string truncated")?;
    *pos = end;
    if huffman {
        decode_hpack_huffman(slice)
    } else {
        std::str::from_utf8(slice)
            .map(str::to_string)
            .map_err(|_| "HPACK string is not valid UTF-8")
    }
}

fn lookup_hpack_table(
    dyn_table: &VecDeque<(String, String)>,
    idx: usize,
) -> Result<(String, String), &'static str> {
    if idx == 0 {
        return Err("HPACK index 0 is invalid");
    }
    if idx < STATIC_TABLE.len() {
        let (k, v) = STATIC_TABLE[idx];
        return Ok((k.to_string(), v.to_string()));
    }
    let dyn_idx = idx - STATIC_TABLE.len();
    dyn_table
        .get(dyn_idx)
        .cloned()
        .ok_or("HPACK index out of range")
}

fn push_dynamic_table(
    dyn_table: &mut VecDeque<(String, String)>,
    dyn_size: &mut usize,
    max_size: usize,
    name: String,
    value: String,
) {
    let entry_size = name.len() + value.len() + 32;
    while *dyn_size + entry_size > max_size && !dyn_table.is_empty() {
        if let Some((old_k, old_v)) = dyn_table.pop_back() {
            *dyn_size = dyn_size.saturating_sub(old_k.len() + old_v.len() + 32);
        }
    }
    if entry_size <= max_size {
        *dyn_size += entry_size;
        dyn_table.push_front((name, value));
    }
}

/// Decodes an RFC 7541 HPACK header block with bounded dynamic table state, header count,
/// decoded byte ceiling, and strict RFC 7541 §4.2 table-size update rules.
pub fn decode_hpack_headers(block: &[u8]) -> Result<Vec<(String, String)>, &'static str> {
    let mut headers = Vec::new();
    let mut dyn_table: VecDeque<(String, String)> = VecDeque::new();
    let mut dyn_size = 0usize;
    let mut max_dyn_size = MAX_DYNAMIC_TABLE_BYTES;
    let mut total_bytes = 0usize;
    let mut table_update_allowed = true;
    let mut pos = 0usize;

    let record_header = |headers: &mut Vec<(String, String)>,
                         total_bytes: &mut usize,
                         name: String,
                         value: String|
     -> Result<(), &'static str> {
        if headers.len() >= MAX_H2_HEADER_COUNT {
            return Err("HPACK header count exceeds maximum bound");
        }
        let field_bytes = name
            .len()
            .checked_add(value.len())
            .ok_or("HPACK decoded header size overflow")?;
        let next_total = total_bytes
            .checked_add(field_bytes)
            .ok_or("HPACK decoded header size overflow")?;
        if next_total > MAX_H2_HEADER_BYTES {
            return Err("HPACK decoded header bytes exceed maximum bound");
        }
        *total_bytes = next_total;
        headers.push((name, value));
        Ok(())
    };

    while pos < block.len() {
        let b = block[pos];
        if (b & 0x80) != 0 {
            table_update_allowed = false;
            let idx = read_hpack_int(block, &mut pos, 7)?;
            let (name, value) = lookup_hpack_table(&dyn_table, idx)?;
            record_header(&mut headers, &mut total_bytes, name, value)?;
        } else if (b & 0xc0) == 0x40 {
            table_update_allowed = false;
            let idx = read_hpack_int(block, &mut pos, 6)?;
            let name = if idx == 0 {
                read_hpack_string(block, &mut pos)?
            } else {
                lookup_hpack_table(&dyn_table, idx)?.0
            };
            let value = read_hpack_string(block, &mut pos)?;
            push_dynamic_table(
                &mut dyn_table,
                &mut dyn_size,
                max_dyn_size,
                name.clone(),
                value.clone(),
            );
            record_header(&mut headers, &mut total_bytes, name, value)?;
        } else if (b & 0xe0) == 0x20 {
            if !table_update_allowed {
                return Err("HPACK dynamic table size update must precede header fields");
            }
            let new_max = read_hpack_int(block, &mut pos, 5)?;
            if new_max > MAX_DYNAMIC_TABLE_BYTES {
                return Err("HPACK dynamic table size update exceeds protocol limit");
            }
            max_dyn_size = new_max;
            while dyn_size > max_dyn_size && !dyn_table.is_empty() {
                if let Some((old_k, old_v)) = dyn_table.pop_back() {
                    dyn_size = dyn_size.saturating_sub(old_k.len() + old_v.len() + 32);
                }
            }
        } else {
            table_update_allowed = false;
            let idx = read_hpack_int(block, &mut pos, 4)?;
            let name = if idx == 0 {
                read_hpack_string(block, &mut pos)?
            } else {
                lookup_hpack_table(&dyn_table, idx)?.0
            };
            let value = read_hpack_string(block, &mut pos)?;
            record_header(&mut headers, &mut total_bytes, name, value)?;
        }
    }
    Ok(headers)
}

/// Reads the HTTP/2 connection preface and frames up to the first complete `HEADERS` block
/// (including any `CONTINUATION` frames), preserving exact wire bytes and pre-HEADERS prefix frames.
pub fn read_initial_h2_request<R: Read>(
    stream: &mut R,
    pre_read: &[u8],
) -> Result<H2InitialRequest, H2ReadError> {
    let mut raw_bytes = pre_read.to_vec();
    if raw_bytes.len() < HTTP2_PREFACE.len() {
        let need = HTTP2_PREFACE.len() - raw_bytes.len();
        let mut rest = vec![0u8; need];
        stream.read_exact(&mut rest).map_err(|_| H2ReadError {
            stream_id: 0,
            message: "failed reading HTTP/2 preface",
        })?;
        raw_bytes.extend_from_slice(&rest);
    }
    if &raw_bytes[..HTTP2_PREFACE.len()] != HTTP2_PREFACE {
        return Err(H2ReadError {
            stream_id: 0,
            message: "invalid HTTP/2 connection preface",
        });
    }

    let mut prefix_frames = raw_bytes.clone();
    let mut header_block = Vec::new();
    let mut req_stream_id: Option<u32> = None;
    let mut end_stream = false;
    let mut awaiting_continuation = false;

    loop {
        if raw_bytes.len() > MAX_H2_INITIAL_BYTES {
            return Err(H2ReadError {
                stream_id: req_stream_id.unwrap_or(0),
                message: "HTTP/2 initial frames exceed maximum bound",
            });
        }
        let mut fhdr = [0u8; 9];
        stream.read_exact(&mut fhdr).map_err(|_| H2ReadError {
            stream_id: req_stream_id.unwrap_or(0),
            message: "failed reading HTTP/2 frame header",
        })?;
        let length =
            ((usize::from(fhdr[0])) << 16) | ((usize::from(fhdr[1])) << 8) | usize::from(fhdr[2]);
        let ftype = fhdr[3];
        let flags = fhdr[4];
        let sid = u32::from_be_bytes([fhdr[5] & 0x7f, fhdr[6], fhdr[7], fhdr[8]]);

        if length > MAX_H2_FRAME_PAYLOAD {
            return Err(H2ReadError {
                stream_id: req_stream_id.unwrap_or(sid),
                message: "HTTP/2 frame payload exceeds maximum bound",
            });
        }
        let mut payload = vec![0u8; length];
        if length > 0 {
            stream.read_exact(&mut payload).map_err(|_| H2ReadError {
                stream_id: req_stream_id.unwrap_or(sid),
                message: "failed reading HTTP/2 frame payload",
            })?;
        }
        raw_bytes.extend_from_slice(&fhdr);
        raw_bytes.extend_from_slice(&payload);

        match ftype {
            FRAME_SETTINGS if !awaiting_continuation => {
                if sid != 0 {
                    return Err(H2ReadError {
                        stream_id: 0,
                        message: "HTTP/2 SETTINGS frame on non-zero stream",
                    });
                }
                prefix_frames.extend_from_slice(&fhdr);
                prefix_frames.extend_from_slice(&payload);
            }
            FRAME_HEADERS if !awaiting_continuation => {
                if sid == 0 {
                    return Err(H2ReadError {
                        stream_id: 0,
                        message: "HTTP/2 HEADERS frame on stream 0",
                    });
                }
                if sid.is_multiple_of(2) {
                    return Err(H2ReadError {
                        stream_id: sid,
                        message: "HTTP/2 client stream ID must be odd",
                    });
                }
                let mut slice = &payload[..];
                let mut pad_len = 0usize;
                if (flags & FLAG_PADDED) != 0 {
                    pad_len = usize::from(*slice.first().ok_or(H2ReadError {
                        stream_id: sid,
                        message: "missing H2 pad length",
                    })?);
                    slice = &slice[1..];
                }
                if (flags & FLAG_PRIORITY) != 0 {
                    if slice.len() < 5 {
                        return Err(H2ReadError {
                            stream_id: sid,
                            message: "truncated H2 priority block",
                        });
                    }
                    slice = &slice[5..];
                }
                if pad_len > slice.len() {
                    return Err(H2ReadError {
                        stream_id: sid,
                        message: "invalid H2 pad length",
                    });
                }
                slice = &slice[..slice.len() - pad_len];
                req_stream_id = Some(sid);
                end_stream = (flags & FLAG_END_STREAM) != 0;
                header_block.extend_from_slice(slice);
                if (flags & FLAG_END_HEADERS) != 0 {
                    break;
                }
                awaiting_continuation = true;
            }
            FRAME_CONTINUATION if awaiting_continuation => {
                if Some(sid) != req_stream_id {
                    return Err(H2ReadError {
                        stream_id: req_stream_id.unwrap_or(sid),
                        message: "H2 CONTINUATION stream ID mismatch",
                    });
                }
                header_block.extend_from_slice(&payload);
                if (flags & FLAG_END_HEADERS) != 0 {
                    break;
                }
            }
            _ => {
                if awaiting_continuation {
                    return Err(H2ReadError {
                        stream_id: req_stream_id.unwrap_or(0),
                        message: "expected H2 CONTINUATION frame",
                    });
                }
                prefix_frames.extend_from_slice(&fhdr);
                prefix_frames.extend_from_slice(&payload);
            }
        }
    }

    let stream_id = req_stream_id.ok_or(H2ReadError {
        stream_id: 0,
        message: "missing H2 request stream",
    })?;
    let headers = decode_hpack_headers(&header_block)
        .map_err(|message| H2ReadError { stream_id, message })?;
    Ok(H2InitialRequest {
        stream_id,
        end_stream,
        headers,
        prefix_frames,
        raw_bytes,
    })
}

fn write_h2_frame<W: Write>(
    stream: &mut W,
    ftype: u8,
    flags: u8,
    stream_id: u32,
    payload: &[u8],
) -> std::io::Result<()> {
    let len = payload.len();
    if len > MAX_U24_FRAME_LEN {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            "HTTP/2 frame payload exceeds 24-bit length limit",
        ));
    }
    let sid_be = (stream_id & 0x7fff_ffff).to_be_bytes();
    let hdr = [
        ((len >> 16) & 0xff) as u8,
        ((len >> 8) & 0xff) as u8,
        (len & 0xff) as u8,
        ftype,
        flags,
        sid_be[0],
        sid_be[1],
        sid_be[2],
        sid_be[3],
    ];
    stream.write_all(&hdr)?;
    if !payload.is_empty() {
        stream.write_all(payload)?;
    }
    Ok(())
}

/// Encodes a sanitized HTTP/2 `HEADERS` block (splitting into `CONTINUATION` frames if needed).
pub fn encode_h2_headers_frame(
    stream_id: u32,
    headers: &[(String, String)],
    end_stream: bool,
) -> std::io::Result<Vec<u8>> {
    if stream_id == 0 || stream_id.is_multiple_of(2) {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            "HTTP/2 client stream_id must be non-zero and odd",
        ));
    }
    let mut block = Vec::new();
    for (name, value) in headers {
        if name.is_empty()
            || name.bytes().any(|b| b <= 0x20 || b >= 0x7f)
            || value.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
        {
            return Err(std::io::Error::new(
                ErrorKind::InvalidInput,
                "invalid CTL or whitespace character in HTTP/2 header",
            ));
        }
        let lower = name.to_ascii_lowercase();
        encode_hpack_literal_without_indexing(&mut block, &lower, value);
    }

    let mut out = Vec::with_capacity(block.len() + 9);
    let mut offset = 0usize;
    let mut first = true;
    loop {
        let end = (offset + MAX_H2_FRAME_WRITE_PAYLOAD).min(block.len());
        let is_last = end == block.len();
        let chunk = &block[offset..end];
        let ftype = if first {
            FRAME_HEADERS
        } else {
            FRAME_CONTINUATION
        };
        let mut flags = 0u8;
        if first && end_stream {
            flags |= FLAG_END_STREAM;
        }
        if is_last {
            flags |= FLAG_END_HEADERS;
        }
        write_h2_frame(&mut out, ftype, flags, stream_id, chunk)?;
        if is_last {
            break;
        }
        offset = end;
        first = false;
    }
    Ok(out)
}

/// Emits a valid HTTP/2 + gRPC error response (`SETTINGS` + `HEADERS` + `GOAWAY`).
pub fn write_h2_error_response<W: Write>(
    stream: &mut W,
    stream_id: u32,
    http_status: &str,
    grpc_status: &str,
    message: &str,
) -> std::io::Result<()> {
    write_h2_frame(stream, FRAME_SETTINGS, 0x00, 0, &[])?;

    let mut block = Vec::new();
    encode_hpack_literal_without_indexing(&mut block, ":status", http_status);
    encode_hpack_literal_without_indexing(&mut block, "content-type", "application/grpc");
    encode_hpack_literal_without_indexing(&mut block, "grpc-status", grpc_status);
    encode_hpack_literal_without_indexing(&mut block, "grpc-message", message);
    write_h2_frame(
        stream,
        FRAME_HEADERS,
        FLAG_END_STREAM | FLAG_END_HEADERS,
        stream_id,
        &block,
    )?;

    let mut goaway = [0u8; 8];
    goaway[0..4].copy_from_slice(&(stream_id & 0x7fff_ffff).to_be_bytes());
    goaway[4..8].copy_from_slice(&0u32.to_be_bytes());
    write_h2_frame(stream, FRAME_GOAWAY, 0x00, 0, &goaway)?;
    stream.flush()
}

/// Stream abstraction supporting non-blocking bidirectional relaying across TCP & TLS 1.3.
pub trait DuplexIo: Read + Write {
    fn set_nonblocking_io(&self, nonblocking: bool) -> std::io::Result<()>;

    fn has_pending_write(&self) -> bool {
        false
    }
}

impl DuplexIo for TcpStream {
    fn set_nonblocking_io(&self, nonblocking: bool) -> std::io::Result<()> {
        self.set_nonblocking(nonblocking)
    }
}

impl DuplexIo for Cnsa2TlsServerStream {
    fn set_nonblocking_io(&self, nonblocking: bool) -> std::io::Result<()> {
        self.set_nonblocking(nonblocking)
    }

    fn has_pending_write(&self) -> bool {
        Cnsa2TlsServerStream::has_pending_write(self)
    }
}

impl DuplexIo for Cnsa2TlsClientStream {
    fn set_nonblocking_io(&self, nonblocking: bool) -> std::io::Result<()> {
        self.set_nonblocking(nonblocking)
    }

    fn has_pending_write(&self) -> bool {
        Cnsa2TlsClientStream::has_pending_write(self)
    }
}

/// Single-threaded non-blocking full-duplex HTTP/2 streaming pump.
pub fn pump_bidirectional<C: DuplexIo, U: DuplexIo>(
    client: &mut C,
    upstream: &mut U,
    idle_timeout: Duration,
) -> std::io::Result<()> {
    pump_bidirectional_with_deadline(client, upstream, idle_timeout, None)
}

/// Full-duplex HTTP/2 streaming pump enforcing both `idle_timeout` and an optional
/// hard `max_duration` (used for Leased Scope `deadline_ms`), always restoring blocking
/// mode on both endpoints before returning and propagating write/flush/IO errors.
pub fn pump_bidirectional_with_deadline<C: DuplexIo, U: DuplexIo>(
    client: &mut C,
    upstream: &mut U,
    idle_timeout: Duration,
    max_duration: Option<Duration>,
) -> std::io::Result<()> {
    client.set_nonblocking_io(true)?;
    if let Err(e) = upstream.set_nonblocking_io(true) {
        let _ = client.set_nonblocking_io(false);
        return Err(e);
    }

    let hard_deadline = max_duration.and_then(|d| Instant::now().checked_add(d));
    let mut c2u = Vec::with_capacity(PUMP_BUF_CAP);
    let mut u2c = Vec::with_capacity(PUMP_BUF_CAP);
    let mut tmp = [0u8; 16 * 1024];
    let mut client_eof = false;
    let mut upstream_eof = false;
    let mut last_activity = Instant::now();
    let mut idle_sleep_ms: u64 = 1;

    let loop_res: std::io::Result<()> = loop {
        if hard_deadline.is_some_and(|dl| Instant::now() >= dl) {
            break Err(std::io::Error::new(
                ErrorKind::TimedOut,
                "leased scope deadline expired during H2 stream",
            ));
        }

        let mut progressed = false;

        if !client_eof && c2u.len() < PUMP_BUF_CAP {
            match client.read(&mut tmp) {
                Ok(0) => {
                    client_eof = true;
                    progressed = true;
                }
                Ok(n) => {
                    c2u.extend_from_slice(&tmp[..n]);
                    progressed = true;
                }
                Err(e)
                    if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::Interrupted => {}
                Err(e)
                    if e.kind() == ErrorKind::UnexpectedEof
                        || e.kind() == ErrorKind::ConnectionReset =>
                {
                    client_eof = true;
                    progressed = true;
                }
                Err(e) => break Err(e),
            }
        }

        if !c2u.is_empty() {
            match upstream.write(&c2u) {
                Ok(0) => {
                    break Err(std::io::Error::new(
                        ErrorKind::WriteZero,
                        "upstream accepted 0 bytes during H2 pump",
                    ));
                }
                Ok(n) => {
                    c2u.drain(..n);
                    if let Err(e) = upstream.flush()
                        && e.kind() != ErrorKind::WouldBlock
                        && e.kind() != ErrorKind::Interrupted
                    {
                        break Err(e);
                    }
                    progressed = true;
                }
                Err(e)
                    if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::Interrupted => {}
                Err(e) => break Err(e),
            }
        } else if upstream.has_pending_write() {
            match upstream.flush() {
                Ok(()) => progressed = true,
                Err(e)
                    if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::Interrupted => {}
                Err(e) => break Err(e),
            }
        }

        if !upstream_eof && u2c.len() < PUMP_BUF_CAP {
            match upstream.read(&mut tmp) {
                Ok(0) => {
                    upstream_eof = true;
                    progressed = true;
                }
                Ok(n) => {
                    u2c.extend_from_slice(&tmp[..n]);
                    progressed = true;
                }
                Err(e)
                    if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::Interrupted => {}
                Err(e)
                    if e.kind() == ErrorKind::UnexpectedEof
                        || e.kind() == ErrorKind::ConnectionReset =>
                {
                    upstream_eof = true;
                    progressed = true;
                }
                Err(e) => break Err(e),
            }
        }

        if !u2c.is_empty() {
            match client.write(&u2c) {
                Ok(0) => {
                    break Err(std::io::Error::new(
                        ErrorKind::WriteZero,
                        "client accepted 0 bytes during H2 pump",
                    ));
                }
                Ok(n) => {
                    u2c.drain(..n);
                    if let Err(e) = client.flush()
                        && e.kind() != ErrorKind::WouldBlock
                        && e.kind() != ErrorKind::Interrupted
                    {
                        break Err(e);
                    }
                    progressed = true;
                }
                Err(e)
                    if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::Interrupted => {}
                Err(e) => break Err(e),
            }
        } else if client.has_pending_write() {
            match client.flush() {
                Ok(()) => progressed = true,
                Err(e)
                    if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::Interrupted => {}
                Err(e) => break Err(e),
            }
        }

        if progressed {
            last_activity = Instant::now();
            idle_sleep_ms = 1;
        }
        if client_eof
            && c2u.is_empty()
            && !upstream.has_pending_write()
            && upstream_eof
            && u2c.is_empty()
            && !client.has_pending_write()
        {
            break Ok(());
        }
        if upstream_eof && u2c.is_empty() && c2u.is_empty() && !client.has_pending_write() {
            break Ok(());
        }
        if !progressed {
            if last_activity.elapsed() >= idle_timeout {
                break Ok(());
            }
            thread::sleep(Duration::from_millis(idle_sleep_ms));
            idle_sleep_ms = match idle_sleep_ms {
                1 => 2,
                2 => 5,
                _ => 10,
            };
        }
    };

    let restore_c = client.set_nonblocking_io(false);
    let restore_u = upstream.set_nonblocking_io(false);
    let final_flush_c = if loop_res.is_ok() && client.has_pending_write() {
        client.flush()
    } else {
        Ok(())
    };
    loop_res.and(restore_c).and(restore_u).and(final_flush_c)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn hpack_decodes_static_indexed_literal_and_huffman() {
        let mut block = Vec::new();
        block.push(0x83); // :method: POST
        block.push(0x87); // :scheme: https
        encode_hpack_literal_without_indexing(
            &mut block,
            ":path",
            "/moby.buildkit.v1.Control/Session",
        );
        encode_hpack_literal_without_indexing(&mut block, "x-ckodex-branch-tier", "protected");
        // Huffman-encoded "www.example.com" from RFC 7541 Appendix C.4.1
        block.push(0x41); // literal w/ incremental indexing, name index 1 (:authority)
        block.push(0x8c); // Huffman=1, len=12
        block.extend_from_slice(&[
            0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
        ]);

        let headers = decode_hpack_headers(&block).unwrap();
        assert_eq!(headers[0], (":method".to_string(), "POST".to_string()));
        assert_eq!(headers[1], (":scheme".to_string(), "https".to_string()));
        // RFC 7541 EOS / shift-overflow sequence must fail closed without panicking.
        assert!(decode_hpack_huffman(&[0xff; 8]).is_err());
        assert_eq!(
            headers[2],
            (
                ":path".to_string(),
                "/moby.buildkit.v1.Control/Session".to_string()
            )
        );
        assert_eq!(
            headers[3],
            ("x-ckodex-branch-tier".to_string(), "protected".to_string())
        );
        assert_eq!(
            headers[4],
            (":authority".to_string(), "www.example.com".to_string())
        );
    }

    #[test]
    fn reads_initial_h2_settings_and_headers_preserving_raw_bytes() {
        let mut wire = Vec::new();
        wire.extend_from_slice(HTTP2_PREFACE);
        write_h2_frame(&mut wire, FRAME_SETTINGS, 0, 0, &[]).unwrap();
        let mut hblock = Vec::new();
        hblock.push(0x83); // :method: POST
        encode_hpack_literal_without_indexing(
            &mut hblock,
            ":path",
            "/moby.buildkit.v1.Control/Session",
        );
        write_h2_frame(&mut wire, FRAME_HEADERS, FLAG_END_HEADERS, 1, &hblock).unwrap();

        let mut cursor = Cursor::new(&wire[24..]);
        let req = read_initial_h2_request(&mut cursor, &wire[..24]).unwrap();
        assert_eq!(req.stream_id, 1);
        assert_eq!(
            req.header(":path"),
            Some("/moby.buildkit.v1.Control/Session")
        );
        assert_eq!(req.raw_bytes, wire);
    }

    #[test]
    fn enforces_prefix_bits_and_u24_frame_length_bounds() {
        let mut pos = 0usize;
        assert!(read_hpack_int(&[0x01], &mut pos, 0).is_err());
        pos = 0;
        assert!(read_hpack_int(&[0x01], &mut pos, 9).is_err());

        let oversized = vec![0u8; MAX_U24_FRAME_LEN + 1];
        let mut out = Vec::new();
        assert!(write_h2_frame(&mut out, FRAME_HEADERS, 0, 1, &oversized).is_err());
    }
}
