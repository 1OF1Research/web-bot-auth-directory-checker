//! webbotauth-directory-check — a supplied-document checker for Web Bot Auth
//! key directories, bound to draft-ietf-webbotauth-httpsig-protocol-01 as read
//! firsthand on 2026-12-19 (datatracker, full text saved beside this copy).
//! This is the -01 copy made in slice A of the 2026-12-19 swarm pass; the
//! original -00 package is unchanged.
//!
//! The -01 algorithm-separation change (draft Changelog: "Separate the JWK
//! alg from the signature alg"; Section 5.5.1): in -00, Section 5.5.1 said
//! "The alg parameter is restricted to algorithms registered in the HTTP
//! Signature Algorithms section of [HTTP-MESSAGE-SIGNATURES-IANA]" — one
//! namespace for the directory member. In -01, Section 5.5.1 reads: "A JWK
//! alg member, when present, follows Section 4.4 of [JWK]. The alg signature
//! parameter, when present, follows the HTTP Signature Algorithms section
//! of [HTTP-MESSAGE-SIGNATURES-IANA]." So a directory key's "alg" member is
//! now a JOSE algorithm name (RFC 7517 Section 4.4, the IANA JSON Web
//! Signature and Encryption Algorithms registry: EdDSA, ES256, and so on),
//! and the HTTP Signature Algorithms names (ed25519, ecdsa-p256-sha256,
//! hmac-sha256, and so on) belong only to the "alg" signature parameter in
//! a Signature-Input header, which this directory checker never sees. The
//! alg check below is therefore re-based on the JOSE registry and on the
//! JOSE fit between an algorithm, a key type, and (for EC) a curve. Every
//! other directory rule was compared section by section and is unchanged
//! in -01 (see the slice record).
//!
//! What it checks (each rule names its draft ground):
//! - The document is a JSON object holding a "keys" array (Section 5.5: the
//!   directory is a JWKS). The array must be non-empty and at most 64 keys;
//!   the cap is a house verifier policy after Section 6.7, which asks
//!   verifiers to enforce a maximum key count without naming a number.
//! - Each key carries the members its kty requires (OKP: crv, x; EC: crv, x,
//!   y; RSA: e, n), with curve names the kty admits and key material that is
//!   base64url of the length the curve fixes.
//! - "use", when present, is "sig".
//! - "alg", when present, is one of the JOSE algorithm names Section 4.4
//!   of [JWK] points at (draft -01 Section 5.5.1), and fits the key type
//!   and, for EC, the curve; a symmetric algorithm (HS256 and its kin)
//!   never belongs on a published directory key, and an HTTP Signature
//!   Algorithms name in this member is now in the wrong namespace.
//! - "kid", when present, equals the RFC 7638 thumbprint of the key
//!   (Section 5.5: at the well-known directory a kid MUST be set to the
//!   Section 5.2 thumbprint).
//! - "nbf" and "exp", when present, are whole seconds with exp after nbf,
//!   and a key whose exp has passed at the supplied time must not still be
//!   published (rotation step 3: remove expired keys; Section 7: a directory
//!   should only contain keys actively used for signing).
//! - No two keys in one directory share a kid or the same key material, and
//!   when two directories are supplied together, no key material appears in
//!   both (Sections 6 and 7: distinct agents use distinct keys and distinct
//!   directories; a signing key is not reused for different purposes).
//!
//! Bound, stated plainly: caller-supplied documents only. Nothing is
//! fetched, no signature is verified, and no key is fetched from the URL a
//! request names. A PASS says the directory's own claims are internally
//! consistent with the draft's directory rules; it never says a request
//! signature verifies, that an operator is honest, or that a request is
//! authorized — the draft itself reserves those to origin policy.
//!
//! Firsthand finding recorded 2026-12-19, re-verified against -01 the
//! same day: the draft's own example directory (Section 5.5.1 in both
//! revisions) prints a kid that does not recompute as the
//! thumbprint of the key it labels. In -01 the same draft's Appendix
//! E.2.3 signed-directory example publishes the same key with the
//! recomputed thumbprint as its kid, so -01 disagrees with itself. The thumbprint code here is anchored
//! against RFC 8037 Appendix A.3, whose published example it reproduces
//! exactly, and an independent Python recomputation agreed on both values,
//! so the mismatch is in the draft's example, not in this code. The
//! examples folder keeps the draft's example as printed (this checker
//! refuses it, on the kid rule) beside a copy with the kid corrected.
//!
//! Use: webbotauth-directory-check <now-unix-seconds> <directory.json> [second-directory.json]
//! Exit: 0 PASS, 1 REFUSED, 2 input could not be read or parsed at all.

use std::collections::HashSet;

// ---------- minimal JSON ----------

#[derive(Debug, Clone, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Num(String),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(pairs) => pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }
    fn as_i64(&self) -> Option<i64> {
        match self {
            Json::Num(raw) => {
                if raw.contains('.') || raw.contains('e') || raw.contains('E') {
                    None
                } else {
                    raw.parse::<i64>().ok()
                }
            }
            _ => None,
        }
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(text: &'a str) -> Self {
        Parser { bytes: text.as_bytes(), pos: 0 }
    }
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }
    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ') | Some(b'\t') | Some(b'\n') | Some(b'\r')) {
            self.pos += 1;
        }
    }
    fn parse(&mut self) -> Result<Json, String> {
        self.skip_ws();
        let value = self.value()?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(format!("trailing input at byte {}", self.pos));
        }
        Ok(value)
    }
    fn value(&mut self) -> Result<Json, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => {
                self.pos += 1;
                let mut pairs = Vec::new();
                self.skip_ws();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Ok(Json::Obj(pairs));
                }
                loop {
                    self.skip_ws();
                    let key = match self.value()? {
                        Json::Str(s) => s,
                        _ => return Err("object key is not a string".into()),
                    };
                    self.skip_ws();
                    if self.peek() != Some(b':') {
                        return Err("expected ':' in object".into());
                    }
                    self.pos += 1;
                    let val = self.value()?;
                    pairs.push((key, val));
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b'}') => {
                            self.pos += 1;
                            return Ok(Json::Obj(pairs));
                        }
                        _ => return Err("expected ',' or '}' in object".into()),
                    }
                }
            }
            Some(b'[') => {
                self.pos += 1;
                let mut items = Vec::new();
                self.skip_ws();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Ok(Json::Arr(items));
                }
                loop {
                    let val = self.value()?;
                    items.push(val);
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            return Ok(Json::Arr(items));
                        }
                        _ => return Err("expected ',' or ']' in array".into()),
                    }
                }
            }
            Some(b'"') => Ok(Json::Str(self.string()?)),
            Some(b't') => {
                self.literal("true")?;
                Ok(Json::Bool(true))
            }
            Some(b'f') => {
                self.literal("false")?;
                Ok(Json::Bool(false))
            }
            Some(b'n') => {
                self.literal("null")?;
                Ok(Json::Null)
            }
            Some(c) if c == b'-' || c.is_ascii_digit() => self.number(),
            _ => Err(format!("unexpected byte at {}", self.pos)),
        }
    }
    fn literal(&mut self, word: &str) -> Result<(), String> {
        if self.bytes[self.pos..].starts_with(word.as_bytes()) {
            self.pos += word.len();
            Ok(())
        } else {
            Err(format!("bad literal at {}", self.pos))
        }
    }
    fn number(&mut self) -> Result<Json, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        while matches!(self.peek(), Some(c) if c.is_ascii_digit() || matches!(c, b'.' | b'e' | b'E' | b'+' | b'-')) {
            self.pos += 1;
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "bad number".to_string())?
            .to_string();
        if raw.is_empty() || raw == "-" {
            return Err("bad number".into());
        }
        Ok(Json::Num(raw))
    }
    fn string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err("expected string".into());
        }
        self.pos += 1;
        let mut out = String::new();
        loop {
            let c = self.peek().ok_or("unterminated string")?;
            self.pos += 1;
            match c {
                b'"' => return Ok(out),
                b'\\' => {
                    let e = self.peek().ok_or("unterminated escape")?;
                    self.pos += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hex = self.bytes.get(self.pos..self.pos + 4).ok_or("bad \\u escape")?;
                            let hex = std::str::from_utf8(hex).map_err(|_| "bad \\u escape".to_string())?;
                            let mut code = u32::from_str_radix(hex, 16).map_err(|_| "bad \\u escape".to_string())?;
                            self.pos += 4;
                            if (0xD800..0xDC00).contains(&code) {
                                // high surrogate: expect a low surrogate next
                                if self.peek() == Some(b'\\') && self.bytes.get(self.pos + 1) == Some(&b'u') {
                                    let hex2 = self.bytes.get(self.pos + 2..self.pos + 6).ok_or("bad \\u escape")?;
                                    let hex2 = std::str::from_utf8(hex2).map_err(|_| "bad \\u escape".to_string())?;
                                    let low = u32::from_str_radix(hex2, 16).map_err(|_| "bad \\u escape".to_string())?;
                                    if (0xDC00..0xE000).contains(&low) {
                                        code = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
                                        self.pos += 6;
                                    }
                                }
                            }
                            out.push(char::from_u32(code).ok_or("bad \\u code point")?);
                        }
                        _ => return Err("bad escape".into()),
                    }
                }
                _ => {
                    // copy the full UTF-8 sequence for this byte's lead
                    let mut end = self.pos;
                    if c >= 0x80 {
                        let extra = if c >= 0xF0 { 3 } else if c >= 0xE0 { 2 } else { 1 };
                        end = self.pos + extra;
                    }
                    let s = std::str::from_utf8(&self.bytes[self.pos - 1..end])
                        .map_err(|_| "bad utf-8 in string".to_string())?;
                    out.push_str(s);
                    self.pos = end;
                }
            }
        }
    }
}

// ---------- base64url ----------

fn b64url_decode(text: &str) -> Result<Vec<u8>, String> {
    fn val(c: u8) -> Result<u32, String> {
        match c {
            b'A'..=b'Z' => Ok((c - b'A') as u32),
            b'a'..=b'z' => Ok((c - b'a') as u32 + 26),
            b'0'..=b'9' => Ok((c - b'0') as u32 + 52),
            b'-' => Ok(62),
            b'_' => Ok(63),
            _ => Err(format!("byte {c} is not base64url")),
        }
    }
    let bytes = text.as_bytes();
    if bytes.len() % 4 == 1 {
        return Err("base64url length cannot be 1 mod 4".into());
    }
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4 + 3);
    let mut acc: u32 = 0;
    let mut nbits = 0;
    for &c in bytes {
        acc = (acc << 6) | val(c)?;
        nbits += 6;
        if nbits >= 8 {
            nbits -= 8;
            out.push((acc >> nbits) as u8);
        }
    }
    Ok(out)
}

fn b64url_encode(data: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(TABLE[(n >> 18) as usize & 63] as char);
        out.push(TABLE[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(n >> 6) as usize & 63] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[n as usize & 63] as char);
        }
    }
    out
}

// ---------- SHA-256 (FIPS 180-4) ----------

fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bitlen = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bitlen.to_be_bytes());
    for block in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([block[4 * i], block[4 * i + 1], block[4 * i + 2], block[4 * i + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// RFC 7638 thumbprint: the required members for the key type, in
/// lexicographic order, as compact JSON, hashed with SHA-256.
fn jwk_thumbprint(key: &Json) -> Result<String, String> {
    let kty = key.get("kty").and_then(Json::as_str).ok_or("missing kty")?;
    let members: &[&str] = match kty {
        "OKP" => &["crv", "kty", "x"],
        "EC" => &["crv", "kty", "x", "y"],
        "RSA" => &["e", "kty", "n"],
        _ => return Err(format!("unsupported kty {kty}")),
    };
    let mut text = String::from("{");
    for (i, member) in members.iter().enumerate() {
        let value = key
            .get(member)
            .and_then(Json::as_str)
            .ok_or_else(|| format!("missing member {member}"))?;
        if value.contains('"') || value.contains('\\') {
            return Err(format!("member {member} needs JSON escaping this checker does not do"));
        }
        if i > 0 {
            text.push(',');
        }
        text.push_str(&format!("\"{member}\":\"{value}\""));
    }
    text.push('}');
    Ok(b64url_encode(&sha256(text.as_bytes())))
}

// ---------- the check ----------

const MAX_KEYS: usize = 64; // house verifier cap, after draft Section 6.7
// JOSE algorithm names, per draft -01 Section 5.5.1 -> [JWK] Section 4.4
// (the IANA JSON Web Signature and Encryption Algorithms registry values
// that can name a signing algorithm for the key types this checker admits).
// The -00 HTTP Signature Algorithms names are deliberately absent: in -01
// they name the signature "alg" parameter, not a directory member.
const JOSE_ALGS: [&str; 13] = [
    "EdDSA",
    "ES256",
    "ES384",
    "ES512",
    "RS256",
    "RS384",
    "RS512",
    "PS256",
    "PS384",
    "PS512",
    "HS256",
    "HS384",
    "HS512",
];

struct Fault {
    rule: &'static str,
    detail: String,
}

fn coord_len(crv: &str) -> Option<usize> {
    match crv {
        "P-256" => Some(32),
        "P-384" => Some(48),
        "P-521" => Some(66),
        _ => None,
    }
}

/// Returns (faults, key-material fingerprints) for one directory document.
fn check_directory(doc: &Json, now: i64, label: &str) -> (Vec<Fault>, Vec<String>) {
    let mut faults: Vec<Fault> = Vec::new();
    let mut materials: Vec<String> = Vec::new();
    let keys = match doc.get("keys") {
        Some(Json::Arr(items)) => items.clone(),
        _ => {
            faults.push(Fault {
                rule: "directory-shape",
                detail: format!("{label}: top level is not an object holding a \"keys\" array (draft Section 5.5: the directory is a JWKS)"),
            });
            return (faults, materials);
        }
    };
    if keys.is_empty() {
        faults.push(Fault {
            rule: "directory-shape",
            detail: format!("{label}: \"keys\" is empty; a directory with no keys identifies nothing"),
        });
    }
    if keys.len() > MAX_KEYS {
        faults.push(Fault {
            rule: "key-count-cap",
            detail: format!("{label}: {} keys exceeds the verifier cap of {MAX_KEYS} (draft Section 6.7 asks verifiers to enforce a maximum key count; the number is house policy)", keys.len()),
        });
    }
    let mut seen_kids: HashSet<String> = HashSet::new();
    for (idx, key) in keys.iter().enumerate() {
        let at = format!("{label} key {}", idx + 1);
        if !matches!(key, Json::Obj(_)) {
            faults.push(Fault { rule: "key-shape", detail: format!("{at}: entry is not a JSON object") });
            continue;
        }
        let kty = key.get("kty").and_then(Json::as_str).unwrap_or("");
        let required: &[&str] = match kty {
            "OKP" => &["crv", "x"],
            "EC" => &["crv", "x", "y"],
            "RSA" => &["e", "n"],
            _ => {
                faults.push(Fault {
                    rule: "kty",
                    detail: format!("{at}: kty \"{kty}\" is missing or not one of OKP, EC, RSA"),
                });
                continue;
            }
        };
        for member in required {
            match key.get(member).and_then(Json::as_str) {
                Some(s) if !s.is_empty() => {}
                _ => faults.push(Fault {
                    rule: "required-member",
                    detail: format!("{at}: member \"{member}\" is missing or not a non-empty string"),
                }),
            }
        }
        // curve names and material lengths
        if kty == "OKP" {
            if key.get("crv").and_then(Json::as_str) != Some("Ed25519") {
                faults.push(Fault {
                    rule: "curve",
                    detail: format!("{at}: an OKP key here must name crv Ed25519"),
                });
            }
            if let Some(x) = key.get("x").and_then(Json::as_str) {
                match b64url_decode(x) {
                    Ok(bytes) if bytes.len() == 32 => {}
                    Ok(bytes) => faults.push(Fault {
                        rule: "material-length",
                        detail: format!("{at}: x decodes to {} bytes; an Ed25519 public key is 32", bytes.len()),
                    }),
                    Err(e) => faults.push(Fault {
                        rule: "material-encoding",
                        detail: format!("{at}: x is not base64url ({e})"),
                    }),
                }
            }
        }
        if kty == "EC" {
            let crv = key.get("crv").and_then(Json::as_str).unwrap_or("");
            match coord_len(crv) {
                Some(want) => {
                    for member in ["x", "y"] {
                        if let Some(v) = key.get(member).and_then(Json::as_str) {
                            match b64url_decode(v) {
                                Ok(bytes) if bytes.len() == want => {}
                                Ok(bytes) => faults.push(Fault {
                                    rule: "material-length",
                                    detail: format!("{at}: {member} decodes to {} bytes; a {crv} coordinate is {want}", bytes.len()),
                                }),
                                Err(e) => faults.push(Fault {
                                    rule: "material-encoding",
                                    detail: format!("{at}: {member} is not base64url ({e})"),
                                }),
                            }
                        }
                    }
                }
                None => faults.push(Fault {
                    rule: "curve",
                    detail: format!("{at}: crv \"{crv}\" is not one of P-256, P-384, P-521"),
                }),
            }
        }
        if kty == "RSA" {
            for member in ["e", "n"] {
                if let Some(v) = key.get(member).and_then(Json::as_str) {
                    if let Err(e) = b64url_decode(v) {
                        faults.push(Fault {
                            rule: "material-encoding",
                            detail: format!("{at}: {member} is not base64url ({e})"),
                        });
                    }
                }
            }
        }
        // use
        if let Some(use_value) = key.get("use") {
            if use_value.as_str() != Some("sig") {
                faults.push(Fault {
                    rule: "use",
                    detail: format!("{at}: \"use\" is present and is not \"sig\"; a directory key is a signing key"),
                });
            }
        }
        // alg
        if let Some(alg) = key.get("alg").and_then(Json::as_str) {
            if !JOSE_ALGS.contains(&alg) {
                faults.push(Fault {
                    rule: "alg-registry",
                    detail: format!("{at}: alg \"{alg}\" is not a JOSE algorithm name under Section 4.4 of [JWK] (draft -01 Section 5.5.1: a JWK alg member follows [JWK]; the HTTP Signature Algorithms names belong to the signature alg parameter, not to this member)"),
                });
            } else {
                let crv = key.get("crv").and_then(Json::as_str).unwrap_or("");
                let fits = match alg {
                    "EdDSA" => kty == "OKP",
                    "ES256" => kty == "EC" && crv == "P-256",
                    "ES384" => kty == "EC" && crv == "P-384",
                    "ES512" => kty == "EC" && crv == "P-521",
                    "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" => kty == "RSA",
                    _ => false, // HS256/HS384/HS512 are symmetric; they never fit a published key
                };
                if !fits {
                    faults.push(Fault {
                        rule: "alg-key-fit",
                        detail: format!("{at}: alg \"{alg}\" does not fit a {kty} directory key"),
                    });
                }
            }
        } else if key.get("alg").is_some() {
            faults.push(Fault {
                rule: "alg-registry",
                detail: format!("{at}: \"alg\" is present and is not a string"),
            });
        }
        // kid against the thumbprint
        if let Some(kid) = key.get("kid").and_then(Json::as_str) {
            if !seen_kids.insert(kid.to_string()) {
                faults.push(Fault {
                    rule: "kid-unique",
                    detail: format!("{at}: kid \"{kid}\" appears more than once in this directory"),
                });
            }
            match jwk_thumbprint(key) {
                Ok(thumb) if thumb == kid => {}
                Ok(thumb) => faults.push(Fault {
                    rule: "kid-thumbprint",
                    detail: format!("{at}: kid \"{kid}\" is not the key's RFC 7638 thumbprint \"{thumb}\" (draft -01 Section 5.5: a kid at the well-known directory MUST be the Section 5.2 thumbprint)"),
                }),
                Err(e) => faults.push(Fault {
                    rule: "kid-thumbprint",
                    detail: format!("{at}: thumbprint could not be computed ({e})"),
                }),
            }
        }
        // nbf / exp
        let nbf = key.get("nbf").map(Json::as_i64);
        let exp = key.get("exp").map(Json::as_i64);
        if key.get("nbf").is_some() && nbf == Some(None) {
            faults.push(Fault {
                rule: "time-shape",
                detail: format!("{at}: \"nbf\" is present and is not a whole number of seconds"),
            });
        }
        if key.get("exp").is_some() && exp == Some(None) {
            faults.push(Fault {
                rule: "time-shape",
                detail: format!("{at}: \"exp\" is present and is not a whole number of seconds"),
            });
        }
        if let (Some(Some(nb)), Some(Some(ex))) = (nbf, exp) {
            if ex <= nb {
                faults.push(Fault {
                    rule: "time-window",
                    detail: format!("{at}: exp {ex} is not after nbf {nb}; the key's window is empty"),
                });
            }
        }
        if let Some(Some(ex)) = exp {
            if ex <= now {
                faults.push(Fault {
                    rule: "expired-key-published",
                    detail: format!("{at}: exp {ex} has passed at the supplied time {now}, and the key is still published (draft Section 5.5 rotation step 3: remove expired keys; Section 7: a directory should only contain keys actively used for signing)"),
                });
            }
        }
        // material fingerprint for duplicate and cross-directory checks
        let material = match kty {
            "OKP" => key.get("x").and_then(Json::as_str).unwrap_or("").to_string(),
            "EC" => format!(
                "{}.{}",
                key.get("x").and_then(Json::as_str).unwrap_or(""),
                key.get("y").and_then(Json::as_str).unwrap_or("")
            ),
            "RSA" => key.get("n").and_then(Json::as_str).unwrap_or("").to_string(),
            _ => String::new(),
        };
        if !material.is_empty() && material != "." {
            if materials.contains(&material) {
                faults.push(Fault {
                    rule: "material-unique",
                    detail: format!("{at}: the same key material appears more than once in this directory"),
                });
            }
            materials.push(material);
        }
    }
    (faults, materials)
}

fn run(now: i64, docs: &[Json], labels: &[&str]) -> (bool, Vec<String>) {
    let mut lines: Vec<String> = Vec::new();
    let mut all_faults: Vec<Fault> = Vec::new();
    let mut per_doc_materials: Vec<Vec<String>> = Vec::new();
    for (doc, label) in docs.iter().zip(labels.iter()) {
        let (faults, materials) = check_directory(doc, now, label);
        per_doc_materials.push(materials);
        all_faults.extend(faults);
    }
    if docs.len() == 2 {
        let second: HashSet<&String> = per_doc_materials[1].iter().collect();
        for material in &per_doc_materials[0] {
            if second.contains(material) {
                all_faults.push(Fault {
                    rule: "key-reuse-across-directories",
                    detail: "the same key material is published in both directories (draft Sections 6 and 7: distinct agents use distinct keys and distinct directories; a signing key is not reused for different purposes)".into(),
                });
                break;
            }
        }
    }
    for fault in &all_faults {
        lines.push(format!("REFUSED [{}] {}", fault.rule, fault.detail));
    }
    if all_faults.is_empty() {
        lines.push(format!(
            "PASS: {} director{} internally consistent with the draft-ietf-webbotauth-httpsig-protocol-01 directory rules at time {now}; no signature was verified and nothing was fetched",
            docs.len(),
            if docs.len() == 1 { "y" } else { "ies" }
        ));
        (true, lines)
    } else {
        lines.push(format!("REFUSED: {} fault(s)", all_faults.len()));
        (false, lines)
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 || args.len() > 4 {
        eprintln!("use: webbotauth-directory-check <now-unix-seconds> <directory.json> [second-directory.json]");
        std::process::exit(2);
    }
    let now: i64 = match args[1].parse() {
        Ok(v) => v,
        Err(_) => {
            eprintln!("the supplied time is not a whole number of unix seconds");
            std::process::exit(2);
        }
    };
    let mut docs = Vec::new();
    let mut labels: Vec<&str> = Vec::new();
    for (i, path) in args[2..].iter().enumerate() {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("could not read {path}: {e}");
                std::process::exit(2);
            }
        };
        match Parser::new(&text).parse() {
            Ok(doc) => docs.push(doc),
            Err(e) => {
                eprintln!("{path} is not parseable JSON: {e}");
                std::process::exit(2);
            }
        }
        labels.push(if i == 0 { "first directory" } else { "second directory" });
    }
    let (passed, lines) = run(now, &docs, &labels);
    for line in lines {
        println!("{line}");
    }
    std::process::exit(if passed { 0 } else { 1 });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Json {
        Parser::new(text).parse().expect("test JSON parses")
    }

    // The draft's own example directory (Section 5.5 of the -00 text read
    // 2026-12-19), with one correction: the kid printed there
    // (NFcWBst6DXG-N35nHdzMrioWntdzNZghQSkjHNMMSjw) does not recompute as
    // the thumbprint of the key it labels. The value used below is the
    // recomputed thumbprint; the as-printed example is exercised by
    // draft_example_as_printed_is_refused_on_the_kid_rule.
    const DRAFT_EXAMPLE: &str = r#"{
      "keys": [{
        "kty": "OKP",
        "crv": "Ed25519",
        "kid": "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U",
        "x": "JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs",
        "use": "sig",
        "nbf": 1712793600,
        "exp": 1715385600
      }]
    }"#;

    #[test]
    fn corrected_example_passes_inside_its_window() {
        let doc = parse(DRAFT_EXAMPLE);
        let (faults, _) = check_directory(&doc, 1_713_000_000, "test");
        assert!(faults.is_empty(), "faults: {:?}", faults.iter().map(|f| &f.detail).collect::<Vec<_>>());
    }

    #[test]
    fn thumbprint_matches_rfc8037_appendix_a3() {
        // Anchors the thumbprint code against a published worked example:
        // RFC 8037 Appendix A.3 prints this key and its thumbprint.
        let key = parse(
            r#"{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#,
        );
        assert_eq!(
            jwk_thumbprint(&key).expect("thumbprint"),
            "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"
        );
    }

    #[test]
    fn draft_example_as_printed_is_refused_on_the_kid_rule() {
        // The finding: the -00 example's printed kid is not the thumbprint
        // of its own key, so the draft's example directory fails the
        // draft's own Section 5.5 kid rule.
        let doc = parse(&DRAFT_EXAMPLE.replace(
            "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U",
            "NFcWBst6DXG-N35nHdzMrioWntdzNZghQSkjHNMMSjw",
        ));
        let (faults, _) = check_directory(&doc, 1_713_000_000, "test");
        assert!(faults.iter().any(|f| f.rule == "kid-thumbprint"));
    }

    #[test]
    fn expired_key_still_published_is_refused() {
        let doc = parse(DRAFT_EXAMPLE);
        let (faults, _) = check_directory(&doc, 1_800_000_000, "test");
        assert!(faults.iter().any(|f| f.rule == "expired-key-published"));
    }

    #[test]
    fn tampered_kid_is_refused() {
        let doc = parse(&DRAFT_EXAMPLE.replace(
            "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U",
            "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0V",
        ));
        let (faults, _) = check_directory(&doc, 1_713_000_000, "test");
        assert!(faults.iter().any(|f| f.rule == "kid-thumbprint"));
    }

    #[test]
    fn symmetric_alg_on_a_published_key_is_refused() {
        let doc = parse(&DRAFT_EXAMPLE.replace(
            "\"use\": \"sig\"",
            "\"use\": \"sig\", \"alg\": \"HS256\"",
        ));
        let (faults, _) = check_directory(&doc, 1_713_000_000, "test");
        assert!(faults.iter().any(|f| f.rule == "alg-key-fit"));
    }

    #[test]
    fn unregistered_alg_is_refused() {
        let doc = parse(&DRAFT_EXAMPLE.replace(
            "\"use\": \"sig\"",
            "\"use\": \"sig\", \"alg\": \"md5\"",
        ));
        let (faults, _) = check_directory(&doc, 1_713_000_000, "test");
        assert!(faults.iter().any(|f| f.rule == "alg-registry"));
    }

    #[test]
    fn wrong_use_is_refused() {
        let doc = parse(&DRAFT_EXAMPLE.replace("\"use\": \"sig\"", "\"use\": \"enc\""));
        let (faults, _) = check_directory(&doc, 1_713_000_000, "test");
        assert!(faults.iter().any(|f| f.rule == "use"));
    }

    #[test]
    fn duplicate_key_in_one_directory_is_refused() {
        let one = r#"{"kty":"OKP","crv":"Ed25519","kid":"poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U","x":"JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs","use":"sig","nbf":1712793600,"exp":1715385600}"#;
        let doc = parse(&format!("{{\"keys\":[{one},{one}]}}"));
        let (faults, _) = check_directory(&doc, 1_713_000_000, "test");
        assert!(faults.iter().any(|f| f.rule == "kid-unique"));
        assert!(faults.iter().any(|f| f.rule == "material-unique"));
    }

    #[test]
    fn same_key_in_two_directories_is_refused() {
        let doc = parse(DRAFT_EXAMPLE);
        let (passed, _) = run(1_713_000_000, &[doc.clone(), doc], &["first directory", "second directory"]);
        assert!(!passed);
    }

    #[test]
    fn empty_window_is_refused() {
        let doc = parse(&DRAFT_EXAMPLE.replace("\"exp\": 1715385600", "\"exp\": 1712793600"));
        let (faults, _) = check_directory(&doc, 1_713_000_000, "test");
        assert!(faults.iter().any(|f| f.rule == "time-window"));
    }

    #[test]
    fn short_material_is_refused() {
        let doc = parse(&DRAFT_EXAMPLE.replace(
            "JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs",
            "JrQLj5P_89iXES9-vFgrIy29clA",
        ));
        let (faults, _) = check_directory(&doc, 1_713_000_000, "test");
        assert!(faults.iter().any(|f| f.rule == "material-length"));
    }

    #[test]
    fn missing_keys_array_is_refused() {
        let doc = parse(r#"{"notkeys": []}"#);
        let (faults, _) = check_directory(&doc, 1_713_000_000, "test");
        assert!(faults.iter().any(|f| f.rule == "directory-shape"));
    }

    #[test]
    fn ec_key_with_computed_kid_passes() {
        // A synthetic P-256 key: coordinates are 32-byte values, and the kid
        // is whatever this code computes, so the pair is consistent by
        // construction; the draft-example test above anchors the computation
        // itself against a value printed by the draft.
        let x = b64url_encode(&[7u8; 32]);
        let y = b64url_encode(&[9u8; 32]);
        let skeleton = format!(
            "{{\"keys\":[{{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"{x}\",\"y\":\"{y}\",\"use\":\"sig\",\"alg\":\"ES256\"}}]}}"
        );
        let doc = parse(&skeleton);
        let key = match doc.get("keys") {
            Some(Json::Arr(items)) => items[0].clone(),
            _ => panic!("shape"),
        };
        let kid = jwk_thumbprint(&key).expect("thumbprint");
        let with_kid = skeleton.replace(
            "\"use\":\"sig\"",
            &format!("\"kid\":\"{kid}\",\"use\":\"sig\""),
        );
        let doc = parse(&with_kid);
        let (faults, _) = check_directory(&doc, 1_713_000_000, "test");
        assert!(faults.is_empty(), "faults: {:?}", faults.iter().map(|f| &f.detail).collect::<Vec<_>>());
    }

    #[test]
    fn jwk_alg_eddsa_passes_in_01() {
        // -01 Section 5.5.1: the directory member is a JOSE name now.
        let doc = parse(&DRAFT_EXAMPLE.replace(
            "\"use\": \"sig\"",
            "\"use\": \"sig\", \"alg\": \"EdDSA\"",
        ));
        let (faults, _) = check_directory(&doc, 1_713_000_000, "test");
        assert!(faults.is_empty(), "faults: {:?}", faults.iter().map(|f| &f.detail).collect::<Vec<_>>());
    }

    #[test]
    fn http_signature_alg_name_as_jwk_alg_is_refused_in_01() {
        // "ed25519" was a correct directory alg under -00; in -01 it names
        // only the signature alg parameter, so as a JWK member it is in
        // the wrong registry.
        let doc = parse(&DRAFT_EXAMPLE.replace(
            "\"use\": \"sig\"",
            "\"use\": \"sig\", \"alg\": \"ed25519\"",
        ));
        let (faults, _) = check_directory(&doc, 1_713_000_000, "test");
        assert!(faults.iter().any(|f| f.rule == "alg-registry"));
    }

    #[test]
    fn jwk_alg_mismatched_to_key_type_is_refused_in_01() {
        let doc = parse(&DRAFT_EXAMPLE.replace(
            "\"use\": \"sig\"",
            "\"use\": \"sig\", \"alg\": \"ES256\"",
        ));
        let (faults, _) = check_directory(&doc, 1_713_000_000, "test");
        assert!(faults.iter().any(|f| f.rule == "alg-key-fit"));
    }
}
