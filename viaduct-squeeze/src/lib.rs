//! viaduct-squeeze: server-side HTML weight reduction for metered links.
//!
//! Positioning (decision D15): every byte a user browses crosses their home
//! link, no matter what tunnels or relays exist upstream. The only way to
//! reduce that link's consumption is to shrink the bytes BEFORE they cross
//! it - i.e. run this code on the far side of the metered hop (a campus
//! machine, or free cloud compute such as a Cloudflare Worker).
//!
//! This crate is dependency-free (std only) so the same transform compiles
//! for native targets and wasm32-unknown-unknown.

/// Ad/tracker network fragments. Request-level filter for the proxy/worker
/// glue: matching hosts are refused before any bytes are fetched.
const BLOCKED_HOST_FRAGMENTS: &[&str] = &[
    "doubleclick.net",
    "googlesyndication.com",
    "google-analytics.com",
    "googletagmanager.com",
    "googleadservices.com",
    "2mdn.net",
    "facebook.net",
    "connect.facebook",
    "hotjar.com",
    "scorecardresearch.com",
    "quantserve.com",
    "quantcount.com",
    "taboola.com",
    "outbrain.com",
    "criteo.com",
    "adnxs.com",
    "amazon-adsystem.com",
    "pubmatic.com",
    "rubiconproject.com",
    "smartadserver.com",
    "moatads.com",
    "zedo.com",
    "adform.net",
    "openx.net",
];

/// True when the URL points at a known ad/tracker network.
pub fn is_blocked(url: &str) -> bool {
    let u = url.to_ascii_lowercase();
    BLOCKED_HOST_FRAGMENTS.iter().any(|d| u.contains(d))
}

/// Byte size of an element-open tag "<tag" match, case-insensitive.
fn matches_ci(bytes: &[u8], at: usize, pat: &[u8]) -> bool {
    if at + pat.len() > bytes.len() {
        return false;
    }
    bytes[at..at + pat.len()]
        .iter()
        .zip(pat.iter())
        .all(|(a, b)| a.to_ascii_lowercase() == *b)
}

fn skip_element(html: &[u8], mut i: usize, tag: &[u8]) -> usize {
    // i points just past "<tag". Skip attributes to the end of the open tag,
    // then (for non-void elements) skip everything until "</tag".
    while i < html.len() && html[i] != b'>' {
        i += 1;
    }
    if i < html.len() {
        i += 1; // past '>'
    }
    let mut close = Vec::with_capacity(tag.len() + 2);
    close.extend_from_slice(b"</");
    close.extend_from_slice(tag);
    while i < html.len() {
        if html[i] == b'<' && matches_ci(html, i, &close) {
            while i < html.len() && html[i] != b'>' {
                i += 1;
            }
            if i < html.len() {
                i += 1;
            }
            return i;
        }
        i += 1;
    }
    html.len()
}

/// Remove one whole element (open tag through close tag) starting at `at`,
/// where the tag name begins at `at + 1`.
fn drop_element(html: &[u8], at: usize, tag: &[u8]) -> usize {
    skip_element(html, at + 1 + tag.len(), tag)
}

/// Squeeze an HTML document: drop <script>, <iframe>, and speculative-load
/// <link> hints; keep everything else byte-for-byte.
///
/// This is deliberately conservative: it never rewrites document structure,
/// never touches <img>/<css>/text, and fails open (unparseable input returns
/// the input unchanged). Typical savings on modern pages come from scripts,
/// which are commonly 30-60% of transferred bytes.
pub fn squeeze(html: &str) -> String {
    let b = html.as_bytes();
    let mut out = String::with_capacity(html.len() / 2 + 64);
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'<' {
            if matches_ci(b, i, b"<script") {
                i = drop_element(b, i, b"script");
                continue;
            }
            if matches_ci(b, i, b"<iframe") {
                i = drop_element(b, i, b"iframe");
                continue;
            }
            if matches_ci(b, i, b"<link") {
                // drop only speculative-loading variants; keep stylesheets
                let mut attrs_end = i + 5;
                while attrs_end < b.len() && b[attrs_end] != b'>' {
                    attrs_end += 1;
                }
                let attrs = &html[i..attrs_end.min(b.len())].to_ascii_lowercase();
                let speculative = ["rel=\"preload", "rel=\"prefetch", "rel=\"preconnect",
                    "rel=\"dns-prefetch", "rel=preload", "rel=prefetch",
                    "rel=preconnect", "rel=dns-prefetch"]
                    .iter()
                    .any(|p| attrs.contains(p));
                if speculative {
                    i = attrs_end.min(b.len());
                    if i < b.len() {
                        i += 1;
                    }
                    continue;
                }
                // plain <link rel=stylesheet ...>: emit as-is
                let end = attrs_end.min(b.len());
                out.push_str(&html[i..end]);
                i = end;
                continue;
            }
        }
        // default: copy one UTF-8 scalar
        let ch_len = utf8_len(b[i]);
        let end = (i + ch_len).min(b.len());
        match std::str::from_utf8(&b[i..end]) {
            Ok(s) => out.push_str(s),
            Err(_) => out.push(b[i] as char),
        }
        i = end;
    }
    out
}

fn utf8_len(first: u8) -> usize {
    if first < 0x80 {
        1
    } else if first >> 5 == 0b110 {
        2
    } else if first >> 4 == 0b1110 {
        3
    } else if first >> 3 == 0b11110 {
        4
    } else {
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_scripts_and_iframes_keeps_text() {
        let src = "<html><head><script>alert(1)</script><link rel=\"preload\" href=\"x.js\"></head>\
                   <body><p>hello world</p><iframe src=\"https://ads.example\"></iframe>\
                   <link rel=\"stylesheet\" href=\"s.css\"><p>bye</p></body></html>";
        let out = squeeze(src);
        assert!(!out.contains("script"), "script tag survived: {out}");
        assert!(!out.contains("alert(1)"));
        assert!(!out.contains("iframe"));
        assert!(!out.contains("preload"));
        assert!(out.contains("<p>hello world</p>"));
        assert!(out.contains("<p>bye</p>"));
        assert!(out.contains("stylesheet"), "stylesheet link must survive: {out}");
    }

    #[test]
    fn case_insensitive_and_multiline() {
        let src = "<SCRIPT\ntype=\"text/javascript\">\nvar a=1;\n</SCRIPT ><p>ok</p>";
        let out = squeeze(src);
        assert!(!out.to_ascii_lowercase().contains("var a=1"));
        assert!(out.contains("<p>ok</p>"));
    }

    #[test]
    fn fails_open_on_truncated_input() {
        let src = "<html><body><script>never";
        let out = squeeze(src);
        assert!(!out.contains("never"), "unterminated script must be dropped to EOF");
    }

    #[test]
    fn utf8_survives() {
        let src = "<p>habari ya asubuhi — vikundi vya wanafunzi</p><script>x</script>";
        let out = squeeze(src);
        assert!(out.contains("habari ya asubuhi — vikundi vya wanafunzi"));
        assert!(!out.contains("<script"));
    }

    #[test]
    fn blocked_hosts() {
        assert!(is_blocked("https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js"));
        assert!(is_blocked("https://www.google-analytics.com/analytics.js"));
        assert!(!is_blocked("https://example.edu/library"));
        assert!(!is_blocked("https://example.com/page?not_an_ad=1"));
    }
}

// ---------------------------------------------------------------------------
// wasm32 C ABI — callable from a Cloudflare Worker (or any WASM host) with no
// third-party crates (no wasm-bindgen). Protocol:
//
//   1. `vs_alloc(len)` -> ptr           host allocates an input buffer
//   2. host copies the payload into linear memory at ptr
//   3. `vs_squeeze(ptr, len)` -> i64    result packed as (ptr << 32) | len;
//                                       (0, 0) means the input was not
//                                       valid UTF-8 (fail open: serve raw)
//   4. `vs_is_blocked(url_ptr, len)` -> 1|0
//   5. `vs_dealloc(ptr, len)`           free inputs and results
// ---------------------------------------------------------------------------
#[cfg(target_arch = "wasm32")]
mod abi {
    use super::{is_blocked, squeeze};

    /// Allocate `len` bytes in linear memory; returns the pointer.
    #[no_mangle]
    pub extern "C" fn vs_alloc(len: usize) -> *mut u8 {
        if len == 0 {
            return 1usize as *mut u8; // non-null sentinel for empty buffers
        }
        let mut buf: Vec<u8> = Vec::with_capacity(len);
        let ptr = buf.as_mut_ptr();
        std::mem::forget(buf); // ownership passes to the host
        ptr
    }

    /// Free a buffer handed out by `vs_alloc` or returned by `vs_squeeze`.
    /// ABI contract: (ptr, len) must come from this module, untouched.
    #[no_mangle]
    pub extern "C" fn vs_dealloc(ptr: *mut u8, len: usize) {
        if (ptr as usize) <= 1 {
            return; // the empty-buffer sentinel is not owned memory
        }
        unsafe {
            drop(Vec::from_raw_parts(ptr, len, len));
        }
    }

    /// Squeeze UTF-8 HTML; returns (ptr << 32) | len packed into one i64.
    #[no_mangle]
    pub extern "C" fn vs_squeeze(ptr: *const u8, len: usize) -> i64 {
        let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
        let text = match std::str::from_utf8(bytes) {
            Ok(t) => t,
            Err(_) => return 0, // fail open: host serves the raw body
        };
        let out: Vec<u8> = squeeze(text).into_bytes();
        let mut boxed = out.into_boxed_slice();
        let (p, n) = (boxed.as_ptr() as u64, boxed.len() as u64);
        std::mem::forget(boxed); // ownership passes to the host
        ((p << 32) | n) as i64
    }

    /// Blocklist check on a URL or hostname; 1 = block, 0 = allow.
    #[no_mangle]
    pub extern "C" fn vs_is_blocked(ptr: *const u8, len: usize) -> i32 {
        let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
        match std::str::from_utf8(bytes) {
            Ok(url) => is_blocked(url) as i32,
            Err(_) => 0,
        }
    }
}
