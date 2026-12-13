//! Offline exports allow only their bundled script and stylesheet to run.
use std::sync::LazyLock;

use crate::hashes::Sha256;

use super::HtmlOutput;

/// Opaque filter keys must stay distinct even when labels expose controls as
/// visible markers. Percent encoding is injective, survives HTML parsing and
/// never puts evidence into markup. Labels retain their separate text escaping.
pub(super) fn html_key<O: HtmlOutput + ?Sized>(out: &mut O, value: &str) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut start = 0;
    for (index, ch) in value.char_indices() {
        if out.failed() {
            return;
        }
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | '~') {
            continue;
        }
        out.push_str(&value[start..index]);
        let mut utf8 = [0; 4];
        for byte in ch.encode_utf8(&mut utf8).bytes() {
            if out.failed() {
                return;
            }
            let encoded = [
                b'%',
                HEX[usize::from(byte >> 4)],
                HEX[usize::from(byte & 15)],
            ];
            out.push_str(std::str::from_utf8(&encoded).expect("encoded keys contain only ASCII"));
        }
        start = index + ch.len_utf8();
    }
    if !out.failed() {
        out.push_str(&value[start..]);
    }
}

pub(super) struct HtmlAssets {
    pub style: String,
    pub script: String,
    pub policy: String,
}

pub(super) fn html_assets() -> &'static HtmlAssets {
    // This fixed-size cache is independent of report data and corpus size.
    static ASSETS: LazyLock<HtmlAssets> = LazyLock::new(|| {
        let style = normalize_lines(&[
            super::HTML_STYLE,
            ".format-summary{display:flex;flex-wrap:wrap;gap:8px;margin:14px 0}.format-badge{display:inline-block;border:1px solid #35516f;border-radius:999px;padding:3px 9px;color:#9ddcff;font-size:10px;font-weight:800;letter-spacing:.04em}",
            include_str!("dashboard.css"),
            ".severity-strip{display:flex;flex-wrap:wrap;gap:10px;margin:4px 0 12px}.severity-item{display:flex;align-items:center;gap:10px;border:1px solid currentColor;border-radius:10px;padding:8px 12px}.severity-item strong{font-size:17px}.breakdown-table{margin-top:12px}.intel-table{margin-top:12px}.intel-table td{overflow-wrap:anywhere}.ioc-value{font-family:ui-monospace,monospace;color:#9ddcff}",
        ]);
        let script = normalize_lines(&[
            include_str!("interaction.js"),
            "\n",
            include_str!("dashboard.js"),
        ]);
        let policy = format!(
            "default-src 'none'; script-src 'sha256-{}'; style-src 'sha256-{}'; script-src-attr 'none'; style-src-attr 'none'; base-uri 'none'; form-action 'none'; object-src 'none'",
            sha256_base64(&script),
            sha256_base64(&style),
        );
        HtmlAssets {
            style,
            script,
            policy,
        }
    });
    &ASSETS
}

fn normalize_lines(parts: &[&str]) -> String {
    let mut text = String::with_capacity(parts.iter().map(|part| part.len()).sum());
    let mut after_cr = false;
    for ch in parts.iter().flat_map(|part| part.chars()) {
        // CSP hashes the HTML parser's text, where both CR and CRLF become LF.
        // Normalize even across part boundaries so checkout line endings cannot
        // silently disable filtering or styling in an exported report.
        if ch != '\n' || !after_cr {
            text.push(if ch == '\r' { '\n' } else { ch });
        }
        after_cr = ch == '\r';
    }
    text
}

pub(super) fn sha256_base64(text: &str) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut hash = Sha256::new();
    hash.update(text.as_bytes());
    let digest = hash.finalize();
    let mut encoded = String::with_capacity(44);
    for chunk in digest.chunks(3) {
        let a = chunk[0];
        let b = chunk.get(1).copied().unwrap_or(0);
        let c = chunk.get(2).copied().unwrap_or(0);
        encoded.push(char::from(ALPHABET[usize::from(a >> 2)]));
        encoded.push(char::from(ALPHABET[usize::from((a & 3) << 4 | b >> 4)]));
        encoded.push(if chunk.len() > 1 {
            char::from(ALPHABET[usize::from((b & 15) << 2 | c >> 6)])
        } else {
            '='
        });
        encoded.push(if chunk.len() > 2 {
            char::from(ALPHABET[usize::from(c & 63)])
        } else {
            '='
        });
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opaque_keys_preserve_unicode_controls_delimiters_and_percent_sequences() {
        let values = [
            ("engine-one.~", "engine-one.~"),
            ("engine\r\nname", "engine%0D%0Aname"),
            ("engine\nname", "engine%0Aname"),
            ("<>&\"'", "%3C%3E%26%22%27"),
            ("%0D", "%250D"),
            ("\0\t", "%00%09"),
            ("\u{202e}", "%E2%80%AE"),
            ("é界😀", "%C3%A9%E7%95%8C%F0%9F%98%80"),
        ];
        let mut distinct = std::collections::BTreeSet::new();
        for (text, expected) in values {
            let mut encoded = String::new();
            html_key(&mut encoded, text);
            assert_eq!(encoded, expected);
            assert!(distinct.insert(encoded));
        }
    }

    #[test]
    fn opaque_keys_stop_immediately_when_the_sink_fails() {
        struct StopAfter {
            calls: usize,
            stop: usize,
        }
        impl HtmlOutput for StopAfter {
            fn push_str(&mut self, _: &str) {
                self.calls += 1;
            }
            fn push(&mut self, _: char) {
                self.calls += 1;
            }
            fn failed(&self) -> bool {
                self.calls >= self.stop
            }
        }
        let text = "plain-é\u{202e}\0%<>".repeat(16_384);
        for stop in 0..12 {
            let mut output = StopAfter { calls: 0, stop };
            html_key(&mut output, &text);
            assert_eq!(output.calls, stop);
        }
    }

    #[test]
    fn policy_hashes_match_standard_sha256_base64_vectors() {
        assert_eq!(
            sha256_base64(""),
            "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="
        );
        assert_eq!(
            sha256_base64("abc"),
            "ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0="
        );
    }

    #[test]
    fn asset_line_endings_follow_html_parsing_across_part_boundaries() {
        assert_eq!(
            normalize_lines(&["a\r", "\nb\rc\r\rd\n", "\r", "\n", "\nend"]),
            "a\nb\nc\n\nd\n\n\nend"
        );
        let assets = html_assets();
        assert!(!assets.style.contains('\r'));
        assert!(!assets.script.contains('\r'));
    }

    #[test]
    fn offline_policy_precedes_content_and_authorizes_only_static_assets() {
        let report = crate::Scanner::new(crate::ScanConfig {
            threads: 1,
            ..Default::default()
        })
        .unwrap()
        .scan_bytes("<script>untrusted</script>.txt", b"ordinary text")
        .unwrap();
        let html = super::super::render_html(&report);
        let assets = html_assets();
        assert_eq!(html.matches("<script>").count(), 1);
        assert_eq!(html.matches("<style>").count(), 1);
        assert!(html.contains(&format!("<style>{}</style>", assets.style)));
        assert!(html.contains(&format!("<script>{}</script>", assets.script)));
        assert!(html.find("Content-Security-Policy").unwrap() < html.find("<style>").unwrap());
        assert!(html.contains(&format!("content=\"{}\"", assets.policy)));
        assert!(assets.policy.contains("default-src 'none'"));
        assert!(!assets.policy.contains("unsafe-inline"));
        assert!(!assets.policy.contains("unsafe-eval"));
        assert!(!assets.policy.contains("untrusted"));
        assert!(html.contains("&lt;script&gt;untrusted&lt;/script&gt;"));
    }
}
