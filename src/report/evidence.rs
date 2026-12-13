//! Report detail uses one shared budget, even when many URLs share a finding.
use super::{HtmlOutput, html_text, html_text_limited};
use crate::engine::Finding;

pub(super) struct EvidenceBudget {
    rows: usize,
    chars: usize,
    pub truncated: bool,
}

impl Default for EvidenceBudget {
    fn default() -> Self {
        Self {
            rows: 512,
            chars: 128 * 1024,
            truncated: false,
        }
    }
}

impl EvidenceBudget {
    pub fn details<'a, O: HtmlOutput + ?Sized>(
        &mut self,
        out: &mut O,
        findings: impl IntoIterator<Item = &'a Finding>,
    ) {
        let mut opened = false;
        for finding in findings {
            if self.rows == 0 || self.chars == 0 {
                self.truncated = true;
                break;
            }
            if !opened {
                out.push_str(
                    "<details class=\"signal-evidence\"><summary>Finding evidence</summary><ul>",
                );
                opened = true;
            }
            self.rows -= 1;
            out.push_str("<li><code>");
            self.text(out, &finding.rule_id, 128);
            out.push_str("</code>");
            if let Some(offset) = finding.offset {
                html_text(out, &format!(" @ 0x{offset:x}"));
            }
            out.push_str("<p>");
            self.text(out, &finding.explanation, 1024);
            out.push_str("</p></li>");
        }
        if opened {
            out.push_str("</ul></details>");
        }
    }

    fn text<O: HtmlOutput + ?Sized>(&mut self, out: &mut O, text: &str, per_value: usize) {
        let limit = self.chars.min(per_value);
        // Stop counting once the available display budget has been reached.
        let used = text.chars().take(limit).count();
        if html_text_limited(out, text, limit) {
            self.truncated = true;
        }
        self.chars -= used;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn character_budget_handles_unicode_escaping_and_long_explanations() {
        let finding = Finding {
            engine: "test".into(),
            rule_id: "<&>".into(),
            offset: None,
            explanation: "界".repeat(2000),
        };
        let mut budget = EvidenceBudget {
            rows: 2,
            chars: 10,
            truncated: false,
        };
        let mut out = String::new();
        budget.details(&mut out, [&finding, &finding]);
        assert!(out.contains("&lt;&amp;&gt;"));
        assert_eq!(out.matches('界').count(), 7);
        assert_eq!(out.matches("<li>").count(), 1);
        assert_eq!(budget.chars, 0);
        assert!(budget.truncated);
        let mut budget = EvidenceBudget::default();
        out.clear();
        budget.details(&mut out, [&finding]);
        assert_eq!(out.matches('界').count(), 1024);
        assert!(budget.truncated);
    }
}
