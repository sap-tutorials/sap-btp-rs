//! Single-pass `RegexSet` secret and credential redactor.
//!
//! Ports `srv/lib/prompt-optimizer/input-guard.js` to linear-time Rust using a precompiled
//! [`regex::RegexSet`] pre-filter across all 10 redaction rules, plus optional Shannon-entropy
//! high-entropy secret token redaction and Luhn payment-card redaction.
//!
//! Line normalization strips ASCII control characters and Unicode Format (`Cf`) invisible
//! characters and folds fullwidth ASCII lookalikes before scanning, optionally preserving
//! leading indentation per line so formatted code blocks and JSON snippets remain intact.

use std::collections::HashMap;
use std::sync::LazyLock;

use regex::{Captures, Regex, RegexSet};
use serde::{Deserialize, Serialize};

/// Configuration options for [`redact_secrets`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretRedactionOptions {
    /// Preserve leading horizontal indentation (`' '` and `'\t'`) on each non-empty line
    /// while normalizing the remainder of the line (default: `true`).
    pub preserve_indentation: bool,
    /// Enable Shannon-entropy redaction of unstructured high-entropy secret tokens
    /// (`[REDACTED_HIGH_ENTROPY_SECRET]`) (default: `false`).
    pub redact_high_entropy: bool,
    /// Enable Luhn-validated payment card number redaction (`[REDACTED_PAYMENT_CARD]`)
    /// (default: `false`).
    pub redact_payment_cards: bool,
}

impl Default for SecretRedactionOptions {
    fn default() -> Self {
        Self {
            preserve_indentation: true,
            redact_high_entropy: false,
            redact_payment_cards: false,
        }
    }
}

impl SecretRedactionOptions {
    /// Set whether leading line indentation is preserved.
    #[must_use]
    pub fn with_preserve_indentation(mut self, preserve: bool) -> Self {
        self.preserve_indentation = preserve;
        self
    }

    /// Enable or disable Shannon-entropy high-entropy token redaction.
    #[must_use]
    pub fn with_redact_high_entropy(mut self, enabled: bool) -> Self {
        self.redact_high_entropy = enabled;
        self
    }

    /// Enable or disable Luhn payment-card redaction.
    #[must_use]
    pub fn with_redact_payment_cards(mut self, enabled: bool) -> Self {
        self.redact_payment_cards = enabled;
        self
    }
}

/// Summary of redactions applied by a single rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretRedactionRecord {
    /// Stable rule identifier (e.g. `"jwt_token"`, `"pem_or_ssh_key"`, `"internal_sap_host"`).
    pub id: String,
    /// Human-readable rule label.
    pub label: String,
    /// Number of matches replaced by this rule.
    pub count: u32,
}

/// Structured output returned by [`redact_secrets`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretRedactionResult {
    /// Normalized, redacted text.
    pub text: String,
    /// Per-rule redaction counts in rule application order (empty when nothing was redacted).
    pub redactions: Vec<SecretRedactionRecord>,
}

struct RedactionRuleSpec {
    id: &'static str,
    label: &'static str,
    pattern: &'static str,
    replacement: &'static str,
    uses_captures: bool,
}

const REDACTION_RULES: &[RedactionRuleSpec] = &[
    RedactionRuleSpec {
        id: "pem_or_ssh_key",
        label: "Private key / SSH key",
        pattern: r"(?is)-----BEGIN\s+[A-Z0-9 ]*PRIVATE KEY-----.*?-----END\s+[A-Z0-9 ]*PRIVATE KEY-----|(?i)-----BEGIN\s+[A-Z0-9 ]*PRIVATE KEY-----|(?i)ssh-(?:rsa|ed25519|dss)\s+[A-Za-z0-9+/]{30,}",
        replacement: "[REDACTED_PRIVATE_KEY]",
        uses_captures: false,
    },
    RedactionRuleSpec {
        id: "jwt_token",
        label: "JWT bearer token",
        pattern: r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
        replacement: "[REDACTED_JWT]",
        uses_captures: false,
    },
    RedactionRuleSpec {
        id: "platform_pat",
        label: "Personal Access Token",
        pattern: r"(?i)\bpat_[0-9a-f]{8}_[A-Za-z0-9_-]{24,}\b",
        replacement: "[REDACTED_PAT]",
        uses_captures: false,
    },
    RedactionRuleSpec {
        id: "github_token",
        label: "GitHub token",
        pattern: r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b",
        replacement: "[REDACTED_GITHUB_TOKEN]",
        uses_captures: false,
    },
    RedactionRuleSpec {
        id: "cloud_or_ai_key",
        label: "Cloud / AI API key",
        pattern: r"\b(?:AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{30,})\b",
        replacement: "[REDACTED_API_KEY]",
        uses_captures: false,
    },
    RedactionRuleSpec {
        id: "auth_header",
        label: "Authorization header secret",
        pattern: r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/-]{16,}=*",
        replacement: "${1} [REDACTED_TOKEN]",
        uses_captures: true,
    },
    RedactionRuleSpec {
        id: "credentialed_uri",
        label: "URI with embedded credentials",
        pattern: r"(?i)\b([a-z][a-z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@([^\s]+)",
        replacement: "${1}[REDACTED_CREDENTIALS]@${2}",
        uses_captures: true,
    },
    RedactionRuleSpec {
        id: "btp_service_key_json",
        label: "BTP service key secret field",
        pattern: r#"(?i)("(?:clientsecret|client_secret|verificationkey|binding_secret)"\s*:\s*)"[^"]*""#,
        replacement: r#"${1}"[REDACTED_SECRET]""#,
        uses_captures: true,
    },
    RedactionRuleSpec {
        id: "secret_assignment",
        label: "Inline password/secret assignment",
        pattern: r#"(?i)\b(password|passwd|pwd|client[_-]?secret|api[_-]?key|access[_-]?token|refresh[_-]?token|private[_-]?key|auth[_-]?token|secret[_-]?key)(\s*[:=]\s*["']?)[^\s"']{6,}(["']?)"#,
        replacement: "${1}${2}[REDACTED_SECRET]${3}",
        uses_captures: true,
    },
    RedactionRuleSpec {
        id: "internal_sap_host",
        label: "Internal SAP corporate host",
        pattern: r"(?i)\b[a-z0-9.-]+\.(?:sap\.corp|wdf\.sap\.corp|global\.corp\.sap)\b",
        replacement: "{{SAP_SYSTEM_HOST}}",
        uses_captures: false,
    },
];

static REDACTION_SET: LazyLock<RegexSet> = LazyLock::new(|| {
    RegexSet::new(REDACTION_RULES.iter().map(|r| r.pattern))
        .expect("static redaction RegexSet must compile")
});

static REDACTION_REGEXES: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    REDACTION_RULES
        .iter()
        .map(|r| Regex::new(r.pattern).expect("static redaction Regex must compile"))
        .collect()
});

static STRIP_CONTROL_AND_FORMAT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[\u{0000}-\u{0008}\u{000B}\u{000C}\u{000E}-\u{001F}\u{007F}\p{Cf}]")
        .expect("control/format strip regex must compile")
});

static KEBAB_SLUG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[a-z0-9]+(?:-[a-z0-9]+){3,}$").expect("kebab slug regex must compile")
});

static NON_WHITESPACE_TOKEN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\S+").expect("token regex must compile"));

static CARD_CANDIDATE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\d(?:[ -]?\d){12,18}").expect("payment card candidate regex must compile")
});

/// Fold fullwidth ASCII lookalikes (`U+FF01..=U+FF5E` and ideographic space `U+3000`) and
/// strip ASCII control chars (except `\t`, `\n`, `\r`) and Unicode Format (`Cf`) characters.
fn fold_and_strip_line(line: &str) -> String {
    let folded: String = line
        .chars()
        .map(|ch| match ch as u32 {
            0xFF01..=0xFF5E => char::from_u32((ch as u32) - 0xFEE0).unwrap_or(ch),
            0x3000 => ' ',
            _ => ch,
        })
        .collect();
    STRIP_CONTROL_AND_FORMAT_RE
        .replace_all(&folded, "")
        .into_owned()
}

fn normalize_lines(raw: &str, preserve_indentation: bool) -> String {
    let unified = raw.replace("\r\n", "\n").replace('\r', "\n");
    let lines: Vec<String> = unified
        .split('\n')
        .map(|line| {
            let cleaned = fold_and_strip_line(line);
            if preserve_indentation {
                let leading_bytes = cleaned
                    .bytes()
                    .take_while(|&b| b == b' ' || b == b'\t')
                    .count();
                let leading = &cleaned[..leading_bytes];
                let rest = &cleaned[leading_bytes..];
                let collapsed = rest.split_whitespace().collect::<Vec<_>>().join(" ");
                if collapsed.is_empty() {
                    String::new()
                } else {
                    let mut out = String::with_capacity(leading.len() + collapsed.len());
                    out.push_str(leading);
                    out.push_str(&collapsed);
                    out
                }
            } else {
                cleaned.split_whitespace().collect::<Vec<_>>().join(" ")
            }
        })
        .collect();
    lines.join("\n").trim().to_string()
}

fn shannon_entropy(s: &str) -> f64 {
    let mut counts: HashMap<char, usize> = HashMap::new();
    let mut len = 0usize;
    for ch in s.chars() {
        *counts.entry(ch).or_insert(0) += 1;
        len += 1;
    }
    if len == 0 {
        return 0.0;
    }
    let len_f = len as f64;
    let mut entropy = 0.0f64;
    for count in counts.into_values() {
        let p = (count as f64) / len_f;
        entropy -= p * p.log2();
    }
    entropy
}

fn is_high_entropy_secret_token(tok: &str) -> bool {
    if tok.len() < 36 {
        return false;
    }
    if tok.starts_with("[REDACTED_") && tok.ends_with(']') {
        return false;
    }
    if !tok
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'_' | b'-'))
    {
        return false;
    }
    if KEBAB_SLUG_RE.is_match(tok) {
        return false;
    }

    let has_lower = tok.bytes().any(|b| b.is_ascii_lowercase());
    let has_upper = tok.bytes().any(|b| b.is_ascii_uppercase());
    let has_digit = tok.bytes().any(|b| b.is_ascii_digit());
    let has_sym = tok
        .bytes()
        .any(|b| matches!(b, b'+' | b'/' | b'=' | b'_' | b'-'));
    let classes = usize::from(has_lower)
        + usize::from(has_upper)
        + usize::from(has_digit)
        + usize::from(has_sym);

    let is_long_hex = tok.len() >= 40
        && tok.bytes().all(|b| b.is_ascii_hexdigit())
        && has_digit
        && (has_lower || has_upper);

    (is_long_hex || classes >= 3) && shannon_entropy(tok) >= 4.0
}

fn redact_high_entropy_tokens(text: &str) -> (String, u32) {
    const LEADING_TRIM: &[char] = &['"', '\'', '`', '(', '[', '{', '<'];
    const TRAILING_TRIM: &[char] = &[
        '"', '\'', '`', ')', ']', '}', '>', '.', ',', ';', ':', '!', '?',
    ];

    let mut count = 0u32;
    let out = NON_WHITESPACE_TOKEN_RE
        .replace_all(text, |caps: &Captures<'_>| {
            let raw = caps.get(0).map_or("", |m| m.as_str());
            let trimmed_start = raw.trim_start_matches(LEADING_TRIM);
            let leading = &raw[..raw.len() - trimmed_start.len()];
            let core = trimmed_start.trim_end_matches(TRAILING_TRIM);
            let trailing = &trimmed_start[core.len()..];

            if is_high_entropy_secret_token(core) {
                count = count.saturating_add(1);
                format!("{leading}[REDACTED_HIGH_ENTROPY_SECRET]{trailing}")
            } else {
                raw.to_string()
            }
        })
        .into_owned();

    (out, count)
}

fn passes_luhn(digits: &str) -> bool {
    let mut sum = 0u32;
    let mut alt = false;
    for b in digits.bytes().rev() {
        let mut n = u32::from(b - b'0');
        if alt {
            n *= 2;
            if n > 9 {
                n -= 9;
            }
        }
        sum += n;
        alt = !alt;
    }
    sum.is_multiple_of(10)
}

fn redact_payment_cards(text: &str) -> (String, u32) {
    let mut count = 0u32;
    let out = CARD_CANDIDATE_RE
        .replace_all(text, |caps: &Captures<'_>| {
            let raw = caps.get(0).map_or("", |m| m.as_str());
            let digits: String = raw.chars().filter(char::is_ascii_digit).collect();
            if (13..=19).contains(&digits.len()) && passes_luhn(&digits) {
                count = count.saturating_add(1);
                "[REDACTED_PAYMENT_CARD]".to_string()
            } else {
                raw.to_string()
            }
        })
        .into_owned();

    (out, count)
}

/// Normalize text and redact secrets, credentials, and internal SAP corporate hosts using a
/// single-pass linear-time [`RegexSet`] pre-filter.
///
/// Mirrors `redactSecretsFromText` in `srv/lib/prompt-optimizer/input-guard.js` and adds
/// optional Shannon-entropy token redaction and Luhn payment-card redaction.
#[must_use]
pub fn redact_secrets(text: &str, opts: &SecretRedactionOptions) -> SecretRedactionResult {
    if text.is_empty() {
        return SecretRedactionResult {
            text: String::new(),
            redactions: Vec::new(),
        };
    }

    let mut current = normalize_lines(text, opts.preserve_indentation);
    if current.is_empty() {
        return SecretRedactionResult {
            text: String::new(),
            redactions: Vec::new(),
        };
    }

    let mut redactions = Vec::new();

    // Linear-time RegexSet pre-filter across all 10 rules: clean prompts pay zero
    // individual replacement passes.
    let matched_indices: Vec<usize> = REDACTION_SET.matches(&current).into_iter().collect();
    for idx in matched_indices {
        let spec = &REDACTION_RULES[idx];
        let re = &REDACTION_REGEXES[idx];
        let mut count = 0u32;
        let replaced = re
            .replace_all(&current, |caps: &Captures<'_>| {
                count = count.saturating_add(1);
                if spec.uses_captures {
                    let mut dst = String::new();
                    caps.expand(spec.replacement, &mut dst);
                    dst
                } else {
                    spec.replacement.to_string()
                }
            })
            .into_owned();

        if count > 0 {
            current = replaced;
            redactions.push(SecretRedactionRecord {
                id: spec.id.to_string(),
                label: spec.label.to_string(),
                count,
            });
        }
    }

    if opts.redact_high_entropy {
        let (replaced, count) = redact_high_entropy_tokens(&current);
        if count > 0 {
            current = replaced;
            redactions.push(SecretRedactionRecord {
                id: "high_entropy_token".to_string(),
                label: "High-entropy secret token".to_string(),
                count,
            });
        }
    }

    if opts.redact_payment_cards {
        let (replaced, count) = redact_payment_cards(&current);
        if count > 0 {
            current = replaced;
            redactions.push(SecretRedactionRecord {
                id: "payment_card".to_string(),
                label: "Payment card number".to_string(),
                count,
            });
        }
    }

    SecretRedactionResult {
        text: current,
        redactions,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn find_redaction<'a>(
        res: &'a SecretRedactionResult,
        id: &str,
    ) -> Option<&'a SecretRedactionRecord> {
        res.redactions.iter().find(|r| r.id == id)
    }

    #[test]
    fn clean_text_passes_unchanged_with_indentation_preserved() {
        let input =
            "  {\n    \"service\": \"CatalogService\",\n    \"runtime\": \"CAP Node.js\"\n  }\r\n";
        let res = redact_secrets(input, &SecretRedactionOptions::default());
        assert!(res.redactions.is_empty());
        assert_eq!(
            res.text,
            "{\n    \"service\": \"CatalogService\",\n    \"runtime\": \"CAP Node.js\"\n  }"
        );

        let no_indent = redact_secrets(
            input,
            &SecretRedactionOptions::default().with_preserve_indentation(false),
        );
        assert_eq!(
            no_indent.text,
            "{\n\"service\": \"CatalogService\",\n\"runtime\": \"CAP Node.js\"\n}"
        );
    }

    #[test]
    fn empty_and_whitespace_only_return_empty() {
        let empty = redact_secrets("", &SecretRedactionOptions::default());
        assert_eq!(empty.text, "");
        assert!(empty.redactions.is_empty());

        let ws = redact_secrets("  \r\n\t\u{200B}  ", &SecretRedactionOptions::default());
        assert_eq!(ws.text, "");
        assert!(ws.redactions.is_empty());
    }

    #[test]
    fn redacts_all_ten_input_guard_rules() {
        // 1. PEM multiline private key & SSH public key
        let pem = format!(
            "before\n-----BEGIN RSA {}-----\nMIIEpAIBAAKCAQEA\n-----END RSA {}-----\nafter",
            "PRIVATE KEY", "PRIVATE KEY"
        );
        let r1 = redact_secrets(&pem, &SecretRedactionOptions::default());
        assert_eq!(r1.text, "before\n[REDACTED_PRIVATE_KEY]\nafter");
        assert_eq!(find_redaction(&r1, "pem_or_ssh_key").unwrap().count, 1);

        let ssh = format!("key: ssh-ed25519 {}", "A".repeat(40));
        let r1_ssh = redact_secrets(&ssh, &SecretRedactionOptions::default());
        assert_eq!(r1_ssh.text, "key: [REDACTED_PRIVATE_KEY]");
        assert_eq!(find_redaction(&r1_ssh, "pem_or_ssh_key").unwrap().count, 1);

        // 2. JWT
        let jwt = format!(
            "token {}.{}.{}",
            "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9",
            "eyJzdWIiOiIxMjM0NTY3ODkwIn0",
            "signature1234567890"
        );
        let r2 = redact_secrets(&jwt, &SecretRedactionOptions::default());
        assert_eq!(r2.text, "token [REDACTED_JWT]");
        assert_eq!(find_redaction(&r2, "jwt_token").unwrap().count, 1);

        // 3. Platform PAT
        let pat = format!("use {}_{}_{}", "pat", "deadbeef", "a".repeat(28));
        let r3 = redact_secrets(&pat, &SecretRedactionOptions::default());
        assert_eq!(r3.text, "use [REDACTED_PAT]");
        assert_eq!(find_redaction(&r3, "platform_pat").unwrap().count, 1);

        // 4. GitHub token
        let gh = format!("gh {}_{}", "ghp", "1234567890abcdefghijklmnopqrstuvwx");
        let r4 = redact_secrets(&gh, &SecretRedactionOptions::default());
        assert_eq!(r4.text, "gh [REDACTED_GITHUB_TOKEN]");
        assert_eq!(find_redaction(&r4, "github_token").unwrap().count, 1);

        // 5. Cloud / AI key (AWS + OpenAI + Slack + Google)
        let cloud = format!(
            "aws={} openai={}-{}",
            format_args!("{}{}", "AKIA", "IOSFODNN7EXAMPLE"),
            "sk-proj",
            "abcdefghijklmnopqrstuvwxyz123456"
        );
        let r5 = redact_secrets(&cloud, &SecretRedactionOptions::default());
        assert_eq!(r5.text, "aws=[REDACTED_API_KEY] openai=[REDACTED_API_KEY]");
        assert_eq!(find_redaction(&r5, "cloud_or_ai_key").unwrap().count, 2);

        // 6. Authorization header
        let auth = format!("Authorization: {} {}=", "Bearer", "abcdefghijklmnop1234");
        let r6 = redact_secrets(&auth, &SecretRedactionOptions::default());
        assert_eq!(r6.text, "Authorization: Bearer [REDACTED_TOKEN]");
        assert_eq!(find_redaction(&r6, "auth_header").unwrap().count, 1);

        // 7. Credentialed URI
        let uri = "connect postgres://admin:supersecret@db.example.com:5432/app";
        let r7 = redact_secrets(uri, &SecretRedactionOptions::default());
        assert_eq!(
            r7.text,
            "connect postgres://[REDACTED_CREDENTIALS]@db.example.com:5432/app"
        );
        assert_eq!(find_redaction(&r7, "credentialed_uri").unwrap().count, 1);

        // 8. BTP service key JSON field
        let btp = r#"{"clientsecret": "my-btp-secret-value", "url": "https://api.example.com"}"#;
        let r8 = redact_secrets(btp, &SecretRedactionOptions::default());
        assert_eq!(
            r8.text,
            r#"{"clientsecret": "[REDACTED_SECRET]", "url": "https://api.example.com"}"#
        );
        assert_eq!(
            find_redaction(&r8, "btp_service_key_json").unwrap().count,
            1
        );

        // 9. Inline secret assignment
        let assign = r#"password="mySuperSecret123" api_key=abcdef123456"#;
        let r9 = redact_secrets(assign, &SecretRedactionOptions::default());
        assert_eq!(
            r9.text,
            r#"password="[REDACTED_SECRET]" api_key=[REDACTED_SECRET]"#
        );
        assert_eq!(find_redaction(&r9, "secret_assignment").unwrap().count, 2);

        // 10. Internal SAP corporate host
        let host = "deploy to ci.wdf.sap.corp and git.global.corp.sap and relay.sap.corp";
        let r10 = redact_secrets(host, &SecretRedactionOptions::default());
        assert_eq!(
            r10.text,
            "deploy to {{SAP_SYSTEM_HOST}} and {{SAP_SYSTEM_HOST}} and {{SAP_SYSTEM_HOST}}"
        );
        assert_eq!(find_redaction(&r10, "internal_sap_host").unwrap().count, 3);
    }

    #[test]
    fn defeats_invisible_unicode_and_fullwidth_evasion() {
        // Zero-width chars splitting an internal SAP host and fullwidth `＝` in secret assignment.
        let evasive =
            "host build.wdf\u{200B}.sap\u{FEFF}.corp\npassword\u{FF1D}topsecret999\u{0007}";
        let res = redact_secrets(evasive, &SecretRedactionOptions::default());
        assert_eq!(
            res.text,
            "host {{SAP_SYSTEM_HOST}}\npassword=[REDACTED_SECRET]"
        );
        assert_eq!(find_redaction(&res, "internal_sap_host").unwrap().count, 1);
        assert_eq!(find_redaction(&res, "secret_assignment").unwrap().count, 1);
    }

    #[test]
    fn optional_high_entropy_and_payment_card_redaction() {
        let input = "slug sap-cloud-application-programming-model-tutorial token (Q9mK2vX8pL4nR7wZ1bF5jT3cH6yD0sA9eU2gW4qN8xM+) card 4532-0151-1283-0366 invalid 1111-1111-1111-1111";

        // Off by default -> unchanged
        let default_res = redact_secrets(input, &SecretRedactionOptions::default());
        assert!(default_res.redactions.is_empty());
        assert_eq!(default_res.text, input);

        // Enabled -> both redacted while kebab slug and Luhn-invalid digits remain untouched
        let strict = redact_secrets(
            input,
            &SecretRedactionOptions::default()
                .with_redact_high_entropy(true)
                .with_redact_payment_cards(true),
        );
        assert_eq!(
            strict.text,
            "slug sap-cloud-application-programming-model-tutorial token ([REDACTED_HIGH_ENTROPY_SECRET]) card [REDACTED_PAYMENT_CARD] invalid 1111-1111-1111-1111"
        );
        assert_eq!(
            find_redaction(&strict, "high_entropy_token").unwrap().count,
            1
        );
        assert_eq!(find_redaction(&strict, "payment_card").unwrap().count, 1);
    }

    #[test]
    fn handles_multi_rule_overlap_unclosed_pem_and_all_json_and_cloud_variants() {
        let jwt = format!(
            "{}.{}.{}",
            "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9",
            "eyJzdWIiOiIxMjM0NTY3ODkwIn0",
            "signature1234567890"
        );
        let input = format!(
            "Authorization: Bearer {jwt}\n-----BEGIN EC PRIVATE KEY-----\nslack=xoxb-1234567890-abcdef google=AIzaSyAbCdEfGhIjKlMnOpQrStUvWxYz1234\n{{\"verificationkey\":\"vk-val\",\"binding_secret\":\"bs-val\",\"client_secret\":\"cs-val\"}}"
        );
        let res = redact_secrets(&input, &SecretRedactionOptions::default());
        assert!(res.text.contains("Authorization: Bearer [REDACTED_JWT]"));
        assert!(res.text.contains("[REDACTED_PRIVATE_KEY]"));
        assert!(res.text.contains("slack=[REDACTED_API_KEY]"));
        assert!(res.text.contains("google=[REDACTED_API_KEY]"));
        assert!(
            res.text
                .contains(r#""verificationkey":"[REDACTED_SECRET]""#)
        );
        assert!(res.text.contains(r#""binding_secret":"[REDACTED_SECRET]""#));
        assert!(res.text.contains(r#""client_secret":"[REDACTED_SECRET]""#));
        assert_eq!(find_redaction(&res, "pem_or_ssh_key").unwrap().count, 1);
        assert_eq!(find_redaction(&res, "jwt_token").unwrap().count, 1);
        assert_eq!(find_redaction(&res, "cloud_or_ai_key").unwrap().count, 2);
        assert_eq!(
            find_redaction(&res, "btp_service_key_json").unwrap().count,
            3
        );
    }
}
