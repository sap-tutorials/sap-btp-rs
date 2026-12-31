//! Pure-Rust HTML5 sanitizer and plain-text stripper backed by [`ammonia`] (`html5ever`).
//!
//! Provides two security primitives matching `tutorials-ims`:
//!
//! 1. [`sanitize_tutorial_html`]: Allowlist-based HTML5 sanitizer matching
//!    `scripts/parsers/sanitize-html.ts` — preserves semantic tags, `video`/`source`/`track`,
//!    `data-*`/`aria-*` attributes, HTTPS `<iframe>` embeds restricted to allowlisted video
//!    hostnames, optional raster `data:image/(png|jpeg|gif|webp)` URLs on `<img>`, Hugo
//!    shortcodes (`{{< ... >}}` / `{{% ... %}}`), inline code spans, markdown autolinks, and
//!    author placeholder pseudo-tags (`<your_system_id>`), while blocking `<script>`/`<style>`/
//!    `<svg>`/`<math>`, SVG data URLs, protocol-relative URLs, and `javascript:`/`vbscript:`.
//! 2. [`strip_html_to_text`]: HTML5-parser-backed plain-text stripper replacing the regex-based
//!    `sanitizeComment` in `srv/developer-service.js` — drops `<script>`/`<style>`/`<iframe>`/
//!    `<object>`/`<embed>`/`<svg>`/`<math>` content and all HTML tags, strips ASCII control
//!    characters, and encodes residual angle brackets.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use ammonia::{Builder, UrlRelative};
use regex::Regex;
use serde::{Deserialize, Serialize};
use url::Url;

/// Standard semantic / structural HTML tags permitted in tutorial content.
const SEMANTIC_TAGS: &[&str] = &[
    "a",
    "abbr",
    "b",
    "blockquote",
    "br",
    "code",
    "dd",
    "del",
    "details",
    "div",
    "dl",
    "dt",
    "em",
    "figcaption",
    "figure",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "hr",
    "i",
    "img",
    "ins",
    "kbd",
    "li",
    "mark",
    "ol",
    "p",
    "pre",
    "q",
    "s",
    "samp",
    "small",
    "span",
    "strong",
    "sub",
    "summary",
    "sup",
    "table",
    "tbody",
    "td",
    "tfoot",
    "th",
    "thead",
    "tr",
    "u",
    "ul",
    "var",
];

/// Media/embed tags additionally permitted in tutorial content.
const EXTRA_ALLOWED_TAGS: &[&str] = &["iframe", "video", "source", "track"];

/// Known HTML tags (both allowlisted and dangerous) that must NOT be treated as author
/// placeholder pseudo-tags.
const KNOWN_HTML_TAGS: &[&str] = &[
    // Semantic
    "a",
    "abbr",
    "b",
    "blockquote",
    "br",
    "code",
    "dd",
    "del",
    "details",
    "div",
    "dl",
    "dt",
    "em",
    "figcaption",
    "figure",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "hr",
    "i",
    "img",
    "ins",
    "kbd",
    "li",
    "mark",
    "ol",
    "p",
    "pre",
    "q",
    "s",
    "samp",
    "small",
    "span",
    "strong",
    "sub",
    "summary",
    "sup",
    "table",
    "tbody",
    "td",
    "tfoot",
    "th",
    "thead",
    "tr",
    "u",
    "ul",
    "var",
    // Dangerous / non-allowlisted HTML elements that must be stripped rather than escaped
    "script",
    "iframe",
    "object",
    "embed",
    "applet",
    "form",
    "input",
    "textarea",
    "button",
    "select",
    "link",
    "meta",
    "base",
    "svg",
    "math",
    "foreignobject",
    "animate",
    "animatetransform",
    "set",
    "style",
    "video",
    "audio",
    "picture",
    "source",
    "track",
    "frame",
    "frameset",
    "noframes",
    "portal",
    "noscript",
    "option",
];

/// Default allowlisted HTTPS video hostnames for tutorial `<iframe>` embeds
/// (matching `ALLOWED_IFRAME_HOSTNAMES` in `scripts/parsers/sanitize-html.ts`).
#[must_use]
pub fn default_allowed_iframe_hostnames() -> Vec<String> {
    [
        "www.youtube.com",
        "youtube.com",
        "youtu.be",
        "microlearning.opensap.com",
        "sapvideo.cfapps.eu10-004.hana.ondemand.com",
        "player.vimeo.com",
        "vimeo.com",
    ]
    .into_iter()
    .map(ToOwned::to_owned)
    .collect()
}

/// Options for [`sanitize_tutorial_html`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizeHtmlOptions {
    /// Permit `data:` URLs on `<img src>` exclusively for raster image MIME types
    /// (`image/png`, `image/jpeg`, `image/gif`, `image/webp`). SVG data URLs remain blocked.
    /// Default: `false`.
    pub allow_data_urls: bool,
    /// Optional override for allowlisted HTTPS hostnames on `<iframe src>`.
    /// Defaults to [`default_allowed_iframe_hostnames`].
    pub allowed_iframe_hostnames: Option<Vec<String>>,
    /// When `true`, rewrites allowlisted `<iframe src="https://...">` to
    /// `data-src="https://..."` and appends `lazy-embed` to `class` (matching
    /// `scripts/parsers/sanitize-html.ts`). Default: `false`.
    pub lazy_embed_iframes: bool,
}

static KNOWN_HTML_TAG_SET: LazyLock<HashSet<&'static str>> =
    LazyLock::new(|| KNOWN_HTML_TAGS.iter().copied().collect());
static SHORTCODE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\{\{<[^<>]*>\}\}|\{\{%[^<>]*%\}\}").expect("valid regex"));
static AUTOLINK_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"<([a-zA-Z][a-zA-Z0-9+.-]*:[^\s<>]+)>").expect("valid regex"));
static PSEUDO_TAG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"</?([a-zA-Z][a-zA-Z0-9_:.-]*)(?:\s[^>]*)?>").expect("valid regex")
});
static DATA_URL_MIME_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^data:([a-z0-9+.\-]+/[a-z0-9+.\-]+)(?:;[^,]*)?,").expect("valid regex")
});
static IFRAME_ELEM_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<iframe(\b[^>]*)>.*?</iframe>").expect("valid regex"));
static SRC_ATTR_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)\bsrc="([^"]*)""#).expect("valid regex"));
static CLASS_ATTR_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)\bclass="([^"]*)""#).expect("valid regex"));

fn is_allowed_raster_data_url(val: &str) -> bool {
    let trimmed = val.trim();
    let Some(caps) = DATA_URL_MIME_RE.captures(trimmed) else {
        return false;
    };
    let mime = caps[1].to_ascii_lowercase();
    matches!(
        mime.as_str(),
        "image/png" | "image/jpeg" | "image/gif" | "image/webp"
    )
}

fn is_allowed_iframe_src(val: &str, allowed_hosts: &HashSet<String>) -> bool {
    let trimmed = val.trim();
    let Ok(parsed) = Url::parse(trimmed) else {
        return false;
    };
    if parsed.scheme() != "https" {
        return false;
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return false;
    }
    let Some(host) = parsed.host_str() else {
        return false;
    };
    allowed_hosts.contains(&host.to_ascii_lowercase())
}

fn unique_sentinel_prefix(input: &str) -> String {
    let mut counter = 0usize;
    loop {
        let candidate = format!("__SAP_SAN_{counter}_");
        if !input.contains(&candidate) {
            return candidate;
        }
        counter += 1;
    }
}

/// Find quoted HTML tag spans so backticks inside HTML attributes aren't treated as Markdown
/// inline code spans.
fn html_tag_ranges(content: &str) -> Vec<(usize, usize)> {
    let bytes = content.as_bytes();
    let mut ranges = Vec::new();
    let mut start: Option<usize> = None;
    let mut quote: Option<u8> = None;

    for (i, &b) in bytes.iter().enumerate() {
        if start.is_none() {
            if b == b'<' {
                let next1 = bytes.get(i + 1).copied();
                let next2 = bytes.get(i + 2).copied();
                let starts_tag = match next1 {
                    Some(c) if c.is_ascii_alphabetic() => true,
                    Some(b'/') => next2.is_some_and(|c| c.is_ascii_alphabetic()),
                    _ => false,
                };
                if starts_tag {
                    start = Some(i);
                }
            }
        } else if let Some(q) = quote {
            if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b'>' {
            ranges.push((start.unwrap(), i + 1));
            start = None;
        }
    }
    if let Some(s) = start {
        ranges.push((s, bytes.len()));
    }
    ranges
}

/// Linear-time CommonMark inline code-span stasher (exact matching backtick run length)
/// skipping ranges inside HTML tag attributes.
fn stash_code_spans(
    input: &str,
    token: &str,
    tag_ranges: &[(usize, usize)],
) -> (String, Vec<String>) {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut stashed = Vec::new();
    let mut i = 0;
    let mut tag_idx = 0;

    while i < bytes.len() {
        if bytes[i] == b'`' {
            while tag_idx < tag_ranges.len() && tag_ranges[tag_idx].1 <= i {
                tag_idx += 1;
            }
            let in_tag = tag_idx < tag_ranges.len() && tag_ranges[tag_idx].0 <= i;

            let open_start = i;
            while i < bytes.len() && bytes[i] == b'`' {
                i += 1;
            }
            let fence_len = i - open_start;

            if !in_tag {
                // Scan forward for a closing backtick run of exact length `fence_len`.
                let mut j = i;
                let mut found_end = None;
                while j < bytes.len() {
                    if bytes[j] == b'`' {
                        let close_start = j;
                        while j < bytes.len() && bytes[j] == b'`' {
                            j += 1;
                        }
                        if j - close_start == fence_len && close_start > i {
                            found_end = Some(j);
                            break;
                        }
                    } else {
                        j += 1;
                    }
                }
                if let Some(end) = found_end {
                    let idx = stashed.len();
                    stashed.push(input[open_start..end].to_string());
                    out.push(' ');
                    out.push_str(token);
                    out.push_str(&idx.to_string());
                    out.push(' ');
                    i = end;
                    continue;
                }
            }
            out.push_str(&input[open_start..i]);
            continue;
        }

        // Advance one UTF-8 char.
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    (out, stashed)
}

fn escape_pseudo_tags(input: &str, lt_sentinel: &str, gt_sentinel: &str) -> String {
    PSEUDO_TAG_RE
        .replace_all(input, |caps: &regex::Captures<'_>| {
            let full = &caps[0];
            let name = caps[1].to_ascii_lowercase();
            if KNOWN_HTML_TAG_SET.contains(name.as_str()) {
                full.to_string()
            } else {
                full.replace('<', lt_sentinel).replace('>', gt_sentinel)
            }
        })
        .into_owned()
}

fn postprocess_iframes(html: &str, lazy_embed: bool) -> String {
    IFRAME_ELEM_RE
        .replace_all(html, |caps: &regex::Captures<'_>| {
            let attrs = &caps[1];
            let Some(src_caps) = SRC_ATTR_RE.captures(attrs) else {
                // Disallowed or missing src -> drop the entire iframe shell.
                return String::new();
            };
            if !lazy_embed {
                return caps[0].to_string();
            }
            let validated_src = &src_caps[1];
            let without_src = SRC_ATTR_RE.replace(attrs, "");
            let updated_attrs = if CLASS_ATTR_RE.is_match(&without_src) {
                CLASS_ATTR_RE
                    .replace(&without_src, |c: &regex::Captures<'_>| {
                        format!(r#"class="{} lazy-embed""#, &c[1])
                    })
                    .into_owned()
            } else {
                format!(r#"{without_src} class="lazy-embed""#)
            };
            format!(r#"<iframe{updated_attrs} data-src="{validated_src}"></iframe>"#)
        })
        .into_owned()
}

/// Sanitize tutorial HTML/Markdown fragment using an HTML5 allowlist parser ([`ammonia`]).
///
/// - Allows semantic tags plus `video`/`source`/`track` and HTTPS `<iframe>` from
///   `allowed_iframe_hostnames`.
/// - Allows `class`, `id`, `title`, `lang`, `dir`, `data-*`, `aria-*`, and per-tag safe attrs.
/// - Blocks `<script>`, `<style>`, `<textarea>`, `<svg>`, `<math>` (dropping inner content),
///   `javascript:`/`vbscript:`, protocol-relative URLs, and SVG `data:` URLs.
/// - Optionally permits raster `data:image/(png|jpeg|gif|webp)` URLs on `<img src>` when
///   `opts.allow_data_urls` is `true`.
/// - Preserves Hugo shortcodes (`{{< ... >}}` / `{{% ... %}}`), inline code spans, markdown
///   autolinks (`<https://...>`), and author placeholder pseudo-tags (`<your_id>`).
#[must_use]
pub fn sanitize_tutorial_html(html: &str, opts: &SanitizeHtmlOptions) -> String {
    if !html.contains('<') {
        return html.to_string();
    }

    let prefix = unique_sentinel_prefix(html);
    let code_token = format!("{prefix}CODESPAN");
    let shortcode_token = format!("{prefix}SHORTCODE");
    let autolink_token = format!("{prefix}AUTOLINK");
    let pseudo_lt = format!("{prefix}LT");
    let pseudo_gt = format!("{prefix}GT");

    // 1. Stash inline code spans (outside HTML tag attributes).
    let tag_ranges = html_tag_ranges(html);
    let (working, code_spans) = stash_code_spans(html, &code_token, &tag_ranges);

    // 2. Stash Hugo shortcodes (`{{< ... >}}` and `{{% ... %}}`).
    let mut shortcodes: Vec<String> = Vec::new();
    let working = SHORTCODE_RE
        .replace_all(&working, |caps: &regex::Captures<'_>| {
            let idx = shortcodes.len();
            shortcodes.push(caps[0].to_string());
            format!(" {shortcode_token}{idx} ")
        })
        .into_owned();

    // 3. Stash markdown autolinks (`<https://...>`, `<mailto:...>`).
    let mut autolinks: Vec<String> = Vec::new();
    let stashed = AUTOLINK_RE
        .replace_all(&working, |caps: &regex::Captures<'_>| {
            let idx = autolinks.len();
            autolinks.push(caps[1].to_string());
            format!(" {autolink_token}{idx} ")
        })
        .into_owned();

    // If no tag-like `<letter` or `</letter` remains after stashing, return original verbatim.
    let has_tag_like = {
        let bytes = stashed.as_bytes();
        bytes.windows(2).enumerate().any(|(i, w)| {
            w[0] == b'<'
                && (w[1].is_ascii_alphabetic()
                    || (w[1] == b'/' && bytes.get(i + 2).is_some_and(u8::is_ascii_alphabetic)))
        })
    };
    if !has_tag_like {
        return html.to_string();
    }

    // 4. Escape unknown author pseudo-tags with sentinels.
    let prepared = escape_pseudo_tags(&stashed, &pseudo_lt, &pseudo_gt);

    // 5. Build and run ammonia HTML5 sanitizer.
    let allowed_hosts: HashSet<String> = opts
        .allowed_iframe_hostnames
        .as_ref()
        .cloned()
        .unwrap_or_else(default_allowed_iframe_hostnames)
        .into_iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .filter(|h| !h.is_empty())
        .collect();
    let allow_data_urls = opts.allow_data_urls;

    let tags: HashSet<&str> = SEMANTIC_TAGS
        .iter()
        .chain(EXTRA_ALLOWED_TAGS.iter())
        .copied()
        .collect();

    let clean_content: HashSet<&str> = ["script", "style", "textarea", "svg", "math"]
        .into_iter()
        .collect();

    let generic_attrs: HashSet<&str> = ["class", "id", "title", "lang", "dir"]
        .into_iter()
        .collect();

    let generic_prefixes: HashSet<&str> = ["data-", "aria-"].into_iter().collect();

    let mut tag_attrs: HashMap<&str, HashSet<&str>> = HashMap::new();
    tag_attrs.insert("a", ["href", "name", "target", "rel"].into_iter().collect());
    tag_attrs.insert(
        "img",
        ["src", "alt", "width", "height", "loading"]
            .into_iter()
            .collect(),
    );
    tag_attrs.insert("th", ["colspan", "rowspan", "scope"].into_iter().collect());
    tag_attrs.insert("td", ["colspan", "rowspan"].into_iter().collect());
    tag_attrs.insert("details", ["open"].into_iter().collect());
    tag_attrs.insert("ol", ["start", "reversed", "type"].into_iter().collect());
    tag_attrs.insert("table", ["summary"].into_iter().collect());
    tag_attrs.insert(
        "iframe",
        [
            "src",
            "width",
            "height",
            "frameborder",
            "allow",
            "allowfullscreen",
            "loading",
            "referrerpolicy",
        ]
        .into_iter()
        .collect(),
    );
    tag_attrs.insert(
        "video",
        [
            "controls",
            "width",
            "height",
            "poster",
            "preload",
            "loop",
            "muted",
            "playsinline",
            "src",
        ]
        .into_iter()
        .collect(),
    );
    tag_attrs.insert("source", ["src", "type"].into_iter().collect());
    tag_attrs.insert(
        "track",
        ["kind", "src", "srclang", "label", "default"]
            .into_iter()
            .collect(),
    );

    let mut schemes: HashSet<&str> = ["http", "https", "mailto"].into_iter().collect();
    if allow_data_urls {
        schemes.insert("data");
    }

    let mut builder = Builder::empty();
    builder
        .tags(tags)
        .clean_content_tags(clean_content)
        .generic_attributes(generic_attrs)
        .generic_attribute_prefixes(generic_prefixes)
        .tag_attributes(tag_attrs)
        .url_schemes(schemes)
        .url_relative(UrlRelative::PassThrough)
        .link_rel(None)
        .strip_comments(true)
        .attribute_filter(move |element, attribute, value| {
            let is_url_attr = matches!(attribute, "href" | "src" | "poster" | "cite");
            if is_url_attr {
                let trimmed =
                    value.trim_matches(|c: char| c.is_ascii_whitespace() || c.is_control());
                // Reject protocol-relative URLs (//evil.example/x.js).
                if trimmed.starts_with("//") {
                    return None;
                }
                let lower = trimmed.to_ascii_lowercase();
                if lower.starts_with("data:") {
                    if allow_data_urls
                        && element == "img"
                        && attribute == "src"
                        && is_allowed_raster_data_url(trimmed)
                    {
                        return Some(Cow::Borrowed(value));
                    }
                    return None;
                }
                if element == "iframe" && attribute == "src" {
                    if is_allowed_iframe_src(trimmed, &allowed_hosts) {
                        return Some(Cow::Borrowed(value));
                    }
                    return None;
                }
            }
            Some(Cow::Borrowed(value))
        });

    let mut sanitized = builder.clean(&prepared).to_string();

    // 6. Drop any disallowed iframe shells (missing/dropped src) and optionally rewrite to lazy-embed.
    if sanitized.contains("<iframe") || sanitized.contains("<IFRAME") {
        sanitized = postprocess_iframes(&sanitized, opts.lazy_embed_iframes);
    }

    // 7. Restore autolinks, convert pseudo-tag sentinels, restore shortcodes & code spans.
    for (idx, url) in autolinks.iter().enumerate() {
        let needle = format!(" {autolink_token}{idx} ");
        sanitized = sanitized.replace(&needle, &format!("<{url}>"));
    }

    sanitized = sanitized
        .replace(&pseudo_lt, "&lt;")
        .replace(&pseudo_gt, "&gt;");

    for (idx, sc) in shortcodes.iter().enumerate() {
        let needle = format!(" {shortcode_token}{idx} ");
        sanitized = sanitized.replace(&needle, sc);
    }

    for (idx, cs) in code_spans.iter().enumerate() {
        let needle = format!(" {code_token}{idx} ");
        sanitized = sanitized.replace(&needle, cs);
    }

    sanitized
}

/// Strip dangerous tags (`<script>`, `<style>`, `<iframe>`, `<object>`, `<embed>`, `<svg>`,
/// `<math>`, `<noscript>`) along with their content, strip ALL remaining HTML tags via the
/// HTML5 parser, remove ASCII control characters (`\x00-\x08`, `\x0B`, `\x0C`, `\x0E-\x1F`,
/// `\x7F`), and encode any residual angle brackets.
///
/// Pure-Rust HTML5 replacement for the regex-based `sanitizeComment` in `srv/developer-service.js`.
#[must_use]
pub fn strip_html_to_text(input: &str) -> String {
    if input.is_empty() {
        return String::new();
    }

    let no_ctrl: String = input
        .chars()
        .filter(|&ch| {
            let cp = ch as u32;
            !matches!(cp, 0x00..=0x08 | 0x0B | 0x0C | 0x0E..=0x1F | 0x7F)
        })
        .collect();

    let clean_content: HashSet<&str> = [
        "script", "style", "iframe", "object", "embed", "svg", "math", "noscript",
    ]
    .into_iter()
    .collect();

    let mut builder = Builder::empty();
    builder
        .tags(HashSet::new())
        .clean_content_tags(clean_content)
        .strip_comments(true);

    let cleaned = builder.clean(&no_ctrl).to_string();
    cleaned.replace('>', "&gt;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_semantic_html_data_aria_attrs_video_and_shortcodes() {
        let input = r#"<div class="step" data-tutorial-step="1" aria-label="Step 1">
  <p>Run <code>cds watch</code> and open <a href="https://developers.sap.com" target="_blank" rel="noopener">Portal</a>.</p>
  <video controls width="640"><source src="https://cdn.example.com/demo.mp4" type="video/mp4"><track kind="captions" src="https://cdn.example.com/en.vtt" srclang="en"></video>
  {{< tut-ui "Save" >}} {{% notice info %}}
</div>"#;

        let out = sanitize_tutorial_html(input, &SanitizeHtmlOptions::default());
        assert!(out.contains(r#"data-tutorial-step="1""#), "{out}");
        assert!(out.contains(r#"aria-label="Step 1""#), "{out}");
        assert!(
            out.contains(r#"href="https://developers.sap.com""#),
            "{out}"
        );
        assert!(out.contains("<video"), "{out}");
        assert!(out.contains("<source"), "{out}");
        assert!(out.contains("<track"), "{out}");
        assert!(out.contains(r#"{{< tut-ui "Save" >}}"#), "{out}");
        assert!(out.contains("{{% notice info %}}"), "{out}");
    }

    #[test]
    fn blocks_xss_scripts_event_handlers_javascript_vbscript_and_protocol_relative_urls() {
        let input = r#"<p onclick="alert(1)">Hello</p>
<script>alert('xss')</script>
<style>body{display:none}</style>
<svg onload="alert(2)"><script>evil()</script></svg>
<a href="javascript:alert(3)">click</a>
<a href="vbscript:msgbox(1)">vb</a>
<a href="//evil.example/payload.js">proto-rel</a>
<img src="x" onerror="alert(4)">"#;

        let out = sanitize_tutorial_html(input, &SanitizeHtmlOptions::default());
        assert!(out.contains("<p>Hello</p>"), "{out}");
        assert!(!out.contains("onclick"), "{out}");
        assert!(!out.contains("alert"), "{out}");
        assert!(!out.contains("<script"), "{out}");
        assert!(!out.contains("<style"), "{out}");
        assert!(!out.contains("<svg"), "{out}");
        assert!(!out.contains("javascript:"), "{out}");
        assert!(!out.contains("vbscript:"), "{out}");
        assert!(!out.contains("//evil.example"), "{out}");
        assert!(!out.contains("onerror"), "{out}");
    }

    #[test]
    fn restricts_iframes_to_allowed_https_hostnames_and_supports_lazy_embed() {
        let input = r#"
<iframe src="https://www.youtube.com/embed/abc123" width="560" height="315" allowfullscreen=""></iframe>
<iframe src="http://www.youtube.com/embed/http_not_allowed"></iframe>
<iframe src="https://evil.example.com/phish"></iframe>
<iframe src="/relative/embed"></iframe>
<iframe></iframe>"#;

        let out = sanitize_tutorial_html(input, &SanitizeHtmlOptions::default());
        assert!(
            out.contains("https://www.youtube.com/embed/abc123"),
            "{out}"
        );
        assert!(!out.contains("http_not_allowed"), "{out}");
        assert!(!out.contains("evil.example.com"), "{out}");
        assert!(!out.contains("/relative/embed"), "{out}");
        // Only the 1 allowlisted iframe should survive (no empty shells!)
        assert_eq!(out.matches("<iframe").count(), 1, "{out}");

        // With lazy_embed_iframes = true, rewrites src -> data-src + class="lazy-embed"
        let lazy = sanitize_tutorial_html(
            r#"<iframe src="https://www.youtube.com/embed/abc123" width="560"></iframe>"#,
            &SanitizeHtmlOptions {
                lazy_embed_iframes: true,
                ..SanitizeHtmlOptions::default()
            },
        );
        assert!(
            lazy.contains(r#"data-src="https://www.youtube.com/embed/abc123""#),
            "{lazy}"
        );
        assert!(lazy.contains("lazy-embed"), "{lazy}");
        assert!(!lazy.contains(r#" src="#), "{lazy}");
    }

    #[test]
    fn gates_data_urls_to_raster_images_and_always_blocks_svg_data_urls() {
        let png = "data:image/png;base64,iVBORw0KGgo=";
        let svg = "data:image/svg+xml;base64,PHN2ZyBvbmxvYWQ9YWxlcnQoMSk+PC9zdmc+";
        let html_in = format!(
            r#"<img src="{png}" alt="ok"><img src="{svg}" alt="bad"><a href="{png}">link</a>"#
        );

        // Default (allow_data_urls = false): all data URLs blocked
        let blocked = sanitize_tutorial_html(&html_in, &SanitizeHtmlOptions::default());
        assert!(!blocked.contains("data:image/png"), "{blocked}");
        assert!(!blocked.contains("data:image/svg+xml"), "{blocked}");

        // Opt-in (allow_data_urls = true): raster PNG on <img> allowed, SVG & <a href="data:..."> blocked
        let allowed = sanitize_tutorial_html(
            &html_in,
            &SanitizeHtmlOptions {
                allow_data_urls: true,
                ..SanitizeHtmlOptions::default()
            },
        );
        assert!(
            allowed.contains(png),
            "raster PNG on img should pass: {allowed}"
        );
        assert!(
            !allowed.contains("image/svg+xml"),
            "SVG data URL must ALWAYS be blocked: {allowed}"
        );
        assert!(
            !allowed.contains(&format!(r#"href="{png}""#)),
            "data URL on <a> must remain blocked: {allowed}"
        );
    }

    #[test]
    fn preserves_author_pseudo_tags_inline_code_spans_and_autolinks() {
        let input = r#"Set `<MyComponent />` with <your_system_id> and visit <https://developers.sap.com> inside <b>bold</b>."#;
        let out = sanitize_tutorial_html(input, &SanitizeHtmlOptions::default());
        assert!(out.contains("`<MyComponent />`"), "{out}");
        assert!(out.contains("&lt;your_system_id&gt;"), "{out}");
        assert!(out.contains("<https://developers.sap.com>"), "{out}");
        assert!(out.contains("<b>bold</b>"), "{out}");
    }

    #[test]
    fn strip_html_to_text_removes_dangerous_subtrees_tags_and_control_chars() {
        let raw = "Hello\x00\x07 <b>world</b><script>alert(1)</script><style>p{color:red}</style><iframe src='x'>frame</iframe><svg><desc>evil</desc></svg><math><mi>x</mi></math> — a < b > c\nline2";
        let clean = strip_html_to_text(raw);
        assert!(!clean.contains('\x00'));
        assert!(!clean.contains('\x07'));
        assert!(!clean.contains("alert(1)"));
        assert!(!clean.contains("color:red"));
        assert!(!clean.contains("frame"));
        assert!(!clean.contains("evil"));
        assert!(!clean.contains("<b>"));
        assert!(!clean.contains('<'));
        assert!(!clean.contains('>'));
        assert!(clean.contains("Hello world"), "{clean}");
        assert!(clean.contains("a &lt; b &gt; c\nline2"), "{clean}");
    }
}
