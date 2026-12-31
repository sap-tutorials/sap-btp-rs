//! Pure-Rust HTML tutorial step slicer (Cheerio replacement for `tutorial-step-slicer.js`).
//!
//! Decompresses gzipped Hugo-rendered tutorial HTML with a strict 25 MiB decompression cap
//! (gzip-bomb protection) and parses the DOM using `scraper` (`html5ever`) to extract structured
//! per-step HTML, plain text, code blocks, images, option groups/variants, and troubleshoot
//! entries.

use std::io::Read;
use std::sync::LazyLock;

use flate2::read::GzDecoder;
use scraper::node::Node;
use scraper::{ElementRef, Html, Selector};
use serde::{Deserialize, Serialize};

/// Hard cap on decompressed HTML size (25 MiB) to prevent gzip-bomb memory exhaustion.
pub const MAX_DECOMPRESSED_HTML_BYTES: usize = 25 * 1024 * 1024;

/// A fenced/rendered `<pre><code>` block extracted from a tutorial step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepCodeBlock {
    /// Optional language identifier parsed from `data-lang` or `language-*`/`lang-*` CSS classes.
    pub language: Option<String>,
    /// Verbatim code content.
    pub code: String,
}

/// An `<img>` element extracted from a tutorial step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepImage {
    /// Image `src` URL or relative path.
    pub src: String,
    /// Optional non-empty `alt` text.
    pub alt: Option<String>,
}

/// A single selectable variant inside an option/tab group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepOptionVariant {
    /// Display label (e.g. `"Node.js"`, `"Java"`, `"macOS"`, `"Windows"`).
    pub label: String,
    /// Inner HTML of the option panel.
    pub html: String,
    /// Normalized plain text of the option panel.
    pub plain_text: String,
}

/// An option/tab group (`option-tabs`, `os-options`, or `[data-option-group]`) inside a step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepOptionGroup {
    /// Group key (e.g. `"runtime"`, `"os"`, `"tabs"`).
    pub group: String,
    /// Variants belonging to this group in document order.
    pub variants: Vec<StepOptionVariant>,
}

/// A troubleshooting callout (`details.alert-troubleshoot`, `aside.alert-troubleshoot`, or
/// troubleshoot `<blockquote>`) extracted from a tutorial step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepTroubleshootEntry {
    /// Optional troubleshooting summary/title.
    pub title: Option<String>,
    /// Normalized troubleshooting body text.
    pub text: String,
}

/// Structured representation of one sliced tutorial step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlicedTutorialStep {
    /// Positive 1-based step number.
    pub step_number: u32,
    /// Extracted step heading/title.
    pub title: String,
    /// Outer HTML of the step container.
    pub html: String,
    /// Normalized plain text of the step (excluding `<script>`/`<style>`).
    pub plain_text: String,
    /// Extracted `<pre><code>` blocks.
    pub code_blocks: Vec<StepCodeBlock>,
    /// Extracted `<img>` elements.
    pub images: Vec<StepImage>,
    /// Extracted option/tab groups and their variants.
    pub option_groups: Vec<StepOptionGroup>,
    /// Extracted troubleshooting callouts and blockquotes.
    pub troubleshoot_entries: Vec<StepTroubleshootEntry>,
}

/// Complete sliced tutorial output returned by [`slice_tutorial_steps`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlicedTutorialResult {
    /// Total number of extracted steps (`steps.len() as u32`).
    pub total_steps: u32,
    /// Extracted steps in document order.
    pub steps: Vec<SlicedTutorialStep>,
}

static STEP_SELECTOR: LazyLock<Selector> = LazyLock::new(|| {
    Selector::parse("section.step[data-step-number], [data-step]")
        .expect("step selector must compile")
});
static TITLE_SELECTORS: LazyLock<Vec<Selector>> = LazyLock::new(|| {
    ["h2.step-title", ".step-title-text", "h2", "h3", "h1"]
        .into_iter()
        .map(|s| Selector::parse(s).expect("title selector must compile"))
        .collect()
});
static PRE_CODE_SELECTOR: LazyLock<Selector> =
    LazyLock::new(|| Selector::parse("pre code").expect("pre code selector must compile"));
static IMG_SELECTOR: LazyLock<Selector> =
    LazyLock::new(|| Selector::parse("img[src]").expect("img selector must compile"));
static OPTION_TABS_SELECTOR: LazyLock<Selector> = LazyLock::new(|| {
    Selector::parse(".option-tabs, [data-component=\"tabs\"]")
        .expect("option-tabs selector must compile")
});
static FD_TABS_SELECTOR: LazyLock<Selector> =
    LazyLock::new(|| Selector::parse(".fd-tabs, [role=\"tablist\"]").expect("tablist selector"));
static TAB_PANEL_SELECTOR: LazyLock<Selector> = LazyLock::new(|| {
    Selector::parse(".tab-panel, [role=\"tabpanel\"]").expect("tabpanel selector")
});
static TAB_BUTTON_SELECTOR: LazyLock<Selector> =
    LazyLock::new(|| Selector::parse("button[role=\"tab\"]").expect("tab button selector"));
static OS_OPTIONS_SELECTOR: LazyLock<Selector> = LazyLock::new(|| {
    Selector::parse(".os-options, [data-os-options]").expect("os-options selector")
});
static OS_PANEL_SELECTOR: LazyLock<Selector> =
    LazyLock::new(|| Selector::parse(".os-panel, [data-os]").expect("os-panel selector"));
static GENERIC_OPTION_GROUP_SELECTOR: LazyLock<Selector> = LazyLock::new(|| {
    Selector::parse("[data-option-group]").expect("generic option group selector")
});
static GENERIC_OPTION_VARIANT_SELECTOR: LazyLock<Selector> = LazyLock::new(|| {
    Selector::parse("[data-option-variant], [data-variant]")
        .expect("generic option variant selector")
});
static TROUBLESHOOT_ALERT_SELECTOR: LazyLock<Selector> = LazyLock::new(|| {
    Selector::parse(
        "details.alert-troubleshoot, aside.alert-troubleshoot, [data-alert=\"troubleshoot\"], [data-callout=\"troubleshoot\"]",
    )
    .expect("troubleshoot alert selector")
});
static ALERT_SUMMARY_SELECTOR: LazyLock<Selector> =
    LazyLock::new(|| Selector::parse("summary, .alert__title").expect("alert summary selector"));
static ALERT_BODY_SELECTOR: LazyLock<Selector> =
    LazyLock::new(|| Selector::parse(".alert__body").expect("alert body selector"));
static BLOCKQUOTE_SELECTOR: LazyLock<Selector> =
    LazyLock::new(|| Selector::parse("blockquote").expect("blockquote selector"));
static BQ_TITLE_SELECTOR: LazyLock<Selector> =
    LazyLock::new(|| Selector::parse("strong, b, h3, h4").expect("bq title selector"));

fn normalize_whitespace(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut pending_space = false;
    for ch in input.chars() {
        if ch.is_whitespace() || ch == '\u{FEFF}' {
            if !out.is_empty() {
                pending_space = true;
            }
        } else {
            if pending_space {
                out.push(' ');
                pending_space = false;
            }
            out.push(ch);
        }
    }
    out
}

/// Extract plain text from an element subtree, skipping `<script>` and `<style>` elements
/// (and optionally `.sr-only` or `<summary>`/`.alert__header` elements).
fn extract_visible_text(el: ElementRef<'_>, skip_sr_only: bool, skip_summary: bool) -> String {
    let mut buf = String::new();
    let mut stack: Vec<_> = el.children().collect();
    stack.reverse();

    while let Some(node) = stack.pop() {
        match node.value() {
            Node::Text(t) => {
                if !buf.is_empty() && !buf.ends_with(char::is_whitespace) {
                    buf.push(' ');
                }
                buf.push_str(t);
            }
            Node::Element(elem) => {
                let name = elem.name();
                if matches!(name, "script" | "style") {
                    continue;
                }
                if skip_summary
                    && (name == "summary"
                        || elem.attr("class").is_some_and(|c| {
                            c.split_whitespace().any(|cls| cls == "alert__header")
                        }))
                {
                    continue;
                }
                if skip_sr_only
                    && elem
                        .attr("class")
                        .is_some_and(|c| c.split_whitespace().any(|cls| cls == "sr-only"))
                {
                    continue;
                }
                let mut children: Vec<_> = node.children().collect();
                children.reverse();
                stack.extend(children);
            }
            _ => {}
        }
    }

    normalize_whitespace(&buf)
}

fn is_step_element(el: ElementRef<'_>) -> bool {
    let val = el.value();
    if val.name() == "section"
        && val
            .attr("class")
            .is_some_and(|c| c.split_whitespace().any(|cls| cls == "step"))
        && val.attr("data-step-number").is_some()
    {
        return true;
    }
    val.attr("data-step").is_some()
}

fn parse_step_number(el: ElementRef<'_>) -> Option<u32> {
    let raw = el
        .value()
        .attr("data-step-number")
        .or_else(|| el.value().attr("data-step"))?;
    let num = raw.trim().parse::<u32>().ok()?;
    (num >= 1).then_some(num)
}

fn extract_title(step_el: ElementRef<'_>) -> String {
    for sel in TITLE_SELECTORS.iter() {
        if let Some(el) = step_el.select(sel).next() {
            let text = extract_visible_text(el, true, false);
            if !text.is_empty() {
                return text;
            }
        }
    }
    String::new()
}

fn extract_lang_from_attrs(el: &scraper::node::Element) -> Option<String> {
    if let Some(lang) = el.attr("data-lang") {
        let trimmed = lang.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    if let Some(class_attr) = el.attr("class") {
        for cls in class_attr.split_whitespace() {
            if let Some(rest) = cls
                .strip_prefix("language-")
                .or_else(|| cls.strip_prefix("lang-"))
                && !rest.is_empty()
            {
                return Some(rest.to_string());
            }
        }
    }
    None
}

fn extract_code_blocks(step_el: ElementRef<'_>) -> Vec<StepCodeBlock> {
    let mut blocks = Vec::new();
    for code_el in step_el.select(&PRE_CODE_SELECTOR) {
        let language = extract_lang_from_attrs(code_el.value()).or_else(|| {
            code_el
                .parent()
                .and_then(ElementRef::wrap)
                .and_then(|pre| extract_lang_from_attrs(pre.value()))
        });
        let code: String = code_el.text().collect();
        blocks.push(StepCodeBlock { language, code });
    }
    blocks
}

fn extract_images(step_el: ElementRef<'_>) -> Vec<StepImage> {
    let mut images = Vec::new();
    for img in step_el.select(&IMG_SELECTOR) {
        let Some(src) = img.value().attr("src").map(str::trim) else {
            continue;
        };
        if src.is_empty() {
            continue;
        }
        let alt = img
            .value()
            .attr("alt")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        images.push(StepImage {
            src: src.to_string(),
            alt,
        });
    }
    images
}

fn extract_option_groups(step_el: ElementRef<'_>) -> Vec<StepOptionGroup> {
    let mut groups = Vec::new();

    // 1. Hugo `option-tabs` shortcode
    for tab_root in step_el.select(&OPTION_TABS_SELECTOR) {
        let group = tab_root
            .select(&FD_TABS_SELECTOR)
            .next()
            .and_then(|tl| tl.value().attr("data-sync-key"))
            .or_else(|| tab_root.value().attr("data-option-group"))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("tabs")
            .to_string();

        let button_labels: Vec<(Option<String>, String)> = tab_root
            .select(&TAB_BUTTON_SELECTOR)
            .map(|btn| {
                let controls = btn.value().attr("aria-controls").map(ToOwned::to_owned);
                let text = extract_visible_text(btn, true, false);
                (controls, text)
            })
            .collect();

        let mut variants = Vec::new();
        for (idx, panel) in tab_root.select(&TAB_PANEL_SELECTOR).enumerate() {
            let panel_id = panel.value().attr("id");
            let label = panel
                .value()
                .attr("data-tab-name")
                .or_else(|| panel.value().attr("data-sync-value"))
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .or_else(|| {
                    panel_id.and_then(|pid| {
                        button_labels
                            .iter()
                            .find(|(ctrl, _)| ctrl.as_deref() == Some(pid))
                            .map(|(_, txt)| txt.clone())
                            .filter(|s| !s.is_empty())
                    })
                })
                .or_else(|| {
                    button_labels
                        .get(idx)
                        .map(|(_, txt)| txt.clone())
                        .filter(|s| !s.is_empty())
                })
                .unwrap_or_else(|| format!("Option {}", idx + 1));

            let html = panel.inner_html().trim().to_string();
            let plain_text = extract_visible_text(panel, true, false);
            variants.push(StepOptionVariant {
                label,
                html,
                plain_text,
            });
        }

        if !variants.is_empty() {
            groups.push(StepOptionGroup { group, variants });
        }
    }

    // 2. Hugo `os-options` shortcode
    for os_root in step_el.select(&OS_OPTIONS_SELECTOR) {
        let group = os_root
            .value()
            .attr("data-option-group")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("os")
            .to_string();

        let mut variants = Vec::new();
        for (idx, panel) in os_root.select(&OS_PANEL_SELECTOR).enumerate() {
            let label = panel
                .value()
                .attr("data-os")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| format!("Option {}", idx + 1));
            let html = panel.inner_html().trim().to_string();
            let plain_text = extract_visible_text(panel, true, false);
            variants.push(StepOptionVariant {
                label,
                html,
                plain_text,
            });
        }

        if !variants.is_empty() {
            groups.push(StepOptionGroup { group, variants });
        }
    }

    // 3. Generic `[data-option-group]` containers not already covered above
    for generic in step_el.select(&GENERIC_OPTION_GROUP_SELECTOR) {
        let cls = generic.value().attr("class").unwrap_or("");
        if cls
            .split_whitespace()
            .any(|c| c == "option-tabs" || c == "os-options")
            || generic.value().attr("data-component") == Some("tabs")
            || generic.value().attr("data-os-options").is_some()
        {
            continue;
        }
        let group = generic
            .value()
            .attr("data-option-group")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("options")
            .to_string();

        let mut variants = Vec::new();
        for (idx, panel) in generic.select(&GENERIC_OPTION_VARIANT_SELECTOR).enumerate() {
            let label = panel
                .value()
                .attr("data-option-variant")
                .or_else(|| panel.value().attr("data-variant"))
                .or_else(|| panel.value().attr("data-label"))
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| format!("Option {}", idx + 1));
            let html = panel.inner_html().trim().to_string();
            let plain_text = extract_visible_text(panel, true, false);
            variants.push(StepOptionVariant {
                label,
                html,
                plain_text,
            });
        }

        if !variants.is_empty() {
            groups.push(StepOptionGroup { group, variants });
        }
    }

    groups
}

fn extract_troubleshoot_entries(step_el: ElementRef<'_>) -> Vec<StepTroubleshootEntry> {
    let mut entries = Vec::new();

    // 1. Hugo `tut-alert` troubleshoot callouts (`<details class="alert alert-troubleshoot">`, etc.)
    for alert in step_el.select(&TROUBLESHOOT_ALERT_SELECTOR) {
        if alert.value().name() == "blockquote" {
            // Handled in the blockquote pass below to avoid double-counting.
            continue;
        }
        let title = alert
            .select(&ALERT_SUMMARY_SELECTOR)
            .next()
            .map(|el| extract_visible_text(el, true, false))
            .filter(|s| !s.is_empty());

        let text = if let Some(body) = alert.select(&ALERT_BODY_SELECTOR).next() {
            extract_visible_text(body, true, false)
        } else {
            extract_visible_text(alert, true, true)
        };

        if !text.is_empty() || title.is_some() {
            entries.push(StepTroubleshootEntry { title, text });
        }
    }

    // 2. Troubleshoot blockquotes (`<blockquote class="...troubleshoot...">`,
    //    `<blockquote data-alert="troubleshoot">`, or text prefixed with `[!troubleshoot]` / `Troubleshoot:`)
    for bq in step_el.select(&BLOCKQUOTE_SELECTOR) {
        let has_ts_class = bq
            .value()
            .attr("class")
            .is_some_and(|c| c.to_ascii_lowercase().contains("troubleshoot"));
        let has_ts_attr = bq
            .value()
            .attr("data-alert")
            .or_else(|| bq.value().attr("data-callout"))
            .is_some_and(|v| v.eq_ignore_ascii_case("troubleshoot"));

        let full_text = extract_visible_text(bq, true, false);
        let lower = full_text.to_ascii_lowercase();
        let has_ts_prefix =
            lower.starts_with("[!troubleshoot]") || lower.starts_with("troubleshoot:");

        if !(has_ts_class || has_ts_attr || has_ts_prefix) {
            continue;
        }

        let cleaned_text = if lower.starts_with("[!troubleshoot]") {
            full_text["[!troubleshoot]".len()..].trim().to_string()
        } else if lower.starts_with("troubleshoot:") {
            full_text["troubleshoot:".len()..].trim().to_string()
        } else {
            full_text
        };

        let title = bq
            .select(&BQ_TITLE_SELECTOR)
            .next()
            .map(|el| extract_visible_text(el, true, false))
            .map(|s| {
                let s_low = s.to_ascii_lowercase();
                if s_low.starts_with("troubleshoot:") {
                    s["troubleshoot:".len()..].trim().to_string()
                } else {
                    s
                }
            })
            .filter(|s| !s.is_empty());

        entries.push(StepTroubleshootEntry {
            title,
            text: cleaned_text,
        });
    }

    entries
}

/// Decompress gzipped tutorial HTML (bounded at 25 MiB to defend against gzip bombs) and slice
/// all root-level tutorial steps into structured records.
pub fn slice_tutorial_steps(gz_bytes: &[u8]) -> Result<SlicedTutorialResult, String> {
    if gz_bytes.is_empty() {
        return Err("empty gzip input".to_string());
    }

    let decoder = GzDecoder::new(gz_bytes);
    let mut limited = decoder.take((MAX_DECOMPRESSED_HTML_BYTES + 1) as u64);
    let mut raw_bytes = Vec::new();
    limited
        .read_to_end(&mut raw_bytes)
        .map_err(|e| format!("failed to gunzip tutorial HTML: {e}"))?;

    if raw_bytes.len() > MAX_DECOMPRESSED_HTML_BYTES {
        return Err(format!(
            "decompressed tutorial HTML exceeds maximum allowed size of {MAX_DECOMPRESSED_HTML_BYTES} bytes"
        ));
    }

    let html = String::from_utf8(raw_bytes)
        .map_err(|e| format!("tutorial HTML is not valid UTF-8: {e}"))?;

    let document = Html::parse_document(&html);
    let mut steps = Vec::new();

    for el in document.select(&STEP_SELECTOR) {
        // Suppress nested `[data-step]` elements (e.g. validation mounts, Done/Skip buttons).
        let has_step_ancestor = el
            .ancestors()
            .filter_map(ElementRef::wrap)
            .any(is_step_element);
        if has_step_ancestor {
            continue;
        }

        let Some(step_number) = parse_step_number(el) else {
            continue;
        };

        let title = extract_title(el);
        let step_html = el.html();
        let plain_text = extract_visible_text(el, true, false);
        let code_blocks = extract_code_blocks(el);
        let images = extract_images(el);
        let option_groups = extract_option_groups(el);
        let troubleshoot_entries = extract_troubleshoot_entries(el);

        steps.push(SlicedTutorialStep {
            step_number,
            title,
            html: step_html,
            plain_text,
            code_blocks,
            images,
            option_groups,
            troubleshoot_entries,
        });
    }

    let total_steps = u32::try_from(steps.len()).unwrap_or(u32::MAX);
    Ok(SlicedTutorialResult { total_steps, steps })
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write;

    fn gzip_bytes(data: &[u8]) -> Vec<u8> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    #[test]
    fn slices_hugo_v3_steps_with_code_images_options_and_troubleshoot() {
        let html = r#"<!doctype html>
<html><body>
<main>
  <div id="step-1" class="tutorial-step" data-step="1">
    <div class="step-header">
      <span class="step-label">Step 1</span>
      <span class="step-title-text">Bootstrap CAP Project</span>
    </div>
    <div class="step-body">
      <div class="step-content">
        <p>Run the CLI command to scaffold your project.</p>
        <pre><code class="language-bash">cds init bookshop
cd bookshop</code></pre>
        <img src="/tutorials/cap-demo/step1.png" alt="CAP project tree" />
        <img src="/tutorials/cap-demo/decorative.png" alt="" />
        <div class="option-tabs" data-component="tabs">
          <div class="fd-tabs" role="tablist" data-sync-key="runtime">
            <button role="tab" id="tab-0-0" aria-controls="tabpanel-0-0">Node.js</button>
            <button role="tab" id="tab-0-1" aria-controls="tabpanel-0-1">Java</button>
          </div>
          <div class="tab-panels">
            <div class="tab-panel" id="tabpanel-0-0" data-tab-name="Node.js"><p>Run npm install.</p></div>
            <div class="tab-panel" id="tabpanel-0-1" data-tab-name="Java"><p>Run mvn spring-boot:run.</p></div>
          </div>
        </div>
        <div class="os-options" data-os-options>
          <div class="os-panel" data-os="macOS"><p>Use Homebrew.</p></div>
          <div class="os-panel" data-os="Windows"><p>Use winget.</p></div>
        </div>
        <details class="alert alert-troubleshoot">
          <summary class="alert__summary">
            <span class="sap-icon sap-icon--wrench" aria-hidden="true"></span>
            <span class="sr-only">Troubleshoot:</span>
            Port 4004 already in use
          </summary>
          <div class="alert__body"><p>Stop the existing cds watch process or set PORT=4005.</p></div>
        </details>
        <blockquote class="troubleshoot">
          <p><strong>EACCES permission error</strong> Run without sudo and check npm prefix.</p>
        </blockquote>
        <script>window.__ignored = "do not appear";</script>
      </div>
      <div class="step-validation-mount" data-step="1"></div>
      <button data-action="mark-done" data-step="1">Done</button>
    </div>
  </div>

  <section class="step" data-step-number="2">
    <h2 class="step-title">Deploy to SAP BTP</h2>
    <p>Deploy using MTA.</p>
    <pre data-lang="yaml"><code>ID: bookshop</code></pre>
  </section>
</main>
</body></html>"#;

        let gz = gzip_bytes(html.as_bytes());
        let res = slice_tutorial_steps(&gz).expect("slicing should succeed");

        assert_eq!(res.total_steps, 2);
        assert_eq!(res.steps.len(), 2);

        let s1 = &res.steps[0];
        assert_eq!(s1.step_number, 1);
        assert_eq!(s1.title, "Bootstrap CAP Project");
        assert!(s1.plain_text.contains("Run the CLI command"));
        assert!(!s1.plain_text.contains("__ignored"));
        assert!(s1.html.contains("data-step=\"1\""));

        assert_eq!(s1.code_blocks.len(), 1);
        assert_eq!(s1.code_blocks[0].language.as_deref(), Some("bash"));
        assert_eq!(s1.code_blocks[0].code, "cds init bookshop\ncd bookshop");

        assert_eq!(s1.images.len(), 2);
        assert_eq!(s1.images[0].src, "/tutorials/cap-demo/step1.png");
        assert_eq!(s1.images[0].alt.as_deref(), Some("CAP project tree"));
        assert_eq!(s1.images[1].alt, None);

        assert_eq!(s1.option_groups.len(), 2);
        assert_eq!(s1.option_groups[0].group, "runtime");
        assert_eq!(s1.option_groups[0].variants.len(), 2);
        assert_eq!(s1.option_groups[0].variants[0].label, "Node.js");
        assert_eq!(
            s1.option_groups[0].variants[0].plain_text,
            "Run npm install."
        );
        assert_eq!(s1.option_groups[0].variants[1].label, "Java");
        assert_eq!(s1.option_groups[1].group, "os");
        assert_eq!(s1.option_groups[1].variants[0].label, "macOS");
        assert_eq!(s1.option_groups[1].variants[1].label, "Windows");

        assert_eq!(s1.troubleshoot_entries.len(), 2);
        assert_eq!(
            s1.troubleshoot_entries[0].title.as_deref(),
            Some("Port 4004 already in use")
        );
        assert_eq!(
            s1.troubleshoot_entries[0].text,
            "Stop the existing cds watch process or set PORT=4005."
        );
        assert_eq!(
            s1.troubleshoot_entries[1].title.as_deref(),
            Some("EACCES permission error")
        );
        assert!(s1.troubleshoot_entries[1].text.contains("Run without sudo"));

        let s2 = &res.steps[1];
        assert_eq!(s2.step_number, 2);
        assert_eq!(s2.title, "Deploy to SAP BTP");
        assert_eq!(s2.code_blocks.len(), 1);
        assert_eq!(s2.code_blocks[0].language.as_deref(), Some("yaml"));
        assert_eq!(s2.code_blocks[0].code, "ID: bookshop");
    }

    #[test]
    fn rejects_empty_malformed_and_gzip_bomb_inputs() {
        assert!(slice_tutorial_steps(&[]).is_err());
        assert!(slice_tutorial_steps(b"not valid gzip").is_err());

        // Gzip bomb exceeding 25 MiB (compresses tiny in RAM, trips bounded reader).
        let huge = vec![b' '; MAX_DECOMPRESSED_HTML_BYTES + 1024];
        let gz_bomb = gzip_bytes(&huge);
        let err = slice_tutorial_steps(&gz_bomb).unwrap_err();
        assert!(err.contains("exceeds maximum allowed size"), "got: {err}");

        // Invalid UTF-8 inside valid gzip returns Err.
        let bad_utf8 = gzip_bytes(&[0xff, 0xfe, 0xfd]);
        assert!(slice_tutorial_steps(&bad_utf8).is_err());
    }

    #[test]
    fn handles_generic_option_groups_prefix_troubleshoot_and_zero_steps() {
        let no_steps = gzip_bytes(b"<html><body><main><p>Intro only</p></main></body></html>");
        let empty = slice_tutorial_steps(&no_steps).expect("valid HTML with 0 steps");
        assert_eq!(empty.total_steps, 0);
        assert!(empty.steps.is_empty());

        let html = r#"<section data-step="1">
          <h3>Configure Database</h3>
          <div data-option-group="database">
            <div data-option-variant="HANA Cloud"><p>Use hdi-shared.</p></div>
            <div data-option-variant="PostgreSQL"><p>Use postgres-db.</p></div>
          </div>
          <blockquote><p>[!troubleshoot] Connection refused? Check your tunnel.</p></blockquote>
          <blockquote><p>Ordinary note blockquote should be ignored.</p></blockquote>
        </section>"#;
        let gz = gzip_bytes(html.as_bytes());
        let res = slice_tutorial_steps(&gz).expect("should slice generic step");
        assert_eq!(res.total_steps, 1);
        let s = &res.steps[0];
        assert_eq!(s.title, "Configure Database");
        assert_eq!(s.option_groups.len(), 1);
        assert_eq!(s.option_groups[0].group, "database");
        assert_eq!(s.option_groups[0].variants.len(), 2);
        assert_eq!(s.option_groups[0].variants[0].label, "HANA Cloud");
        assert_eq!(s.option_groups[0].variants[1].label, "PostgreSQL");
        assert_eq!(s.troubleshoot_entries.len(), 1);
        assert_eq!(
            s.troubleshoot_entries[0].text,
            "Connection refused? Check your tunnel."
        );
    }
}
