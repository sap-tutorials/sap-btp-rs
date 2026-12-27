//! Off-heap compute engines and pure-Rust HTML step text extraction.
//!
//! Moves CPU- and allocation-heavy SAP CAP background jobs off the Node.js V8 heap into
//! compact, deterministic Rust data structures:
//!
//! - [`aggregate_co_completions`]: Dense `u32`-ID pair aggregation for tutorial co-completions
//!   using flat `u64` pair keys (`(min << 32) | max`) with zero intermediate string concatenation.
//! - [`compute_pagerank`]: Undirected PageRank with mean dangling-node mass redistribution and
//!   L1 convergence detection, matching `srv/jobs/kg-pagerank-job.js`.
//! - [`compute_wcc`]: Iterative path-compression union-find by rank for weakly-connected
//!   components, matching `srv/jobs/kg-wcc-job.js`.
//! - [`extract_step_text`]: Pure-Rust gzip decompression + HTML scanner replacing Cheerio for
//!   extracting normalized, sentence-truncated text from root-level `[data-step]` containers.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io::Read;

use flate2::read::GzDecoder;
use serde::de::{self, DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

/// Default top-N neighbor cap per source slug in [`aggregate_co_completions`].
pub const DEFAULT_CO_COMPLETION_TOP_N: usize = 20;

/// Default PageRank damping factor (`alpha = 0.85`).
pub const DEFAULT_PAGERANK_DAMPING: f64 = 0.85;

/// Default PageRank maximum iteration cap.
pub const DEFAULT_PAGERANK_MAX_ITERATIONS: u32 = 100;

/// Default PageRank L1-norm convergence tolerance (`1e-6`).
pub const DEFAULT_PAGERANK_TOLERANCE: f64 = 1e-6;

/// Default maximum character count per extracted tutorial step chunk.
pub const DEFAULT_MAX_CHUNK_CHARS: usize = 8000;

/// A single directed `(source_slug, target_slug, score)` row emitted by
/// [`aggregate_co_completions`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoCompletionRow {
    /// Source tutorial slug.
    pub source_slug: String,
    /// Co-completed neighbor tutorial slug.
    pub target_slug: String,
    /// Number of distinct users who completed both `source_slug` and `target_slug`.
    pub score: u32,
}

/// Aggregate tutorial co-completion pairs from `(user_id, slug)` completion records.
///
/// Mirrors `srv/jobs/materialize-co-completions.js`:
/// - Maps distinct slugs to dense `u32` IDs.
/// - Deduplicates repeated completions of the same slug per user.
/// - Accumulates undirected pair counts in a flat `HashMap<u64, u32>` keyed by
///   `((min_id as u64) << 32) | (max_id as u64)` without string concatenation.
/// - Emits symmetric neighbor entries (`A -> B` and `B -> A`), sorts each source's neighbors
///   by `(score DESC, target_slug ASC)`, caps to `top_n` (defaulting to
///   [`DEFAULT_CO_COMPLETION_TOP_N`] when `top_n == 0`), and returns deterministic output
///   ordered by `source_slug ASC` then `(score DESC, target_slug ASC)`.
#[must_use]
pub fn aggregate_co_completions(
    records: &[(String, String)],
    top_n: usize,
) -> Vec<CoCompletionRow> {
    if records.is_empty() {
        return Vec::new();
    }

    let limit = if top_n == 0 {
        DEFAULT_CO_COMPLETION_TOP_N
    } else {
        top_n
    };

    let mut slug_by_id: Vec<&str> = Vec::new();
    let mut id_by_slug: HashMap<&str, u32> = HashMap::new();
    let mut by_user: HashMap<&str, HashSet<u32>> = HashMap::new();

    for (user_id, slug) in records {
        if slug.is_empty() {
            continue;
        }
        let slug_str = slug.as_str();
        let slug_id = if let Some(&id) = id_by_slug.get(slug_str) {
            id
        } else {
            let Ok(next_id) = u32::try_from(slug_by_id.len()) else {
                continue;
            };
            slug_by_id.push(slug_str);
            id_by_slug.insert(slug_str, next_id);
            next_id
        };
        by_user.entry(user_id.as_str()).or_default().insert(slug_id);
    }

    if slug_by_id.len() < 2 {
        return Vec::new();
    }

    let mut pair_counts: HashMap<u64, u32> = HashMap::new();
    let mut user_slugs: Vec<u32> = Vec::new();

    for slugs in by_user.values() {
        if slugs.len() < 2 {
            continue;
        }
        user_slugs.clear();
        user_slugs.extend(slugs.iter().copied());
        let len = user_slugs.len();
        for i in 0..len {
            let a = user_slugs[i];
            for &b in &user_slugs[(i + 1)..len] {
                let (lo, hi) = if a < b { (a, b) } else { (b, a) };
                let key = (u64::from(lo) << 32) | u64::from(hi);
                let count = pair_counts.entry(key).or_insert(0);
                *count = count.saturating_add(1);
            }
        }
    }

    if pair_counts.is_empty() {
        return Vec::new();
    }

    let mut neighbors_by_id: Vec<Vec<(u32, u32)>> = vec![Vec::new(); slug_by_id.len()];
    for (key, score) in pair_counts {
        let a = (key >> 32) as u32;
        let b = (key & 0xFFFF_FFFF) as u32;
        neighbors_by_id[a as usize].push((b, score));
        neighbors_by_id[b as usize].push((a, score));
    }

    let mut source_ids: Vec<usize> = (0..slug_by_id.len())
        .filter(|&id| !neighbors_by_id[id].is_empty())
        .collect();
    source_ids.sort_unstable_by(|&a, &b| slug_by_id[a].cmp(slug_by_id[b]));

    let mut rows = Vec::new();
    for source_id in source_ids {
        let neighbors = &mut neighbors_by_id[source_id];
        neighbors.sort_unstable_by(|&(target_a, score_a), &(target_b, score_b)| {
            score_b
                .cmp(&score_a)
                .then_with(|| slug_by_id[target_a as usize].cmp(slug_by_id[target_b as usize]))
        });
        let source_slug = slug_by_id[source_id];
        for &(target_id, score) in neighbors.iter().take(limit) {
            rows.push(CoCompletionRow {
                source_slug: source_slug.to_string(),
                target_slug: slug_by_id[target_id as usize].to_string(),
                score,
            });
        }
    }

    rows
}

/// Configuration parameters for [`compute_pagerank`].
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct PageRankConfig {
    /// Damping factor `alpha` (teleport probability is `1.0 - damping`). Default: `0.85`.
    pub damping: f64,
    /// Hard cap on power-iteration rounds. Default: `100`.
    pub max_iterations: u32,
    /// L1-norm convergence threshold (`sum |next[i] - rank[i]| < tolerance`). Default: `1e-6`.
    pub tolerance: f64,
}

impl Default for PageRankConfig {
    fn default() -> Self {
        Self {
            damping: DEFAULT_PAGERANK_DAMPING,
            max_iterations: DEFAULT_PAGERANK_MAX_ITERATIONS,
            tolerance: DEFAULT_PAGERANK_TOLERANCE,
        }
    }
}

/// Rank score for a single vertex returned by [`compute_pagerank`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VertexRank {
    /// Vertex identifier from the input `vertices` slice.
    pub vertex_key: String,
    /// Computed PageRank score in `[0.0, 1.0]`.
    pub score: f64,
}

/// Output of [`compute_pagerank`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PageRankOutput {
    /// Per-vertex PageRank scores in the same order as the input `vertices` slice.
    pub scores: Vec<VertexRank>,
    /// Number of iterations executed.
    pub iterations: u32,
    /// Whether the L1 difference dropped strictly below `config.tolerance`.
    pub converged: bool,
}

/// Compute undirected PageRank over a vertex and edge list.
///
/// Mirrors `srv/jobs/kg-pagerank-job.js`:
/// - Ignores orphan edges (endpoints absent from `vertices`) and self-loops (`src == dst`).
/// - Treats every valid edge as undirected (contributing to both endpoints' adjacency lists)
///   and preserves duplicate edges as extra weight.
/// - Starts from uniform `1 / N`, redistributes dangling (degree-0) rank mass uniformly across
///   all `N` vertices every iteration so total probability mass remains `~1.0`, and stops early
///   when the L1 delta falls below `config.tolerance`.
#[must_use]
pub fn compute_pagerank(
    vertices: &[String],
    edges: &[(String, String)],
    config: PageRankConfig,
) -> PageRankOutput {
    let n = vertices.len();
    if n == 0 {
        return PageRankOutput {
            scores: Vec::new(),
            iterations: 0,
            converged: true,
        };
    }

    let mut index_of: HashMap<&str, usize> = HashMap::with_capacity(n);
    for (i, v) in vertices.iter().enumerate() {
        index_of.insert(v.as_str(), i);
    }

    // Build a cache-friendly CSR undirected adjacency list, preserving duplicate edges.
    let mut degree = vec![0usize; n];
    let mut valid_edges: Vec<(usize, usize)> = Vec::with_capacity(edges.len());
    for (src, dst) in edges {
        let (Some(&i), Some(&j)) = (index_of.get(src.as_str()), index_of.get(dst.as_str())) else {
            continue;
        };
        if i == j {
            continue;
        }
        valid_edges.push((i, j));
        degree[i] += 1;
        degree[j] += 1;
    }

    let mut offsets = vec![0usize; n + 1];
    for i in 0..n {
        offsets[i + 1] = offsets[i] + degree[i];
    }
    let mut flat_adj = vec![0usize; offsets[n]];
    let mut cursor = offsets[..n].to_vec();
    for (i, j) in valid_edges {
        flat_adj[cursor[i]] = j;
        cursor[i] += 1;
        flat_adj[cursor[j]] = i;
        cursor[j] += 1;
    }

    let n_f64 = n as f64;
    let initial = 1.0 / n_f64;
    let mut rank = vec![initial; n];
    let mut next = vec![0.0f64; n];
    let teleport = (1.0 - config.damping) / n_f64;

    let mut iterations = 0u32;
    let mut converged = false;

    while iterations < config.max_iterations {
        let mut dangling_mass = 0.0f64;
        for (i, &deg) in degree.iter().enumerate() {
            if deg == 0 {
                dangling_mass += rank[i];
            }
        }
        let dangling_contribution = config.damping * dangling_mass / n_f64;

        let base = teleport + dangling_contribution;
        next.fill(base);

        for i in 0..n {
            let deg = degree[i];
            if deg == 0 {
                continue;
            }
            let contribution = config.damping * rank[i] / (deg as f64);
            for &neighbor in &flat_adj[offsets[i]..offsets[i + 1]] {
                next[neighbor] += contribution;
            }
        }

        let mut l1 = 0.0f64;
        for i in 0..n {
            l1 += (next[i] - rank[i]).abs();
        }

        std::mem::swap(&mut rank, &mut next);
        iterations += 1;

        if l1 < config.tolerance {
            converged = true;
            break;
        }
    }

    let scores = vertices
        .iter()
        .enumerate()
        .map(|(i, v)| VertexRank {
            vertex_key: v.clone(),
            score: rank[i],
        })
        .collect();

    PageRankOutput {
        scores,
        iterations,
        converged,
    }
}

/// Weakly-connected component assignment for a single vertex returned by [`compute_wcc`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WccAssignment {
    /// Vertex identifier from the input `vertices` slice.
    pub vertex_key: String,
    /// Vertex key of the union-find root representing this component.
    pub component_id: String,
    /// Total number of vertices belonging to this component.
    pub component_size: u32,
}

/// Output of [`compute_wcc`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WccOutput {
    /// Per-vertex component assignments in the same order as the input `vertices` slice.
    pub components: Vec<WccAssignment>,
    /// Total number of distinct weakly-connected components.
    pub component_count: u32,
}

fn uf_find(parent: &mut [usize], mut x: usize) -> usize {
    let mut root = x;
    while parent[root] != root {
        root = parent[root];
    }
    while parent[x] != root {
        let next = parent[x];
        parent[x] = root;
        x = next;
    }
    root
}

fn uf_union(parent: &mut [usize], rank: &mut [u8], a: usize, b: usize) {
    let ra = uf_find(parent, a);
    let rb = uf_find(parent, b);
    if ra == rb {
        return;
    }
    match rank[ra].cmp(&rank[rb]) {
        Ordering::Less => parent[ra] = rb,
        Ordering::Greater => parent[rb] = ra,
        Ordering::Equal => {
            parent[rb] = ra;
            rank[ra] = rank[ra].saturating_add(1);
        }
    }
}

/// Compute weakly-connected components via iterative path-compression union-find by rank.
///
/// Mirrors `srv/jobs/kg-wcc-job.js`:
/// - Treats all edges as undirected.
/// - Silently skips orphan edges (endpoints absent from `vertices`) and self-loops (`src == dst`).
#[must_use]
pub fn compute_wcc(vertices: &[String], edges: &[(String, String)]) -> WccOutput {
    let n = vertices.len();
    if n == 0 {
        return WccOutput {
            components: Vec::new(),
            component_count: 0,
        };
    }

    let mut index_of: HashMap<&str, usize> = HashMap::with_capacity(n);
    for (i, v) in vertices.iter().enumerate() {
        index_of.insert(v.as_str(), i);
    }

    let mut parent: Vec<usize> = (0..n).collect();
    let mut rank = vec![0u8; n];

    for (src, dst) in edges {
        let (Some(&i), Some(&j)) = (index_of.get(src.as_str()), index_of.get(dst.as_str())) else {
            continue;
        };
        if i == j {
            continue;
        }
        uf_union(&mut parent, &mut rank, i, j);
    }

    let mut root_of = vec![0usize; n];
    let mut size_by_root = vec![0u32; n];
    let mut component_count = 0u32;
    for (i, slot) in root_of.iter_mut().enumerate() {
        let r = uf_find(&mut parent, i);
        *slot = r;
        if size_by_root[r] == 0 {
            component_count += 1;
        }
        size_by_root[r] = size_by_root[r].saturating_add(1);
    }

    let components = vertices
        .iter()
        .enumerate()
        .map(|(i, v)| {
            let r = root_of[i];
            WccAssignment {
                vertex_key: v.clone(),
                component_id: vertices[r].clone(),
                component_size: size_by_root[r],
            }
        })
        .collect();

    WccOutput {
        components,
        component_count,
    }
}

/// Normalized plain-text chunk extracted from a root-level `[data-step]` HTML element.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepTextRecord {
    /// Positive 1-based step number parsed from `data-step="<N>"`.
    pub step_number: u32,
    /// Extracted, entity-decoded, whitespace-normalized, sentence-truncated step text.
    pub text: String,
    /// Unicode character count of `text`.
    pub char_count: u32,
}

#[derive(Debug)]
struct ActiveStep {
    tag_name: String,
    step_number: Option<u32>,
    same_tag_depth: usize,
    raw_text: String,
}

fn is_void_html_element(tag: &str) -> bool {
    matches!(
        tag,
        "area"
            | "base"
            | "br"
            | "col"
            | "embed"
            | "hr"
            | "img"
            | "input"
            | "link"
            | "meta"
            | "param"
            | "source"
            | "track"
            | "wbr"
    )
}

fn is_raw_skip_element(tag: &str) -> bool {
    matches!(tag, "script" | "style")
}

fn parse_step_number(val: &str) -> Option<u32> {
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return None;
    }
    let num = trimmed.parse::<u32>().ok()?;
    (num >= 1).then_some(num)
}

/// Scan forward from `pos` (just after `<script ...>` or `<style ...>`) until the matching
/// closing tag `</script>` or `</style>` (case-insensitive), returning the byte index right
/// after its `>` (or `bytes.len()` if unclosed).
fn skip_raw_text_element(bytes: &[u8], mut pos: usize, tag_name: &str) -> usize {
    let tag_bytes = tag_name.as_bytes();
    let tag_len = tag_bytes.len();
    let len = bytes.len();

    while pos + 2 + tag_len <= len {
        if bytes[pos] == b'<'
            && bytes[pos + 1] == b'/'
            && bytes[pos + 2..pos + 2 + tag_len].eq_ignore_ascii_case(tag_bytes)
        {
            let after_name = pos + 2 + tag_len;
            if after_name == len
                || bytes[after_name] == b'>'
                || bytes[after_name].is_ascii_whitespace()
                || bytes[after_name] == b'/'
            {
                let mut end = after_name;
                while end < len && bytes[end] != b'>' {
                    end += 1;
                }
                return if end < len { end + 1 } else { len };
            }
        }
        pos += 1;
    }

    len
}

struct ParsedOpenTag {
    tag_name: String,
    has_data_step: bool,
    data_step_value: Option<String>,
    self_closing: bool,
    next_pos: usize,
}

/// Parse an opening HTML tag starting at `start` (where `bytes[start] == b'<'` and
/// `bytes[start + 1]` is an ASCII alphabetic byte).
fn parse_open_tag(html: &str, start: usize) -> ParsedOpenTag {
    let bytes = html.as_bytes();
    let len = bytes.len();
    let mut pos = start + 1;

    let name_start = pos;
    while pos < len
        && (bytes[pos].is_ascii_alphanumeric() || bytes[pos] == b'-' || bytes[pos] == b':')
    {
        pos += 1;
    }
    let tag_name = html[name_start..pos].to_ascii_lowercase();

    let mut has_data_step = false;
    let mut data_step_value: Option<String> = None;
    let mut self_closing = false;

    while pos < len {
        while pos < len && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= len {
            break;
        }
        if bytes[pos] == b'>' {
            pos += 1;
            break;
        }
        if bytes[pos] == b'/' {
            pos += 1;
            while pos < len && bytes[pos].is_ascii_whitespace() {
                pos += 1;
            }
            if pos < len && bytes[pos] == b'>' {
                self_closing = true;
                pos += 1;
                break;
            }
            continue;
        }

        // Attribute name
        let attr_start = pos;
        while pos < len
            && !bytes[pos].is_ascii_whitespace()
            && bytes[pos] != b'='
            && bytes[pos] != b'>'
            && bytes[pos] != b'/'
        {
            pos += 1;
        }
        let is_data_step = html[attr_start..pos].eq_ignore_ascii_case("data-step");

        while pos < len && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }

        let mut attr_val: Option<String> = None;
        if pos < len && bytes[pos] == b'=' {
            pos += 1;
            while pos < len && bytes[pos].is_ascii_whitespace() {
                pos += 1;
            }
            if pos < len && (bytes[pos] == b'"' || bytes[pos] == b'\'') {
                let quote = bytes[pos];
                pos += 1;
                let val_start = pos;
                while pos < len && bytes[pos] != quote {
                    pos += 1;
                }
                if is_data_step {
                    attr_val = Some(html[val_start..pos].to_string());
                }
                if pos < len {
                    pos += 1;
                }
            } else {
                let val_start = pos;
                while pos < len
                    && !bytes[pos].is_ascii_whitespace()
                    && bytes[pos] != b'>'
                    && !(bytes[pos] == b'/' && pos + 1 < len && bytes[pos + 1] == b'>')
                {
                    pos += 1;
                }
                if is_data_step {
                    attr_val = Some(html[val_start..pos].to_string());
                }
            }
        }

        if is_data_step {
            has_data_step = true;
            if data_step_value.is_none() {
                data_step_value = attr_val;
            }
        }
    }

    ParsedOpenTag {
        tag_name,
        has_data_step,
        data_step_value,
        self_closing,
        next_pos: pos,
    }
}

fn decode_html_entities(input: &str) -> String {
    if !input.contains('&') {
        return input.to_string();
    }

    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0;

    while i < len {
        if bytes[i] == b'&' {
            // Bounded scan for ';' (no standard or numeric entity exceeds 12 bytes).
            let max_end = (i + 16).min(len);
            let mut semi = None;
            for (offset, &b) in bytes[i + 1..max_end].iter().enumerate() {
                if b == b';' {
                    semi = Some(i + 1 + offset);
                    break;
                }
                if b == b'&' || b.is_ascii_whitespace() {
                    break;
                }
            }

            if let Some(semi_pos) = semi {
                let entity = &input[i + 1..semi_pos];
                let decoded: Option<char> = match entity {
                    "amp" => Some('&'),
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    "nbsp" => Some('\u{00A0}'),
                    _ if entity.starts_with('#') => {
                        let num_str = &entity[1..];
                        if let Some(hex) = num_str
                            .strip_prefix('x')
                            .or_else(|| num_str.strip_prefix('X'))
                        {
                            u32::from_str_radix(hex, 16).ok().and_then(char::from_u32)
                        } else {
                            num_str.parse::<u32>().ok().and_then(char::from_u32)
                        }
                    }
                    _ => None,
                };

                if let Some(ch) = decoded {
                    out.push(ch);
                    i = semi_pos + 1;
                    continue;
                }
            }
        }

        // Advance by one full UTF-8 character.
        let ch = input[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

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

fn truncate_at_sentence(s: String, max_chars: usize) -> String {
    let char_len = s.chars().count();
    if char_len <= max_chars {
        return s;
    }

    let cut_byte = s
        .char_indices()
        .nth(max_chars)
        .map_or(s.len(), |(idx, _)| idx);
    let slice = &s[..cut_byte];

    if let Some(dot_byte) = slice.rfind('.') {
        let last_dot_chars = slice[..dot_byte].chars().count();
        if last_dot_chars * 2 > max_chars {
            return slice[..=dot_byte].trim_end().to_string();
        }
    }

    slice.trim_end().to_string()
}

fn finalize_step(step: ActiveStep, max_chars: usize, out: &mut Vec<StepTextRecord>) {
    let Some(step_number) = step.step_number else {
        return;
    };
    let decoded = decode_html_entities(&step.raw_text);
    let normalized = normalize_whitespace(&decoded);
    let text = truncate_at_sentence(normalized, max_chars);
    if text.is_empty() {
        return;
    }
    let char_count = text.chars().count() as u32;
    out.push(StepTextRecord {
        step_number,
        text,
        char_count,
    });
}

/// Decompress gzipped tutorial HTML and extract plain text from root-level `[data-step]` elements.
///
/// Pure-Rust Cheerio replacement mirroring `packages/core/step-text-extractor.js`:
/// - Decompresses `gz_bytes` via `flate2`; returns `vec![]` on malformed gzip or invalid UTF-8.
/// - Matches ONLY root-level elements carrying a `data-step="<N>"` attribute (v1
///   `<div class="accordion-content" data-step="1">`, v2 `<section data-step="1">`, and v3
///   Hugo shortcodes `<div class="tutorial-step" data-step="1">`), suppressing nested
///   `[data-step]` elements such as validation mounts or Done buttons.
/// - Supports double-quoted, single-quoted, and Hugo-minified unquoted `data-step` attributes.
/// - Strips HTML comments and `<script>`/`<style>` inner text.
/// - Decodes named and numeric HTML entities, collapses whitespace runs to a single space,
///   trims, and truncates at a sentence boundary when `last_dot > max_chars * 0.5`.
/// - Defaults `max_chunk_chars == 0` to [`DEFAULT_MAX_CHUNK_CHARS`] (`8000`).
#[must_use]
pub fn extract_step_text(gz_bytes: &[u8], max_chunk_chars: usize) -> Vec<StepTextRecord> {
    if gz_bytes.is_empty() {
        return Vec::new();
    }

    let mut decoder = GzDecoder::new(gz_bytes);
    let mut raw_bytes = Vec::new();
    if decoder.read_to_end(&mut raw_bytes).is_err() {
        return Vec::new();
    }
    let Ok(html) = String::from_utf8(raw_bytes) else {
        return Vec::new();
    };

    let max_chars = if max_chunk_chars == 0 {
        DEFAULT_MAX_CHUNK_CHARS
    } else {
        max_chunk_chars
    };

    let bytes = html.as_bytes();
    let len = bytes.len();
    let mut pos = 0usize;
    let mut active_step: Option<ActiveStep> = None;
    let mut out: Vec<StepTextRecord> = Vec::new();

    while pos < len {
        // Fast-forward plain text up to the next '<'.
        let text_start = pos;
        while pos < len && bytes[pos] != b'<' {
            pos += 1;
        }
        if pos > text_start
            && let Some(step) = active_step.as_mut()
        {
            step.raw_text.push_str(&html[text_start..pos]);
        }
        if pos >= len {
            break;
        }

        // Now bytes[pos] == b'<'.
        if pos + 1 >= len {
            if let Some(step) = active_step.as_mut() {
                step.raw_text.push('<');
            }
            break;
        }

        let next_byte = bytes[pos + 1];

        // HTML comment `<!-- ... -->` or declaration `<!...>` / processing instruction `<?...?>`.
        if next_byte == b'!' {
            if bytes[pos..].starts_with(b"<!--") {
                if let Some(rel) = html[pos + 4..].find("-->") {
                    pos = pos + 4 + rel + 3;
                } else {
                    pos = len;
                }
            } else if let Some(rel) = html[pos + 2..].find('>') {
                pos = pos + 2 + rel + 1;
            } else {
                pos = len;
            }
            continue;
        }
        if next_byte == b'?' {
            if let Some(rel) = html[pos + 2..].find('>') {
                pos = pos + 2 + rel + 1;
            } else {
                pos = len;
            }
            continue;
        }

        // Closing tag `</tag>`
        if next_byte == b'/' {
            let name_start = pos + 2;
            let mut name_end = name_start;
            while name_end < len
                && (bytes[name_end].is_ascii_alphanumeric()
                    || bytes[name_end] == b'-'
                    || bytes[name_end] == b':')
            {
                name_end += 1;
            }
            let close_name = html[name_start..name_end].to_ascii_lowercase();
            let mut end = name_end;
            while end < len && bytes[end] != b'>' {
                end += 1;
            }
            pos = if end < len { end + 1 } else { len };

            let mut should_close = false;
            if let Some(step) = active_step.as_mut()
                && step.tag_name == close_name
            {
                step.same_tag_depth = step.same_tag_depth.saturating_sub(1);
                if step.same_tag_depth == 0 {
                    should_close = true;
                }
            }
            if should_close && let Some(finished) = active_step.take() {
                finalize_step(finished, max_chars, &mut out);
            }
            continue;
        }

        // Opening tag `<tag ...>`
        if next_byte.is_ascii_alphabetic() {
            let parsed = parse_open_tag(&html, pos);
            pos = parsed.next_pos;

            if is_raw_skip_element(&parsed.tag_name) {
                if !parsed.self_closing {
                    pos = skip_raw_text_element(bytes, pos, &parsed.tag_name);
                }
                continue;
            }

            let closes_immediately = parsed.self_closing || is_void_html_element(&parsed.tag_name);

            if let Some(step) = active_step.as_mut() {
                // Inside an active root `[data-step]`: never start a nested step record,
                // only maintain same-tag nesting depth for matching non-void opening tags.
                if !closes_immediately && step.tag_name == parsed.tag_name {
                    step.same_tag_depth += 1;
                }
            } else if parsed.has_data_step && !closes_immediately {
                let step_number = parsed
                    .data_step_value
                    .as_deref()
                    .and_then(parse_step_number);
                active_step = Some(ActiveStep {
                    tag_name: parsed.tag_name,
                    step_number,
                    same_tag_depth: 1,
                    raw_text: String::new(),
                });
            }
            continue;
        }

        // Lone '<' in text content (e.g. `a < b`).
        if let Some(step) = active_step.as_mut() {
            step.raw_text.push('<');
        }
        pos += 1;
    }

    if let Some(unfinished) = active_step.take() {
        finalize_step(unfinished, max_chars, &mut out);
    }

    out
}

// =============================================================================
// Streaming W3C SPARQL 1.1 JSON Results -> Explore Graph parser
// =============================================================================

/// Mapping rule from a knowledge-graph IRI tail segment (e.g. `"tutorial/"`)
/// to its canonical entity type (e.g. `"tutorial"`) and short node-ID prefix (e.g. `"t"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExploreIriSegment {
    /// Tail segment immediately following `iri_prefix` (e.g. `"tutorial/"`).
    pub segment: String,
    /// Canonical entity type emitted on [`ExploreGraphNode::entity_type`].
    pub entity_type: String,
    /// Short node-ID prefix used to build `"<short>:<slug>"` IDs (e.g. `"t"`).
    pub short_prefix: String,
}

/// Deduplicated graph node emitted by [`parse_sparql_explore_graph`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExploreGraphNode {
    /// Canonical compact node ID in `"<short_prefix>:<slug>"` form.
    pub id: String,
    /// Canonical entity type (serialized as `"type"` in JSON / JS).
    #[serde(rename = "type")]
    pub entity_type: String,
    /// Entity slug extracted from the IRI tail.
    pub slug: String,
    /// Display label resolved from `Name`/`Title`/`Label` bindings (falling back to `slug`).
    pub label: String,
}

/// Deduplicated directed graph edge emitted by [`parse_sparql_explore_graph`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExploreGraphEdge {
    /// Subject node ID (`"<short>:<slug>"`).
    pub s: String,
    /// Short predicate name (with `iri_prefix` stripped when present).
    pub p: String,
    /// Object node ID (`"<short>:<slug>"`).
    pub o: String,
}

/// Result of [`parse_sparql_explore_graph`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExploreGraphOutput {
    /// Deduplicated graph nodes in first-seen order.
    pub nodes: Vec<ExploreGraphNode>,
    /// Deduplicated directed edges in first-seen order.
    pub edges: Vec<ExploreGraphEdge>,
    /// Count of non-empty SPARQL bindings whose subject or object IRI did not match
    /// `iri_prefix` + any configured [`ExploreIriSegment`].
    pub dropped_bindings: u32,
}

struct CowStrSeed;

impl<'de> DeserializeSeed<'de> for CowStrSeed {
    type Value = Option<Cow<'de, str>>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        struct OptStrVisitor;

        impl<'de> Visitor<'de> for OptStrVisitor {
            type Value = Option<Cow<'de, str>>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a string or any ignorable JSON value")
            }

            fn visit_borrowed_str<E: de::Error>(self, v: &'de str) -> Result<Self::Value, E> {
                Ok(Some(Cow::Borrowed(v)))
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(Some(Cow::Owned(v.to_owned())))
            }

            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(Some(Cow::Owned(v)))
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(None)
            }

            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(None)
            }

            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(None)
            }

            fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(None)
            }

            fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(None)
            }

            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(None)
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(None)
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(None)
            }
        }

        deserializer.deserialize_any(OptStrVisitor)
    }
}

/// Extracts only the `"value"` string field from a W3C SPARQL JSON binding term object
/// (e.g. `{"type":"uri","value":"https://..."}`), ignoring `"type"`, `"datatype"`, `"xml:lang"`.
struct SparqlTermValueSeed;

impl<'de> DeserializeSeed<'de> for SparqlTermValueSeed {
    type Value = Option<Cow<'de, str>>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        struct TermVisitor;

        impl<'de> Visitor<'de> for TermVisitor {
            type Value = Option<Cow<'de, str>>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a SPARQL JSON binding term object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut val: Option<Cow<'de, str>> = None;
                while let Some(key) = map.next_key_seed(CowStrSeed)? {
                    if key.as_deref() == Some("value") {
                        val = map.next_value_seed(CowStrSeed)?;
                    } else {
                        let _ = map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(val)
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(None)
            }

            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(None)
            }

            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(None)
            }

            fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(None)
            }

            fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(None)
            }

            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(None)
            }

            fn visit_str<E: de::Error>(self, _: &str) -> Result<Self::Value, E> {
                Ok(None)
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(None)
            }
        }

        deserializer.deserialize_any(TermVisitor)
    }
}

const RDFS_LABEL_IRI: &str = "http://www.w3.org/2000/01/rdf-schema#label";

struct ExploreParseState<'a> {
    iri_prefix: &'a str,
    iri_segments: &'a [ExploreIriSegment],
    nodes: Vec<ExploreGraphNode>,
    node_idx_by_id: HashMap<String, u32>,
    edges: Vec<ExploreGraphEdge>,
    pred_id_by_str: HashMap<String, u32>,
    seen_edges: HashSet<(u32, u32, u32)>,
    /// Flat label triples (`kg:name` = 3, `kg:title` = 2, `rdfs:label` = 1) keyed by
    /// canonical node ID (`"<short>:<slug>"`). Applied after streaming finishes so
    /// label triples may arrive before or after edges without emitting orphan nodes.
    flat_labels_by_id: HashMap<String, (u8, String)>,
    dropped_bindings: u32,
}

impl<'a> ExploreParseState<'a> {
    fn label_predicate_priority(&self, p: &str) -> u8 {
        if let Some(local) = p.strip_prefix(self.iri_prefix) {
            if local == "name" {
                return 3;
            }
            if local == "title" {
                return 2;
            }
        }
        if p == RDFS_LABEL_IRI {
            return 1;
        }
        0
    }

    fn parse_entity_iri<'b>(&self, iri: &'b str) -> Option<(&'a ExploreIriSegment, &'b str)> {
        let tail = iri.strip_prefix(self.iri_prefix)?;
        for seg in self.iri_segments {
            if let Some(slug) = tail.strip_prefix(seg.segment.as_str())
                && !slug.is_empty()
            {
                return Some((seg, slug));
            }
        }
        None
    }

    fn upsert_node(&mut self, seg: &ExploreIriSegment, slug: &str, label: Option<&str>) -> u32 {
        let mut id = String::with_capacity(seg.short_prefix.len() + 1 + slug.len());
        id.push_str(&seg.short_prefix);
        id.push(':');
        id.push_str(slug);

        if let Some(&idx) = self.node_idx_by_id.get(&id) {
            if let Some(lbl) = label
                && !lbl.is_empty()
            {
                let existing = &mut self.nodes[idx as usize];
                if existing.label == existing.slug {
                    existing.label = lbl.to_owned();
                }
            }
            return idx;
        }

        let idx = u32::try_from(self.nodes.len()).unwrap_or(u32::MAX);
        let node_label = match label {
            Some(lbl) if !lbl.is_empty() => lbl.to_owned(),
            _ => slug.to_owned(),
        };
        self.node_idx_by_id.insert(id.clone(), idx);
        self.nodes.push(ExploreGraphNode {
            id,
            entity_type: seg.entity_type.clone(),
            slug: slug.to_owned(),
            label: node_label,
        });
        idx
    }

    fn intern_predicate(&mut self, pred: &str) -> u32 {
        if let Some(&id) = self.pred_id_by_str.get(pred) {
            return id;
        }
        let id = u32::try_from(self.pred_id_by_str.len()).unwrap_or(u32::MAX);
        self.pred_id_by_str.insert(pred.to_owned(), id);
        id
    }

    fn ingest_row(
        &mut self,
        s: &str,
        p: &str,
        o: &str,
        s_label: Option<&str>,
        o_label: Option<&str>,
    ) {
        // Flat label triple (`?s kg:name|kg:title|rdfs:label ?o`): record label without
        // creating an orphan node or counting as a dropped entity-to-entity binding.
        let label_prio = self.label_predicate_priority(p);
        if label_prio > 0 {
            if !o.is_empty()
                && let Some((s_seg, s_slug)) = self.parse_entity_iri(s)
            {
                let mut id = String::with_capacity(s_seg.short_prefix.len() + 1 + s_slug.len());
                id.push_str(&s_seg.short_prefix);
                id.push(':');
                id.push_str(s_slug);
                match self.flat_labels_by_id.get_mut(&id) {
                    Some((existing_prio, existing_lbl)) => {
                        if label_prio > *existing_prio {
                            *existing_prio = label_prio;
                            existing_lbl.clear();
                            existing_lbl.push_str(o);
                        }
                    }
                    None => {
                        self.flat_labels_by_id
                            .insert(id, (label_prio, o.to_owned()));
                    }
                }
            }
            return;
        }

        let Some((s_seg, s_slug)) = self.parse_entity_iri(s) else {
            if !s.is_empty() || !o.is_empty() {
                self.dropped_bindings = self.dropped_bindings.saturating_add(1);
            }
            return;
        };
        let Some((o_seg, o_slug)) = self.parse_entity_iri(o) else {
            if !s.is_empty() || !o.is_empty() {
                self.dropped_bindings = self.dropped_bindings.saturating_add(1);
            }
            return;
        };

        let s_idx = self.upsert_node(s_seg, s_slug, s_label);
        let o_idx = self.upsert_node(o_seg, o_slug, o_label);

        let pred = p.strip_prefix(self.iri_prefix).unwrap_or(p);
        let pred_id = self.intern_predicate(pred);

        if self.seen_edges.insert((s_idx, pred_id, o_idx)) {
            let s_id = self.nodes[s_idx as usize].id.clone();
            let o_id = self.nodes[o_idx as usize].id.clone();
            self.edges.push(ExploreGraphEdge {
                s: s_id,
                p: pred.to_owned(),
                o: o_id,
            });
        }
    }
}

struct BindingRowSeed<'s, 'a> {
    state: &'s mut ExploreParseState<'a>,
}

impl<'de, 's, 'a> DeserializeSeed<'de> for BindingRowSeed<'s, 'a> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        struct BindingRowVisitor<'s, 'a> {
            state: &'s mut ExploreParseState<'a>,
        }

        impl<'de, 's, 'a> Visitor<'de> for BindingRowVisitor<'s, 'a> {
            type Value = ();

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a SPARQL JSON binding row object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
                let mut s: Option<Cow<'de, str>> = None;
                let mut p: Option<Cow<'de, str>> = None;
                let mut o: Option<Cow<'de, str>> = None;
                let mut s_name: Option<Cow<'de, str>> = None;
                let mut s_title: Option<Cow<'de, str>> = None;
                let mut s_label: Option<Cow<'de, str>> = None;
                let mut o_name: Option<Cow<'de, str>> = None;
                let mut o_title: Option<Cow<'de, str>> = None;
                let mut o_label: Option<Cow<'de, str>> = None;

                while let Some(key) = map.next_key_seed(CowStrSeed)? {
                    match key.as_deref() {
                        Some("s") => s = map.next_value_seed(SparqlTermValueSeed)?,
                        Some("p") => p = map.next_value_seed(SparqlTermValueSeed)?,
                        Some("o") => o = map.next_value_seed(SparqlTermValueSeed)?,
                        Some("sName") => s_name = map.next_value_seed(SparqlTermValueSeed)?,
                        Some("sTitle") => s_title = map.next_value_seed(SparqlTermValueSeed)?,
                        Some("sLabel") => s_label = map.next_value_seed(SparqlTermValueSeed)?,
                        Some("oName") => o_name = map.next_value_seed(SparqlTermValueSeed)?,
                        Some("oTitle") => o_title = map.next_value_seed(SparqlTermValueSeed)?,
                        Some("oLabel") => o_label = map.next_value_seed(SparqlTermValueSeed)?,
                        _ => {
                            let _ = map.next_value::<IgnoredAny>()?;
                        }
                    }
                }

                fn pick_label<'b>(
                    a: &'b Option<Cow<'_, str>>,
                    b: &'b Option<Cow<'_, str>>,
                    c: &'b Option<Cow<'_, str>>,
                ) -> Option<&'b str> {
                    for candidate in [a.as_deref(), b.as_deref(), c.as_deref()] {
                        if let Some(v) = candidate
                            && !v.is_empty()
                        {
                            return Some(v);
                        }
                    }
                    None
                }

                let s_str = s.as_deref().unwrap_or("");
                let p_str = p.as_deref().unwrap_or("");
                let o_str = o.as_deref().unwrap_or("");
                let resolved_s_label = pick_label(&s_name, &s_title, &s_label);
                let resolved_o_label = pick_label(&o_name, &o_title, &o_label);

                self.state
                    .ingest_row(s_str, p_str, o_str, resolved_s_label, resolved_o_label);
                Ok(())
            }

            fn visit_unit<E: de::Error>(self) -> Result<(), E> {
                Ok(())
            }

            fn visit_none<E: de::Error>(self) -> Result<(), E> {
                Ok(())
            }

            fn visit_bool<E: de::Error>(self, _: bool) -> Result<(), E> {
                Ok(())
            }

            fn visit_i64<E: de::Error>(self, _: i64) -> Result<(), E> {
                Ok(())
            }

            fn visit_u64<E: de::Error>(self, _: u64) -> Result<(), E> {
                Ok(())
            }

            fn visit_f64<E: de::Error>(self, _: f64) -> Result<(), E> {
                Ok(())
            }

            fn visit_str<E: de::Error>(self, _: &str) -> Result<(), E> {
                Ok(())
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(())
            }
        }

        deserializer.deserialize_any(BindingRowVisitor { state: self.state })
    }
}

struct BindingsSeqSeed<'s, 'a> {
    state: &'s mut ExploreParseState<'a>,
}

impl<'de, 's, 'a> DeserializeSeed<'de> for BindingsSeqSeed<'s, 'a> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        struct BindingsSeqVisitor<'s, 'a> {
            state: &'s mut ExploreParseState<'a>,
        }

        impl<'de, 's, 'a> Visitor<'de> for BindingsSeqVisitor<'s, 'a> {
            type Value = ();

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a SPARQL JSON bindings array")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
                while seq
                    .next_element_seed(BindingRowSeed { state: self.state })?
                    .is_some()
                {}
                Ok(())
            }

            fn visit_unit<E: de::Error>(self) -> Result<(), E> {
                Ok(())
            }

            fn visit_none<E: de::Error>(self) -> Result<(), E> {
                Ok(())
            }

            fn visit_bool<E: de::Error>(self, _: bool) -> Result<(), E> {
                Ok(())
            }

            fn visit_i64<E: de::Error>(self, _: i64) -> Result<(), E> {
                Ok(())
            }

            fn visit_u64<E: de::Error>(self, _: u64) -> Result<(), E> {
                Ok(())
            }

            fn visit_f64<E: de::Error>(self, _: f64) -> Result<(), E> {
                Ok(())
            }

            fn visit_str<E: de::Error>(self, _: &str) -> Result<(), E> {
                Ok(())
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(())
            }
        }

        deserializer.deserialize_any(BindingsSeqVisitor { state: self.state })
    }
}

struct ResultsObjSeed<'s, 'a> {
    state: &'s mut ExploreParseState<'a>,
}

impl<'de, 's, 'a> DeserializeSeed<'de> for ResultsObjSeed<'s, 'a> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        struct ResultsObjVisitor<'s, 'a> {
            state: &'s mut ExploreParseState<'a>,
        }

        impl<'de, 's, 'a> Visitor<'de> for ResultsObjVisitor<'s, 'a> {
            type Value = ();

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a SPARQL JSON results object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
                while let Some(key) = map.next_key_seed(CowStrSeed)? {
                    if key.as_deref() == Some("bindings") {
                        map.next_value_seed(BindingsSeqSeed { state: self.state })?;
                    } else {
                        let _ = map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(())
            }

            fn visit_unit<E: de::Error>(self) -> Result<(), E> {
                Ok(())
            }

            fn visit_none<E: de::Error>(self) -> Result<(), E> {
                Ok(())
            }

            fn visit_bool<E: de::Error>(self, _: bool) -> Result<(), E> {
                Ok(())
            }

            fn visit_i64<E: de::Error>(self, _: i64) -> Result<(), E> {
                Ok(())
            }

            fn visit_u64<E: de::Error>(self, _: u64) -> Result<(), E> {
                Ok(())
            }

            fn visit_f64<E: de::Error>(self, _: f64) -> Result<(), E> {
                Ok(())
            }

            fn visit_str<E: de::Error>(self, _: &str) -> Result<(), E> {
                Ok(())
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(())
            }
        }

        deserializer.deserialize_any(ResultsObjVisitor { state: self.state })
    }
}

struct RootSparqlSeed<'s, 'a> {
    state: &'s mut ExploreParseState<'a>,
}

impl<'de, 's, 'a> DeserializeSeed<'de> for RootSparqlSeed<'s, 'a> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        struct RootVisitor<'s, 'a> {
            state: &'s mut ExploreParseState<'a>,
        }

        impl<'de, 's, 'a> Visitor<'de> for RootVisitor<'s, 'a> {
            type Value = ();

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a W3C SPARQL 1.1 JSON results object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
                while let Some(key) = map.next_key_seed(CowStrSeed)? {
                    if key.as_deref() == Some("results") {
                        map.next_value_seed(ResultsObjSeed { state: self.state })?;
                    } else {
                        let _ = map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(())
            }

            fn visit_unit<E: de::Error>(self) -> Result<(), E> {
                Ok(())
            }

            fn visit_none<E: de::Error>(self) -> Result<(), E> {
                Ok(())
            }

            fn visit_bool<E: de::Error>(self, _: bool) -> Result<(), E> {
                Ok(())
            }

            fn visit_i64<E: de::Error>(self, _: i64) -> Result<(), E> {
                Ok(())
            }

            fn visit_u64<E: de::Error>(self, _: u64) -> Result<(), E> {
                Ok(())
            }

            fn visit_f64<E: de::Error>(self, _: f64) -> Result<(), E> {
                Ok(())
            }

            fn visit_str<E: de::Error>(self, _: &str) -> Result<(), E> {
                Ok(())
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(())
            }
        }

        deserializer.deserialize_any(RootVisitor { state: self.state })
    }
}

/// Stream-parse a W3C SPARQL 1.1 JSON results payload into deduplicated explore-graph
/// nodes and directed edges in O(1) per-binding scratch memory.
///
/// Designed to replace V8 `JSON.parse()` on large `EXPLORE_GRAPH_BULK` SPARQL responses
/// (where Cartesian `OPTIONAL` label bindings can produce hundreds of thousands of rows
/// and spike Node.js heap by >1 GB). Instead of materializing an intermediate JSON DOM
/// or bindings array, this function streams `results.bindings` one row at a time via
/// `serde_json::Deserializer` and deduplicates directly into compact node/edge vectors
/// using dense `u32` IDs.
///
/// Fail-open contract (matching `packages/kg/kg-explore-data.js`):
/// - Empty, non-JSON (e.g. XML), or malformed inputs return an empty [`ExploreGraphOutput`].
/// - Label resolution follows `Name -> Title -> Label -> slug` and upgrades an existing
///   node's label if a later binding provides a label while `existing.label == existing.slug`.
/// - Non-empty bindings whose subject or object IRI fails prefix/segment matching are
///   counted in `dropped_bindings`.
#[must_use]
pub fn parse_sparql_explore_graph(
    sparql_json: &str,
    iri_prefix: &str,
    iri_segments: &[ExploreIriSegment],
) -> ExploreGraphOutput {
    if sparql_json.is_empty() || iri_prefix.is_empty() || iri_segments.is_empty() {
        return ExploreGraphOutput::default();
    }

    let mut state = ExploreParseState {
        iri_prefix,
        iri_segments,
        nodes: Vec::new(),
        node_idx_by_id: HashMap::new(),
        edges: Vec::new(),
        pred_id_by_str: HashMap::new(),
        seen_edges: HashSet::new(),
        flat_labels_by_id: HashMap::new(),
        dropped_bindings: 0,
    };

    let mut de = serde_json::Deserializer::from_str(sparql_json);
    let seed = RootSparqlSeed { state: &mut state };
    if seed.deserialize(&mut de).is_err() || de.end().is_err() {
        return ExploreGraphOutput::default();
    }

    // Apply flat label triples (kg:name > kg:title > rdfs:label) to edge-participating
    // nodes whose label still equals their raw slug.
    if !state.flat_labels_by_id.is_empty() {
        for node in &mut state.nodes {
            if node.label == node.slug
                && let Some((_, lbl)) = state.flat_labels_by_id.get(&node.id)
                && !lbl.is_empty()
            {
                node.label.clone_from(lbl);
            }
        }
    }

    ExploreGraphOutput {
        nodes: state.nodes,
        edges: state.edges,
        dropped_bindings: state.dropped_bindings,
    }
}

// =============================================================================
// Off-heap pairwise cosine similarity near-duplicate detector
// =============================================================================

/// A pair of vector indices `(i, j)` with `i < j` whose cosine similarity strictly
/// exceeded `threshold` in [`find_near_duplicates`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NearDuplicatePair {
    /// Index of the first vector in the input flat buffer (`0 <= i < j < n`).
    pub i: u32,
    /// Index of the second vector in the input flat buffer.
    pub j: u32,
    /// Cosine similarity in `[-1.0, 1.0]`.
    pub similarity: f64,
}

/// Pairwise near-duplicate cosine similarity scan over a flat contiguous `f32` matrix
/// of `n` vectors of dimension `dim` (`flat_vectors.len() == n * dim`).
///
/// Mirrors `packages/kg/kg-similarity.js#findNearDuplicates`:
/// - Pre-normalizes every non-zero vector to unit L2 length in a contiguous off-heap
///   `Vec<f32>` so inner-loop cosine similarity reduces to a pure SIMD-auto-vectorizable
///   dot product (`sum(a[k] * b[k])`).
/// - Zero-norm vectors yield similarity `0.0` (never matched against any positive threshold).
/// - Emits all unordered pairs `(i, j)` with `i < j` and `sim > threshold`, sorted
///   deterministically by `(similarity DESC, i ASC, j ASC)`.
#[must_use]
pub fn find_near_duplicates(
    flat_vectors: &[f32],
    dim: usize,
    threshold: f64,
) -> Vec<NearDuplicatePair> {
    if dim == 0 || flat_vectors.len() < dim * 2 || !flat_vectors.len().is_multiple_of(dim) {
        return Vec::new();
    }
    let n = flat_vectors.len() / dim;
    if n < 2 {
        return Vec::new();
    }

    // Pre-normalize all vectors into contiguous L2-unit slices.
    let mut normalized = vec![0.0f32; flat_vectors.len()];
    let mut valid = vec![false; n];

    for idx in 0..n {
        let src = &flat_vectors[idx * dim..(idx + 1) * dim];
        let mut norm_sq = 0.0f64;
        for &v in src {
            let vf = f64::from(v);
            norm_sq += vf * vf;
        }
        if norm_sq > 0.0 && norm_sq.is_finite() {
            let inv_norm = (1.0 / norm_sq.sqrt()) as f32;
            let dst = &mut normalized[idx * dim..(idx + 1) * dim];
            for (d, &s) in dst.iter_mut().zip(src.iter()) {
                *d = s * inv_norm;
            }
            valid[idx] = true;
        }
    }

    let threshold_f32 = threshold as f32;
    let mut out: Vec<NearDuplicatePair> = Vec::new();

    for i in 0..n {
        if !valid[i] {
            continue;
        }
        let a = &normalized[i * dim..(i + 1) * dim];
        for j in (i + 1)..n {
            if !valid[j] {
                continue;
            }
            let b = &normalized[j * dim..(j + 1) * dim];
            // 4-way accumulator split encourages LLVM SIMD FMA auto-vectorization.
            let mut acc0 = 0.0f32;
            let mut acc1 = 0.0f32;
            let mut acc2 = 0.0f32;
            let mut acc3 = 0.0f32;
            let chunks = dim / 4;
            let base_end = chunks * 4;
            for c in 0..chunks {
                let k = c * 4;
                acc0 += a[k] * b[k];
                acc1 += a[k + 1] * b[k + 1];
                acc2 += a[k + 2] * b[k + 2];
                acc3 += a[k + 3] * b[k + 3];
            }
            let mut dot = (acc0 + acc1) + (acc2 + acc3);
            for k in base_end..dim {
                dot += a[k] * b[k];
            }
            // Fast pre-filter in f32 (with small margin for rounding), then confirm in f64
            // against the original vectors' exact dot/norm only for hits above threshold.
            if dot > threshold_f32 - 1e-4 {
                let raw_a = &flat_vectors[i * dim..(i + 1) * dim];
                let raw_b = &flat_vectors[j * dim..(j + 1) * dim];
                let mut d64 = 0.0f64;
                let mut na64 = 0.0f64;
                let mut nb64 = 0.0f64;
                for (&x, &y) in raw_a.iter().zip(raw_b.iter()) {
                    let xf = f64::from(x);
                    let yf = f64::from(y);
                    d64 += xf * yf;
                    na64 += xf * xf;
                    nb64 += yf * yf;
                }
                let denom = na64.sqrt() * nb64.sqrt();
                let sim = if denom == 0.0 { 0.0 } else { d64 / denom };
                if sim > threshold {
                    out.push(NearDuplicatePair {
                        i: u32::try_from(i).unwrap_or(u32::MAX),
                        j: u32::try_from(j).unwrap_or(u32::MAX),
                        similarity: sim,
                    });
                }
            }
        }
    }

    out.sort_by(|a, b| {
        b.similarity
            .partial_cmp(&a.similarity)
            .unwrap_or(Ordering::Equal)
            .then_with(|| a.i.cmp(&b.i))
            .then_with(|| a.j.cmp(&b.j))
    });
    out
}

// =============================================================================
// Off-heap bounded undirected BFS shortest-path over Explore Graph
// =============================================================================

/// Connected shortest path returned by [`find_explore_bfs_path`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExploreBfsPath {
    /// Ordered vertices from `from_id` to `to_id` inclusive.
    pub vertices: Vec<ExploreGraphNode>,
    /// Ordered connecting edges between consecutive vertices.
    pub edges: Vec<ExploreGraphEdge>,
}

/// Default maximum BFS hop depth (matches `MAX_BFS_DEPTH` in `srv/lib/graph-path-route.js`).
pub const DEFAULT_EXPLORE_BFS_MAX_DEPTH: usize = 6;

/// Bounded undirected BFS shortest-path over an explore graph (`nodes` + `edges`) using
/// dense `u32` adjacency arrays off the Node.js V8 heap.
///
/// Mirrors `srv/lib/graph-path-route.js#findBfsPath`:
/// - Resolves `from_id` and `to_id` by exact match first, falling back to ASCII lowercase.
/// - Returns `None` when either endpoint is missing, endpoints are identical, or no walk
///   exists within `max_depth` hops.
/// - Skips intermediate vertices whose `entity_type` is in `skip_transit_types` (e.g.
///   `["tag", "category"]`), while still allowing those types as explicit endpoints.
#[must_use]
pub fn find_explore_bfs_path(
    nodes: &[ExploreGraphNode],
    edges: &[ExploreGraphEdge],
    from_id: &str,
    to_id: &str,
    max_depth: usize,
    skip_transit_types: &[&str],
) -> Option<ExploreBfsPath> {
    if nodes.is_empty() || edges.is_empty() || from_id.is_empty() || to_id.is_empty() {
        return None;
    }
    let depth_limit = if max_depth == 0 {
        DEFAULT_EXPLORE_BFS_MAX_DEPTH
    } else {
        max_depth
    };

    let mut idx_by_id: HashMap<&str, u32> = HashMap::with_capacity(nodes.len());
    let mut idx_by_lower: HashMap<String, u32> = HashMap::with_capacity(nodes.len());
    for (idx, n) in nodes.iter().enumerate() {
        let Ok(u) = u32::try_from(idx) else {
            continue;
        };
        idx_by_id.insert(n.id.as_str(), u);
        idx_by_lower.entry(n.id.to_ascii_lowercase()).or_insert(u);
    }

    let start = idx_by_id
        .get(from_id)
        .copied()
        .or_else(|| idx_by_lower.get(&from_id.to_ascii_lowercase()).copied())?;
    let end = idx_by_id
        .get(to_id)
        .copied()
        .or_else(|| idx_by_lower.get(&to_id.to_ascii_lowercase()).copied())?;

    if start == end {
        return None;
    }

    let mut adj: Vec<Vec<(u32, u32)>> = vec![Vec::new(); nodes.len()];
    for (e_idx, e) in edges.iter().enumerate() {
        let (Some(&u), Some(&v), Ok(ei)) = (
            idx_by_id.get(e.s.as_str()),
            idx_by_id.get(e.o.as_str()),
            u32::try_from(e_idx),
        ) else {
            continue;
        };
        adj[u as usize].push((v, ei));
        adj[v as usize].push((u, ei));
    }

    let is_transit_hub: Vec<bool> = nodes
        .iter()
        .map(|n| skip_transit_types.contains(&n.entity_type.as_str()))
        .collect();

    let mut visited = vec![false; nodes.len()];
    // parent[node] = (prev_node, edge_idx)
    let mut parent: Vec<Option<(u32, u32)>> = vec![None; nodes.len()];
    let mut queue: Vec<(u32, usize)> = Vec::with_capacity(256);

    visited[start as usize] = true;
    queue.push((start, 0));

    let mut head = 0usize;
    while head < queue.len() {
        let (cur, depth) = queue[head];
        head += 1;
        if depth >= depth_limit {
            continue;
        }
        for &(nb, edge_idx) in &adj[cur as usize] {
            if visited[nb as usize] {
                continue;
            }
            if nb != end && is_transit_hub[nb as usize] {
                continue;
            }
            visited[nb as usize] = true;
            parent[nb as usize] = Some((cur, edge_idx));
            if nb == end {
                let mut rev_verts: Vec<u32> = vec![end];
                let mut rev_edges: Vec<u32> = Vec::new();
                let mut walk = end;
                while let Some((prev, ei)) = parent[walk as usize] {
                    rev_edges.push(ei);
                    rev_verts.push(prev);
                    walk = prev;
                }
                rev_verts.reverse();
                rev_edges.reverse();
                let path_vertices = rev_verts
                    .into_iter()
                    .map(|vi| {
                        let n = &nodes[vi as usize];
                        ExploreGraphNode {
                            id: n.id.clone(),
                            entity_type: n.entity_type.clone(),
                            slug: n.slug.clone(),
                            label: if n.label.is_empty() {
                                n.slug.clone()
                            } else {
                                n.label.clone()
                            },
                        }
                    })
                    .collect();
                let path_edges = rev_edges
                    .into_iter()
                    .map(|ei| edges[ei as usize].clone())
                    .collect();
                return Some(ExploreBfsPath {
                    vertices: path_vertices,
                    edges: path_edges,
                });
            }
            queue.push((nb, depth + 1));
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::GzEncoder;

    use super::*;

    fn gzip_str(s: &str) -> Vec<u8> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(s.as_bytes()).expect("write gzip");
        enc.finish().expect("finish gzip")
    }

    // -------------------------------------------------------------------------
    // aggregate_co_completions
    // -------------------------------------------------------------------------

    #[test]
    fn co_completions_empty_and_single_slug_return_empty() {
        assert!(aggregate_co_completions(&[], 20).is_empty());

        let single = vec![
            ("u1".into(), "slug-a".into()),
            ("u1".into(), "slug-a".into()),
            ("u2".into(), "slug-b".into()),
        ];
        assert!(aggregate_co_completions(&single, 20).is_empty());
    }

    #[test]
    fn co_completions_deduplicates_per_user_and_emits_symmetric_pairs() {
        let records = vec![
            // u1 completed A (twice!) and B -> counts once for (A, B)
            ("u1".into(), "slug-a".into()),
            ("u1".into(), "slug-a".into()),
            ("u1".into(), "slug-b".into()),
            // u2 completed A, B, C
            ("u2".into(), "slug-a".into()),
            ("u2".into(), "slug-b".into()),
            ("u2".into(), "slug-c".into()),
        ];

        let rows = aggregate_co_completions(&records, 0);
        assert_eq!(
            rows,
            vec![
                CoCompletionRow {
                    source_slug: "slug-a".into(),
                    target_slug: "slug-b".into(),
                    score: 2,
                },
                CoCompletionRow {
                    source_slug: "slug-a".into(),
                    target_slug: "slug-c".into(),
                    score: 1,
                },
                CoCompletionRow {
                    source_slug: "slug-b".into(),
                    target_slug: "slug-a".into(),
                    score: 2,
                },
                CoCompletionRow {
                    source_slug: "slug-b".into(),
                    target_slug: "slug-c".into(),
                    score: 1,
                },
                CoCompletionRow {
                    source_slug: "slug-c".into(),
                    target_slug: "slug-a".into(),
                    score: 1,
                },
                CoCompletionRow {
                    source_slug: "slug-c".into(),
                    target_slug: "slug-b".into(),
                    score: 1,
                },
            ]
        );
    }

    #[test]
    fn co_completions_respects_top_n_and_deterministic_tie_break() {
        // u1 completed hub + z, y, x, a -> all have score 1 against hub
        // u2 completed hub + y -> y has score 2 against hub
        let records = vec![
            ("u1".into(), "hub".into()),
            ("u1".into(), "z-slug".into()),
            ("u1".into(), "y-slug".into()),
            ("u1".into(), "x-slug".into()),
            ("u1".into(), "a-slug".into()),
            ("u2".into(), "hub".into()),
            ("u2".into(), "y-slug".into()),
        ];

        let rows = aggregate_co_completions(&records, 2);
        let hub_rows: Vec<&CoCompletionRow> =
            rows.iter().filter(|r| r.source_slug == "hub").collect();
        assert_eq!(hub_rows.len(), 2);
        assert_eq!(hub_rows[0].target_slug, "y-slug");
        assert_eq!(hub_rows[0].score, 2);
        // Tie at score 1 broken alphabetically: a-slug beats x-slug & z-slug
        assert_eq!(hub_rows[1].target_slug, "a-slug");
        assert_eq!(hub_rows[1].score, 1);
    }

    // -------------------------------------------------------------------------
    // compute_pagerank
    // -------------------------------------------------------------------------

    #[test]
    fn pagerank_empty_graph_converges_immediately() {
        let out = compute_pagerank(&[], &[], PageRankConfig::default());
        assert!(out.scores.is_empty());
        assert_eq!(out.iterations, 0);
        assert!(out.converged);
    }

    #[test]
    fn pagerank_hub_and_spoke_ranks_hub_highest() {
        let vertices: Vec<String> = vec![
            "hub".into(),
            "s1".into(),
            "s2".into(),
            "s3".into(),
            "s4".into(),
            "s5".into(),
        ];
        let edges: Vec<(String, String)> = vec![
            ("hub".into(), "s1".into()),
            ("hub".into(), "s2".into()),
            ("hub".into(), "s3".into()),
            ("hub".into(), "s4".into()),
            ("hub".into(), "s5".into()),
        ];

        let out = compute_pagerank(&vertices, &edges, PageRankConfig::default());
        assert!(out.converged);
        assert!(out.iterations > 0 && out.iterations <= 100);

        let sum: f64 = out.scores.iter().map(|s| s.score).sum();
        assert!((sum - 1.0).abs() < 1e-9, "sum was {sum}");

        let hub_score = out.scores[0].score;
        for spoke in &out.scores[1..] {
            assert!(
                hub_score > spoke.score * 3.0,
                "hub ({hub_score}) should outrank spoke ({})",
                spoke.score
            );
        }
    }

    #[test]
    fn pagerank_dangling_node_and_self_loops_and_orphans_preserve_mass() {
        let vertices: Vec<String> = vec![
            "a".into(),
            "b".into(),
            "isolated".into(),
            "isolated2".into(),
        ];
        let edges: Vec<(String, String)> = vec![
            ("a".into(), "b".into()),
            ("a".into(), "a".into()),       // self-loop (ignored)
            ("a".into(), "missing".into()), // orphan (ignored)
            ("ghost".into(), "b".into()),   // orphan (ignored)
        ];

        let out = compute_pagerank(&vertices, &edges, PageRankConfig::default());
        assert!(out.converged);

        let sum: f64 = out.scores.iter().map(|s| s.score).sum();
        assert!(
            (sum - 1.0).abs() < 1e-9,
            "probability mass leaked: sum = {sum}"
        );
        // Symmetric connected pair should have equal scores; isolated pair equal scores.
        assert!((out.scores[0].score - out.scores[1].score).abs() < 1e-12);
        assert!((out.scores[2].score - out.scores[3].score).abs() < 1e-12);
        assert!(out.scores[0].score > out.scores[2].score);
    }

    // -------------------------------------------------------------------------
    // compute_wcc
    // -------------------------------------------------------------------------

    #[test]
    fn wcc_empty_graph() {
        let out = compute_wcc(&[], &[]);
        assert!(out.components.is_empty());
        assert_eq!(out.component_count, 0);
    }

    #[test]
    fn wcc_multiple_components_singletons_and_sanitization() {
        let vertices: Vec<String> = vec![
            "c1".into(),
            "c2".into(),
            "c3".into(),
            "d1".into(),
            "d2".into(),
            "solo".into(),
        ];
        let edges: Vec<(String, String)> = vec![
            ("c1".into(), "c2".into()),
            ("c2".into(), "c3".into()),
            ("d2".into(), "d1".into()),
            ("solo".into(), "solo".into()),    // self-loop (ignored)
            ("solo".into(), "unknown".into()), // orphan (ignored)
            ("ghost1".into(), "ghost2".into()),
        ];

        let out = compute_wcc(&vertices, &edges);
        assert_eq!(out.component_count, 3);
        assert_eq!(out.components.len(), 6);

        let by_key: HashMap<&str, &WccAssignment> = out
            .components
            .iter()
            .map(|c| (c.vertex_key.as_str(), c))
            .collect();

        // Component {c1, c2, c3} -> size 3, identical component_id
        assert_eq!(by_key["c1"].component_size, 3);
        assert_eq!(by_key["c2"].component_size, 3);
        assert_eq!(by_key["c3"].component_size, 3);
        assert_eq!(by_key["c1"].component_id, by_key["c2"].component_id);
        assert_eq!(by_key["c2"].component_id, by_key["c3"].component_id);

        // Component {d1, d2} -> size 2, distinct from c-component
        assert_eq!(by_key["d1"].component_size, 2);
        assert_eq!(by_key["d2"].component_size, 2);
        assert_eq!(by_key["d1"].component_id, by_key["d2"].component_id);
        assert_ne!(by_key["d1"].component_id, by_key["c1"].component_id);

        // Isolated singleton {solo} -> size 1, own component_id
        assert_eq!(by_key["solo"].component_size, 1);
        assert_eq!(by_key["solo"].component_id, "solo");
    }

    // -------------------------------------------------------------------------
    // extract_step_text
    // -------------------------------------------------------------------------

    #[test]
    fn extract_step_text_v1_and_v2_and_unquoted_attributes() {
        let html = r#"<!DOCTYPE html>
<html><body>
  <h1>Title outside steps</h1>
  <div class="accordion-content" data-step="1">
    <p>First, install the dependency:</p>
    <pre><code>npm install @sap/xsuaa</code></pre>
  </div>
  <section data-step=2>
    <h3>Bind the service</h3>
    <p>Bind the service via mta.yaml.</p>
  </section>
  <section data-step='3'>
    <p>Deploy to Cloud Foundry.</p>
  </section>
</body></html>"#;

        let steps = extract_step_text(&gzip_str(html), 0);
        assert_eq!(steps.len(), 3);
        assert_eq!(steps[0].step_number, 1);
        assert_eq!(
            steps[0].text,
            "First, install the dependency: npm install @sap/xsuaa"
        );
        assert_eq!(steps[0].char_count as usize, steps[0].text.chars().count());

        assert_eq!(steps[1].step_number, 2);
        assert_eq!(
            steps[1].text,
            "Bind the service Bind the service via mta.yaml."
        );

        assert_eq!(steps[2].step_number, 3);
        assert_eq!(steps[2].text, "Deploy to Cloud Foundry.");
    }

    #[test]
    fn extract_step_text_ignores_nested_data_step_elements() {
        let html = r#"<!DOCTYPE html>
<html><body>
  <div id="step-1" class="tutorial-step" data-step="1">
    <div class="step-header">
      <span>Step 1</span>
      <span>Install dependency</span>
    </div>
    <div class="step-body">
      <hr class="step-divider" />
      <div class="step-content">
        <p>Run npm install @sap/xsuaa.</p>
      </div>
      <div class="step-validation-mount" data-step="1"></div>
      <div class="step-actions">
        <button data-action="mark-done" data-step="1">Done</button>
      </div>
    </div>
  </div>
  <div id="step-2" class="tutorial-step" data-step="2">
    <div class="step-body">
      <hr>
      <p>Bind the service via mta.yaml.</p>
      <div class="step-validation-mount" data-step="2"></div>
      <button data-step=2>Done</button>
    </div>
  </div>
</body></html>"#;

        let steps = extract_step_text(&gzip_str(html), 0);
        assert_eq!(steps.len(), 2);
        assert_eq!(steps[0].step_number, 1);
        assert!(steps[0].text.contains("Run npm install @sap/xsuaa."));
        assert_eq!(steps[1].step_number, 2);
        assert!(steps[1].text.contains("Bind the service via mta.yaml."));
    }

    #[test]
    fn extract_step_text_strips_script_style_comments_and_decodes_entities() {
        let html = r#"<section data-step="1">
  <!-- <div data-step="99">commented out</div> -->
  <style>.hidden { color: red; }</style>
  <p>Use &quot;CAP&quot; &amp; &lt;cds&gt; &apos;v10&#39; &#x2014; A&#38;B&nbsp;&nbsp;now.</p>
  <script>
    const fake = '<div data-step="42">should not appear</div>';
    if (1 < 2) console.log(fake);
  </script>
</section>"#;

        let steps = extract_step_text(&gzip_str(html), 0);
        assert_eq!(steps.len(), 1);
        assert_eq!(steps[0].step_number, 1);
        assert_eq!(steps[0].text, "Use \"CAP\" & <cds> 'v10' \u{2014} A&B now.");
    }

    #[test]
    fn extract_step_text_truncates_at_sentence_boundary_or_hard_cuts() {
        let sentence = "This is a sentence. ";
        let big = sentence.repeat(100);
        let html = format!("<section data-step=\"1\"><p>{big}</p></section>");

        let steps = extract_step_text(&gzip_str(&html), 120);
        assert_eq!(steps.len(), 1);
        assert!(steps[0].text.chars().count() <= 120);
        assert!(
            steps[0].text.ends_with('.'),
            "expected sentence boundary, got: {}",
            steps[0].text
        );
        assert_eq!(steps[0].char_count as usize, steps[0].text.chars().count());

        // No '.' in upper half -> hard cut + trimEnd
        let tokens = "token ".repeat(100);
        let html_no_dot = format!("<section data-step=\"1\"><p>{tokens}</p></section>");
        let hard = extract_step_text(&gzip_str(&html_no_dot), 50);
        assert_eq!(hard.len(), 1);
        assert!(hard[0].text.chars().count() <= 50);
        assert!(!hard[0].text.ends_with(' '));
        assert_eq!(hard[0].char_count as usize, hard[0].text.chars().count());
    }

    #[test]
    fn extract_step_text_handles_malformed_gzip_and_non_step_html() {
        assert!(extract_step_text(&[], 0).is_empty());
        assert!(extract_step_text(b"not valid gzip bytes", 0).is_empty());
        assert!(extract_step_text(&gzip_str("<not really html"), 0).is_empty());
        assert!(
            extract_step_text(&gzip_str("<html><body><p>Plain</p></body></html>"), 0).is_empty()
        );
        // Invalid step numbers (0, negative, non-numeric) are skipped
        let bad_nums = r#"<div data-step="0">Zero</div><div data-step="-1">Neg</div><div data-step="abc">NaN</div>"#;
        assert!(extract_step_text(&gzip_str(bad_nums), 0).is_empty());
    }

    #[test]
    fn extract_step_text_handles_minified_optional_close_tags_and_utf8_truncation() {
        // Hugo --minify omits optional </p> and </li> tags inside a root <div data-step=1>.
        let html = r#"<div data-step=1><p>First item<ul><li>One<li>Two</ul><p>Done.</div><div data-step=2><p>Second step.</div>"#;
        let steps = extract_step_text(&gzip_str(html), 0);
        assert_eq!(steps.len(), 2);
        assert_eq!(steps[0].step_number, 1);
        assert_eq!(steps[0].text, "First itemOneTwoDone.");
        assert_eq!(steps[1].step_number, 2);
        assert_eq!(steps[1].text, "Second step.");

        // Multibyte UTF-8 characters must never panic during truncation.
        let utf8_html =
            "<section data-step=\"1\"><p>SAP café — résumé. Next café sentence here.</p></section>";
        let trunc = extract_step_text(&gzip_str(utf8_html), 22);
        assert_eq!(trunc.len(), 1);
        assert_eq!(trunc[0].text, "SAP café — résumé.");
        assert_eq!(trunc[0].char_count as usize, trunc[0].text.chars().count());
    }

    #[test]
    fn pagerank_preserves_duplicate_edges_and_respects_max_iterations() {
        let vertices: Vec<String> = vec!["a".into(), "b".into(), "c".into()];
        let edges_single = vec![("a".into(), "b".into()), ("b".into(), "c".into())];
        let edges_weighted = vec![
            ("a".into(), "b".into()),
            ("a".into(), "b".into()),
            ("a".into(), "b".into()),
            ("b".into(), "c".into()),
        ];

        let r_single = compute_pagerank(&vertices, &edges_single, PageRankConfig::default());
        let r_weighted = compute_pagerank(&vertices, &edges_weighted, PageRankConfig::default());
        assert!(r_single.converged && r_weighted.converged);
        // With 3x edges between a-b, 'a' gets strictly higher rank than 'c'.
        assert!(r_weighted.scores[0].score > r_weighted.scores[2].score);
        assert!((r_single.scores[0].score - r_single.scores[2].score).abs() < 1e-12);

        let not_converged = compute_pagerank(
            &vertices,
            &edges_single,
            PageRankConfig {
                damping: 0.85,
                max_iterations: 1,
                tolerance: 1e-12,
            },
        );
        assert!(!not_converged.converged);
        assert_eq!(not_converged.iterations, 1);
    }

    // -------------------------------------------------------------------------
    // parse_sparql_explore_graph
    // -------------------------------------------------------------------------

    fn sample_iri_segments() -> Vec<ExploreIriSegment> {
        vec![
            ExploreIriSegment {
                segment: "tutorial/".into(),
                entity_type: "tutorial".into(),
                short_prefix: "t".into(),
            },
            ExploreIriSegment {
                segment: "concept/".into(),
                entity_type: "concept".into(),
                short_prefix: "c".into(),
            },
            ExploreIriSegment {
                segment: "mission/".into(),
                entity_type: "mission".into(),
                short_prefix: "m".into(),
            },
        ]
    }

    #[test]
    fn parse_sparql_explore_graph_dedups_and_resolves_label_precedence() {
        let json = r#"{
          "head": { "vars": ["s", "p", "o", "sName", "oName", "sTitle", "oTitle", "sLabel", "oLabel"] },
          "results": {
            "bindings": [
              {
                "s": { "type": "uri", "value": "https://developers.sap.com/kg/tutorial/cap-handlers" },
                "p": { "type": "uri", "value": "https://developers.sap.com/kg/teaches" },
                "o": { "type": "uri", "value": "https://developers.sap.com/kg/concept/cds-services" },
                "sLabel": { "type": "literal", "value": "Fallback Label" },
                "oName": { "type": "literal", "value": "CDS Services" }
              },
              {
                "s": { "type": "uri", "value": "https://developers.sap.com/kg/tutorial/cap-handlers" },
                "p": { "type": "uri", "value": "https://developers.sap.com/kg/teaches" },
                "o": { "type": "uri", "value": "https://developers.sap.com/kg/concept/cds-services" },
                "sTitle": { "type": "literal", "value": "Write \"CAP\" Handlers" },
                "oName": { "type": "literal", "value": "CDS Services" }
              },
              {
                "s": { "type": "uri", "value": "https://developers.sap.com/kg/tutorial/cap-upgrade" },
                "p": { "type": "uri", "value": "https://developers.sap.com/kg/partOf" },
                "o": { "type": "uri", "value": "https://developers.sap.com/kg/mission/cap-btp" }
              },
              {
                "s": { "type": "uri", "value": "https://developers.sap.com/kg/tutorial/cap-upgrade" },
                "p": { "type": "uri", "value": "https://developers.sap.com/kg/partOf" },
                "o": { "type": "uri", "value": "https://developers.sap.com/kg/mission/cap-btp" },
                "sTitle": { "type": "literal", "value": "Upgrade CAP\u2014v10" },
                "oLabel": { "type": "literal", "value": "CAP on BTP Mission" }
              },
              {
                "s": { "type": "uri", "value": "https://developers.sap.com/kg/unknown/foo" },
                "p": { "type": "uri", "value": "https://developers.sap.com/kg/teaches" },
                "o": { "type": "uri", "value": "https://developers.sap.com/kg/concept/cds-services" }
              },
              {
                "s": { "type": "uri", "value": "https://developers.sap.com/kg/tutorial/" },
                "p": { "type": "uri", "value": "https://developers.sap.com/kg/teaches" },
                "o": { "type": "uri", "value": "https://developers.sap.com/kg/concept/cds-services" }
              },
              {}
            ]
          }
        }"#;

        let out = parse_sparql_explore_graph(
            json,
            "https://developers.sap.com/kg/",
            &sample_iri_segments(),
        );

        assert_eq!(out.dropped_bindings, 2);
        assert_eq!(out.edges.len(), 2);
        assert_eq!(
            out.edges[0],
            ExploreGraphEdge {
                s: "t:cap-handlers".into(),
                p: "teaches".into(),
                o: "c:cds-services".into(),
            }
        );
        assert_eq!(
            out.edges[1],
            ExploreGraphEdge {
                s: "t:cap-upgrade".into(),
                p: "partOf".into(),
                o: "m:cap-btp".into(),
            }
        );

        let by_id: HashMap<&str, &ExploreGraphNode> =
            out.nodes.iter().map(|n| (n.id.as_str(), n)).collect();
        assert_eq!(by_id.len(), 4);
        // First row set non-slug label "Fallback Label"; second row must NOT overwrite it.
        assert_eq!(by_id["t:cap-handlers"].label, "Fallback Label");
        assert_eq!(by_id["c:cds-services"].label, "CDS Services");
        // Third row had no label (fell back to slug); fourth row upgrades both labels!
        assert_eq!(by_id["t:cap-upgrade"].label, "Upgrade CAP\u{2014}v10");
        assert_eq!(by_id["m:cap-btp"].label, "CAP on BTP Mission");
    }

    #[test]
    fn parse_sparql_explore_graph_fails_open_on_xml_empty_or_malformed_json() {
        let segs = sample_iri_segments();
        let prefix = "https://developers.sap.com/kg/";

        assert_eq!(
            parse_sparql_explore_graph("", prefix, &segs),
            ExploreGraphOutput::default()
        );
        assert_eq!(
            parse_sparql_explore_graph("<sparql><results/></sparql>", prefix, &segs),
            ExploreGraphOutput::default()
        );
        assert_eq!(
            parse_sparql_explore_graph("{\"results\":{\"bindings\":[{\"s\":", prefix, &segs),
            ExploreGraphOutput::default()
        );
        assert_eq!(
            parse_sparql_explore_graph("{\"results\":{\"bindings\":[]}} trailing", prefix, &segs),
            ExploreGraphOutput::default()
        );
        assert_eq!(
            parse_sparql_explore_graph("{\"results\":null}", prefix, &segs),
            ExploreGraphOutput::default()
        );
    }

    #[test]
    fn parse_sparql_explore_graph_preserves_external_predicate_and_label_priority_order() {
        let json = r#"{
          "results": {
            "bindings": [
              {
                "s": { "type": "uri", "value": "https://developers.sap.com/kg/tutorial/t1" },
                "p": { "type": "uri", "value": "http://www.w3.org/2000/01/rdf-schema#seeAlso" },
                "o": { "type": "uri", "value": "https://developers.sap.com/kg/concept/c1" },
                "sLabel": { "type": "literal", "value": "L3" },
                "sTitle": { "type": "literal", "value": "L2" },
                "sName": { "type": "literal", "value": "L1" },
                "oLabel": { "type": "literal", "value": "O3" },
                "oTitle": { "type": "literal", "value": "O2" }
              }
            ]
          }
        }"#;

        let out = parse_sparql_explore_graph(
            json,
            "https://developers.sap.com/kg/",
            &sample_iri_segments(),
        );
        assert_eq!(out.dropped_bindings, 0);
        assert_eq!(out.edges.len(), 1);
        assert_eq!(
            out.edges[0].p,
            "http://www.w3.org/2000/01/rdf-schema#seeAlso"
        );
        assert_eq!(out.nodes[0].label, "L1");
        assert_eq!(out.nodes[1].label, "O2");
    }

    #[test]
    fn parse_sparql_explore_graph_applies_flat_label_triples_with_priority_and_no_orphans() {
        let json = r#"{
          "results": {
            "bindings": [
              {
                "s": { "type": "uri", "value": "https://developers.sap.com/kg/concept/c1" },
                "p": { "type": "uri", "value": "http://www.w3.org/2000/01/rdf-schema#label" },
                "o": { "type": "literal", "value": "Low Priority Label" }
              },
              {
                "s": { "type": "uri", "value": "https://developers.sap.com/kg/tutorial/orphan" },
                "p": { "type": "uri", "value": "https://developers.sap.com/kg/title" },
                "o": { "type": "literal", "value": "Should Not Appear Without Edge" }
              },
              {
                "s": { "type": "uri", "value": "https://developers.sap.com/kg/tutorial/t1" },
                "p": { "type": "uri", "value": "https://developers.sap.com/kg/teaches" },
                "o": { "type": "uri", "value": "https://developers.sap.com/kg/concept/c1" }
              },
              {
                "s": { "type": "uri", "value": "https://developers.sap.com/kg/concept/c1" },
                "p": { "type": "uri", "value": "https://developers.sap.com/kg/name" },
                "o": { "type": "literal", "value": "Authoritative Concept Name" }
              },
              {
                "s": { "type": "uri", "value": "https://developers.sap.com/kg/tutorial/t1" },
                "p": { "type": "uri", "value": "https://developers.sap.com/kg/title" },
                "o": { "type": "literal", "value": "Tutorial One Title" }
              },
              {
                "s": { "type": "uri", "value": "https://developers.sap.com/kg/tutorial/t1" },
                "p": { "type": "uri", "value": "http://www.w3.org/2000/01/rdf-schema#label" },
                "o": { "type": "literal", "value": "Lower Priority Tutorial Label" }
              }
            ]
          }
        }"#;

        let out = parse_sparql_explore_graph(
            json,
            "https://developers.sap.com/kg/",
            &sample_iri_segments(),
        );

        assert_eq!(out.dropped_bindings, 0);
        assert_eq!(out.edges.len(), 1);
        assert_eq!(out.nodes.len(), 2);
        let by_id: HashMap<&str, &ExploreGraphNode> =
            out.nodes.iter().map(|n| (n.id.as_str(), n)).collect();
        assert!(!by_id.contains_key("t:orphan"));
        assert_eq!(by_id["c:c1"].label, "Authoritative Concept Name");
        assert_eq!(by_id["t:t1"].label, "Tutorial One Title");
    }

    // -------------------------------------------------------------------------
    // find_near_duplicates
    // -------------------------------------------------------------------------

    #[test]
    fn find_near_duplicates_detects_sorted_pairs_and_handles_zero_vectors() {
        // 4 vectors of dim=3:
        // v0 = [1, 0, 0]
        // v1 = [0.99, 0.141, 0]  (~0.990 similarity with v0)
        // v2 = [0, 0, 0]         (zero vector -> ignored)
        // v3 = [1, 0.01, 0]      (~0.99995 similarity with v0, ~0.9914 with v1)
        let flat = vec![
            1.0f32, 0.0, 0.0, 0.99, 0.141, 0.0, 0.0, 0.0, 0.0, 1.0, 0.01, 0.0,
        ];
        let pairs = find_near_duplicates(&flat, 3, 0.98);
        assert_eq!(pairs.len(), 3);
        // Sorted by similarity DESC: (0, 3) > (1, 3) > (0, 1)
        assert_eq!((pairs[0].i, pairs[0].j), (0, 3));
        assert!(pairs[0].similarity > 0.9999);
        assert_eq!((pairs[1].i, pairs[1].j), (1, 3));
        assert_eq!((pairs[2].i, pairs[2].j), (0, 1));

        // Invalid / empty inputs fail open with empty vec.
        assert!(find_near_duplicates(&[], 3, 0.9).is_empty());
        assert!(find_near_duplicates(&flat, 0, 0.9).is_empty());
        assert!(find_near_duplicates(&flat[..5], 3, 0.9).is_empty());
    }

    // -------------------------------------------------------------------------
    // find_explore_bfs_path
    // -------------------------------------------------------------------------

    #[test]
    fn find_explore_bfs_path_skips_transit_hubs_and_finds_shortest_walk() {
        let nodes = vec![
            ExploreGraphNode {
                id: "t:a".into(),
                entity_type: "tutorial".into(),
                slug: "a".into(),
                label: "Tutorial A".into(),
            },
            ExploreGraphNode {
                id: "x:btp".into(),
                entity_type: "tag".into(),
                slug: "btp".into(),
                label: "BTP Tag".into(),
            },
            ExploreGraphNode {
                id: "c:cds".into(),
                entity_type: "concept".into(),
                slug: "cds".into(),
                label: "CDS".into(),
            },
            ExploreGraphNode {
                id: "t:b".into(),
                entity_type: "tutorial".into(),
                slug: "b".into(),
                label: "Tutorial B".into(),
            },
        ];
        let edges = vec![
            // Shortcut through tag hub (must be skipped when tag is intermediate)
            ExploreGraphEdge {
                s: "t:a".into(),
                p: "taggedWith".into(),
                o: "x:btp".into(),
            },
            ExploreGraphEdge {
                s: "t:b".into(),
                p: "taggedWith".into(),
                o: "x:btp".into(),
            },
            // Real semantic path through concept c:cds
            ExploreGraphEdge {
                s: "t:a".into(),
                p: "teaches".into(),
                o: "c:cds".into(),
            },
            ExploreGraphEdge {
                s: "t:b".into(),
                p: "requires".into(),
                o: "c:cds".into(),
            },
        ];

        // Case-insensitive lookup + skips tag transit hub -> routes through c:cds
        let path = find_explore_bfs_path(&nodes, &edges, "T:A", "t:b", 6, &["tag", "category"])
            .expect("path exists");
        let ids: Vec<&str> = path.vertices.iter().map(|v| v.id.as_str()).collect();
        assert_eq!(ids, vec!["t:a", "c:cds", "t:b"]);
        assert_eq!(path.edges.len(), 2);

        // Tag IS allowed when explicitly requested as an endpoint
        let to_tag = find_explore_bfs_path(&nodes, &edges, "t:a", "x:btp", 6, &["tag", "category"])
            .expect("endpoint tag allowed");
        assert_eq!(to_tag.vertices.len(), 2);
        assert_eq!(to_tag.vertices[1].id, "x:btp");

        // Respects max_depth=1 (no 1-hop path from t:a to t:b)
        assert!(find_explore_bfs_path(&nodes, &edges, "t:a", "t:b", 1, &["tag"]).is_none());
        // Same endpoint returns None
        assert!(find_explore_bfs_path(&nodes, &edges, "t:a", "t:a", 6, &["tag"]).is_none());
    }
}
