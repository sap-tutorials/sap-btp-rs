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

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::io::Read;

use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};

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
}
