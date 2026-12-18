//! ReDoS-safe redirect engine with open-redirect defense, legacy AEM/Hugo catalog URL
//! normalization, O(1) pre-indexed static directory checks, and atomic hit counting.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock};

use regex::{Regex, RegexSet};
use serde::{Deserialize, Serialize};
use tracing::warn;
use url::Url;

use crate::error::{Result, XsRouterError};
use crate::matcher::expand_target;

/// A configured redirect rule (exact match or linear-time regular expression).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedirectRule {
    /// Unique identifier used for hit-counter telemetry.
    pub id: String,
    /// Incoming path (exact) or regular expression pattern (when `is_regex` is `true`).
    pub from_path: String,
    /// Target path or URL (supports `$1`/`$2` capture substitutions when `is_regex` is `true`).
    pub to_path: String,
    /// HTTP redirect status code (e.g. `301`, `302`, `307`, `308`; defaults to `301` if `0`).
    #[serde(default = "default_redirect_status")]
    pub status_code: u16,
    /// When `true`, `from_path` is compiled as a linear-time Rust regular expression.
    #[serde(default)]
    pub is_regex: bool,
}

fn default_redirect_status() -> u16 {
    301
}

/// Resolved redirect response produced by [`RedirectEngine::resolve`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedirectHit {
    /// Rule identifier when matched from a configured [`RedirectRule`] (`None` for built-in normalizers).
    pub id: Option<String>,
    /// Validated `Location` header target.
    pub location: String,
    /// HTTP redirect status code.
    pub status_code: u16,
}

/// Pre-indexed table of static directories containing an `index.html` file.
///
/// Built once at startup via [`StaticDirIndex::scan`] so `*.html -> */` catch-all checks
/// execute in O(1) memory with zero per-request `fs::metadata` syscalls.
#[derive(Debug, Clone, Default)]
pub struct StaticDirIndex {
    dirs: HashSet<String>,
}

impl StaticDirIndex {
    /// Recursively scan `static_dir` and record every directory containing `index.html`.
    pub fn scan(static_dir: impl AsRef<Path>) -> Result<Self> {
        let root = static_dir.as_ref();
        let mut dirs = HashSet::new();
        if !root.exists() {
            return Ok(Self { dirs });
        }

        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let entries = std::fs::read_dir(&dir).map_err(|source| XsRouterError::Io {
                context: format!("scanning static directory {}", dir.display()),
                source,
            })?;

            for entry_res in entries {
                let entry = entry_res.map_err(|source| XsRouterError::Io {
                    context: format!("reading entry in {}", dir.display()),
                    source,
                })?;
                let file_type = entry.file_type().map_err(|source| XsRouterError::Io {
                    context: format!("inspecting file type for {}", entry.path().display()),
                    source,
                })?;

                if file_type.is_dir() {
                    stack.push(entry.path());
                } else if file_type.is_file()
                    && entry
                        .file_name()
                        .to_str()
                        .is_some_and(|n| n.eq_ignore_ascii_case("index.html"))
                    && let Ok(rel) = dir.strip_prefix(root)
                {
                    let normalized = normalize_dir_key(rel);
                    dirs.insert(normalized);
                }
            }
        }

        Ok(Self { dirs })
    }

    /// Construct a [`StaticDirIndex`] directly from normalized directory paths (useful for tests).
    #[must_use]
    pub fn from_dirs<I, S>(paths: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let dirs = paths
            .into_iter()
            .map(|p| normalize_dir_str(p.as_ref()))
            .collect();
        Self { dirs }
    }

    /// Returns `true` if `<candidate_dir>/index.html` was indexed at startup (O(1) RAM lookup).
    #[must_use]
    pub fn contains_dir(&self, candidate_dir: &str) -> bool {
        let key = normalize_dir_str(candidate_dir);
        self.dirs.contains(&key)
    }

    /// Number of indexed directories.
    #[must_use]
    pub fn len(&self) -> usize {
        self.dirs.len()
    }

    /// Returns `true` if no directories were indexed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.dirs.is_empty()
    }
}

fn normalize_dir_key(rel: &Path) -> String {
    let mut parts = Vec::new();
    for comp in rel.components() {
        if let std::path::Component::Normal(seg) = comp {
            parts.push(seg.to_string_lossy().into_owned());
        }
    }
    if parts.is_empty() {
        "/".to_string()
    } else {
        format!("/{}/", parts.join("/"))
    }
}

fn normalize_dir_str(raw: &str) -> String {
    let trimmed = raw.trim_matches('/');
    if trimmed.is_empty() {
        "/".to_string()
    } else {
        format!("/{trimmed}/")
    }
}

/// Thread-safe atomic redirect hit counter.
#[derive(Debug, Default)]
pub struct HitCounter {
    counts: RwLock<HashMap<String, AtomicU64>>,
}

impl HitCounter {
    /// Create a hit counter pre-seeded with known rule IDs so hot-path `bump()`
    /// calls only take a shared read lock.
    #[must_use]
    pub fn with_ids<I, S>(ids: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut map = HashMap::new();
        for id in ids {
            let id = id.into();
            if !id.is_empty() {
                map.insert(id, AtomicU64::new(0));
            }
        }
        Self {
            counts: RwLock::new(map),
        }
    }

    /// Pre-seed any previously unseen rule IDs without disturbing existing pending counts.
    ///
    /// Called during hot-reloads so newly loaded redirect rules stay on the fast shared-read
    /// path in [`HitCounter::bump`] while preserving all unflushed hits across swaps.
    pub fn ensure_ids<I, S>(&self, ids: I)
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let candidates: Vec<String> = ids
            .into_iter()
            .map(Into::into)
            .filter(|id| !id.is_empty())
            .collect();
        if candidates.is_empty() {
            return;
        }
        let missing: Vec<String> = {
            let guard = self
                .counts
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            candidates
                .into_iter()
                .filter(|id| !guard.contains_key(id))
                .collect()
        };
        if missing.is_empty() {
            return;
        }
        let mut guard = self
            .counts
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for id in missing {
            guard.entry(id).or_insert_with(|| AtomicU64::new(0));
        }
    }

    /// Atomically increment the hit count for `id` (no-op if `id` is empty).
    pub fn bump(&self, id: &str) {
        if id.is_empty() {
            return;
        }
        if let Ok(guard) = self.counts.read()
            && let Some(counter) = guard.get(id)
        {
            counter.fetch_add(1, Ordering::Relaxed);
            return;
        }
        if let Ok(mut guard) = self.counts.write() {
            guard
                .entry(id.to_string())
                .or_insert_with(|| AtomicU64::new(0))
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Atomically drain all non-zero hit counts, resetting each counter to zero.
    #[must_use]
    pub fn drain_hits(&self) -> HashMap<String, u64> {
        let mut drained = HashMap::new();
        if let Ok(guard) = self.counts.read() {
            for (id, counter) in guard.iter() {
                let n = counter.swap(0, Ordering::AcqRel);
                if n > 0 {
                    drained.insert(id.clone(), n);
                }
            }
        }
        drained
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedOrigin {
    scheme: String,
    host: String,
    port: Option<u16>,
}

impl ParsedOrigin {
    fn parse(raw: &str) -> Option<Self> {
        let url = Url::parse(raw).ok()?;
        let scheme = url.scheme().to_ascii_lowercase();
        if scheme != "http" && scheme != "https" {
            return None;
        }
        let host = url.host_str()?.to_ascii_lowercase();
        Some(Self {
            scheme,
            host,
            port: url.port_or_known_default(),
        })
    }
}

/// Validate that `target` is safe against open-redirect and header-injection attacks.
///
/// Permits ONLY:
/// 1. Relative paths starting with `/` (NOT `//`, NOT `/\`, and containing no control chars or `\`).
/// 2. Absolute `http://` or `https://` URLs whose `(scheme, host, port)` origin appears in
///    `allowed_origins`.
#[must_use]
pub fn is_safe_redirect_target(target: &str, allowed_origins: &[String]) -> bool {
    let parsed: Vec<ParsedOrigin> = allowed_origins
        .iter()
        .filter_map(|o| ParsedOrigin::parse(o))
        .collect();
    is_safe_redirect_target_parsed(target, &parsed)
}

fn is_safe_redirect_target_parsed(target: &str, allowed_origins: &[ParsedOrigin]) -> bool {
    if target.is_empty() {
        return false;
    }
    if target.chars().any(|c| c.is_control() || c == '\\') {
        return false;
    }
    if target.starts_with('/') {
        // Block protocol-relative URLs (`//evil.example/phish`).
        return !target.starts_with("//");
    }

    let Some(target_origin) = ParsedOrigin::parse(target) else {
        return false;
    };
    allowed_origins
        .iter()
        .any(|allowed| allowed == &target_origin)
}

/// Normalize legacy AEM dot-delimited and pre-SSR Hugo catalog URLs to canonical paths.
///
/// - `/group.<slug>.html` -> `/tutorials/group-<slug>`
/// - `/mission.<slug>.html` -> `/tutorials/mission-<slug>`
/// - `/groups[/]` -> `/tutorial-navigator/?type=group`
/// - `/missions[/]` -> `/tutorial-navigator/?type=mission`
/// - `/groups/<slug>[.html][/]` -> `/tutorials/group-<slug>`
/// - `/missions/<slug>[.html][/]` -> `/tutorials/mission-<slug>`
///
/// Preserves query strings and lowercases slugs; returns `None` for non-matching paths
/// or non-canonical slugs.
#[must_use]
pub fn normalize_legacy_catalog_url(url: &str) -> Option<String> {
    static LEGACY_CATALOG_RE: OnceLock<Regex> = OnceLock::new();
    static LEGACY_INDEX_RE: OnceLock<Regex> = OnceLock::new();
    static LEGACY_DIR_ITEM_RE: OnceLock<Regex> = OnceLock::new();
    static VALID_SLUG_RE: OnceLock<Regex> = OnceLock::new();

    if url.is_empty() {
        return None;
    }

    let (pathname, query) = split_path_and_query(url);

    let catalog_re = LEGACY_CATALOG_RE.get_or_init(|| {
        Regex::new(r"(?i)^/(group|mission)\.([^/?#]+)\.html$").expect("valid static regex")
    });
    let valid_slug = VALID_SLUG_RE
        .get_or_init(|| Regex::new(r"^[a-z0-9][a-z0-9-]*$").expect("valid static regex"));

    if let Some(caps) = catalog_re.captures(pathname) {
        let kind = caps[1].to_ascii_lowercase();
        let slug = caps[2].to_ascii_lowercase();
        if !valid_slug.is_match(&slug) {
            return None;
        }
        return Some(append_query(&format!("/tutorials/{kind}-{slug}"), query));
    }

    let index_re = LEGACY_INDEX_RE
        .get_or_init(|| Regex::new(r"(?i)^/(group|mission)s/?$").expect("valid static regex"));
    if let Some(caps) = index_re.captures(pathname) {
        let kind = caps[1].to_ascii_lowercase();
        return Some(append_query(
            &format!("/tutorial-navigator/?type={kind}"),
            query,
        ));
    }

    let dir_re = LEGACY_DIR_ITEM_RE.get_or_init(|| {
        Regex::new(r"(?i)^/(group|mission)s/([^/?#]+?)(?:\.html)?/?$").expect("valid static regex")
    });
    if let Some(caps) = dir_re.captures(pathname) {
        let kind = caps[1].to_ascii_lowercase();
        let mut slug = caps[2].to_ascii_lowercase();
        let prefix = format!("{kind}-");
        if let Some(stripped) = slug.strip_prefix(&prefix)
            && !stripped.is_empty()
        {
            slug = stripped.to_string();
        }
        if !valid_slug.is_match(&slug) {
            return None;
        }
        return Some(append_query(&format!("/tutorials/{kind}-{slug}"), query));
    }

    None
}

fn split_path_and_query(url: &str) -> (&str, &str) {
    match url.find('?') {
        Some(idx) => (&url[..idx], &url[idx..]),
        None => (url, ""),
    }
}

fn append_query(target: &str, query: &str) -> String {
    if query.is_empty() {
        return target.to_string();
    }
    if target.contains('?') {
        format!("{target}&{}", &query[1..])
    } else {
        format!("{target}{query}")
    }
}

#[derive(Debug, Clone)]
struct CompiledExactRule {
    id: String,
    to_path: String,
    status_code: u16,
}

#[derive(Debug)]
struct CompiledRegexRule {
    id: String,
    regex: Regex,
    to_path: String,
    status_code: u16,
}

/// Linear-time, ReDoS-immune redirect resolver with open-redirect protection,
/// legacy AEM/Hugo catalog normalization, O(1) `*.html -> */` static catch-all,
/// and atomic hit counting.
#[derive(Debug)]
pub struct RedirectEngine {
    exact_rules: HashMap<String, CompiledExactRule>,
    regex_set: RegexSet,
    regex_rules: Vec<CompiledRegexRule>,
    allowed_origins: Vec<ParsedOrigin>,
    static_dirs: StaticDirIndex,
    hits: Arc<HitCounter>,
}

impl RedirectEngine {
    /// Compile redirect rules into an exact-match [`HashMap`] and a single linear-time
    /// [`RegexSet`] (guaranteed O(n) — mathematically immune to ReDoS).
    pub fn new(
        rules: Vec<RedirectRule>,
        allowed_origins: Vec<String>,
        static_dirs: StaticDirIndex,
    ) -> Result<Self> {
        let hits = Arc::new(HitCounter::default());
        Self::with_shared_hits(rules, allowed_origins, static_dirs, hits)
    }

    /// Compile redirect rules reusing an existing shared [`HitCounter`] so pending hit
    /// telemetry survives hot-reloads without losing counts.
    pub fn with_shared_hits(
        rules: Vec<RedirectRule>,
        allowed_origins: Vec<String>,
        static_dirs: StaticDirIndex,
        hits: Arc<HitCounter>,
    ) -> Result<Self> {
        let parsed_origins: Vec<ParsedOrigin> = allowed_origins
            .iter()
            .filter_map(|o| ParsedOrigin::parse(o))
            .collect();

        let mut exact_rules = HashMap::new();
        let mut regex_patterns = Vec::new();
        let mut regex_rules = Vec::new();
        let mut rule_ids = Vec::with_capacity(rules.len());

        for rule in rules {
            let status_code = if rule.status_code == 0 {
                301
            } else {
                rule.status_code
            };
            rule_ids.push(rule.id.clone());

            if rule.is_regex {
                let re = Regex::new(&rule.from_path).map_err(|source| {
                    XsRouterError::InvalidRedirectRegex {
                        id: rule.id.clone(),
                        pattern: rule.from_path.clone(),
                        source,
                    }
                })?;
                regex_patterns.push(rule.from_path);
                regex_rules.push(CompiledRegexRule {
                    id: rule.id,
                    regex: re,
                    to_path: rule.to_path,
                    status_code,
                });
            } else {
                if !is_safe_redirect_target_parsed(&rule.to_path, &parsed_origins) {
                    warn!(
                        rule_id = %rule.id,
                        to_path = %rule.to_path,
                        "ignoring exact redirect rule with unsafe target (open-redirect defense)"
                    );
                    continue;
                }
                exact_rules.insert(
                    rule.from_path,
                    CompiledExactRule {
                        id: rule.id,
                        to_path: rule.to_path,
                        status_code,
                    },
                );
            }
        }

        let regex_set = RegexSet::new(&regex_patterns).map_err(|source| {
            XsRouterError::InvalidRedirectRegex {
                id: "<RegexSet>".into(),
                pattern: "<RegexSet>".into(),
                source,
            }
        })?;

        hits.ensure_ids(rule_ids);

        Ok(Self {
            exact_rules,
            regex_set,
            regex_rules,
            allowed_origins: parsed_origins,
            static_dirs,
            hits,
        })
    }

    /// Number of active compiled redirect rules (exact + regex).
    #[must_use]
    pub fn rule_count(&self) -> usize {
        self.exact_rules.len() + self.regex_rules.len()
    }

    /// Access the underlying shared [`HitCounter`].
    #[must_use]
    pub fn hits(&self) -> &Arc<HitCounter> {
        &self.hits
    }

    /// Resolve a redirect for `path_and_query`.
    ///
    /// Evaluation order:
    /// 1. Exact configured rules (full `path_and_query`, then pathname-only preserving query)
    /// 2. Regex configured rules (lowest matching index in `RegexSet`)
    /// 3. Legacy AEM/Hugo catalog URL normalizer (`/group.<slug>.html`, `/mission.<slug>.html`, etc.)
    /// 4. Pre-indexed `*.html -> */` catch-all (O(1) RAM lookup in [`StaticDirIndex`])
    #[must_use]
    pub fn resolve(&self, path_and_query: &str) -> Option<RedirectHit> {
        let (pathname, query) = split_path_and_query(path_and_query);

        // 1. Exact rules
        if let Some(exact) = self.exact_rules.get(path_and_query) {
            if is_safe_redirect_target_parsed(&exact.to_path, &self.allowed_origins) {
                self.hits.bump(&exact.id);
                return Some(RedirectHit {
                    id: Some(exact.id.clone()),
                    location: exact.to_path.clone(),
                    status_code: exact.status_code,
                });
            }
            return None;
        }
        if !query.is_empty()
            && let Some(exact) = self.exact_rules.get(pathname)
        {
            let target = append_query(&exact.to_path, query);
            if is_safe_redirect_target_parsed(&target, &self.allowed_origins) {
                self.hits.bump(&exact.id);
                return Some(RedirectHit {
                    id: Some(exact.id.clone()),
                    location: target,
                    status_code: exact.status_code,
                });
            }
            return None;
        }

        // 2. Regex rules (linear-time RegexSet, lowest matching index)
        if let Some(idx) = self.regex_set.matches(pathname).into_iter().next() {
            let rule = &self.regex_rules[idx];
            let expanded = match rule.regex.captures(pathname) {
                Some(caps) => expand_target(&rule.to_path, &caps),
                None => rule.to_path.clone(),
            };
            let target = append_query(&expanded, query);
            if is_safe_redirect_target_parsed(&target, &self.allowed_origins) {
                self.hits.bump(&rule.id);
                return Some(RedirectHit {
                    id: Some(rule.id.clone()),
                    location: target,
                    status_code: rule.status_code,
                });
            }
            warn!(
                rule_id = %rule.id,
                expanded_target = %target,
                "blocked regex redirect producing unsafe target (open-redirect defense)"
            );
            return None;
        }

        // 3. Legacy AEM & Hugo catalog URL normalizer
        if let Some(catalog_target) = normalize_legacy_catalog_url(path_and_query)
            && is_safe_redirect_target_parsed(&catalog_target, &self.allowed_origins)
        {
            return Some(RedirectHit {
                id: None,
                location: catalog_target,
                status_code: 301,
            });
        }

        // 4. Conservative *.html -> */ catch-all backed by O(1) StaticDirIndex
        if pathname.len() > 5
            && pathname.as_bytes()[pathname.len() - 5..].eq_ignore_ascii_case(b".html")
        {
            let stem = pathname[..pathname.len() - 5].trim_end_matches('/');
            if !stem.is_empty() {
                let candidate = format!("{stem}/");
                if self.static_dirs.contains_dir(&candidate) {
                    let target = append_query(&candidate, query);
                    if is_safe_redirect_target_parsed(&target, &self.allowed_origins) {
                        return Some(RedirectHit {
                            id: None,
                            location: target,
                            status_code: 301,
                        });
                    }
                }
            }
        }

        None
    }

    /// Manually increment a hit counter entry.
    pub fn bump(&self, id: &str) {
        self.hits.bump(id);
    }

    /// Atomically drain accumulated hit counts since the previous drain.
    #[must_use]
    pub fn drain_hits(&self) -> HashMap<String, u64> {
        self.hits.drain_hits()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_exact_regex_and_counts_hits() {
        let rules = vec![
            RedirectRule {
                id: "r-exact".into(),
                from_path: "/old-home".into(),
                to_path: "/new-home".into(),
                status_code: 301,
                is_regex: false,
            },
            RedirectRule {
                id: "r-regex".into(),
                from_path: r"^/legacy/doc/([a-z0-9-]+)$".into(),
                to_path: "/tutorials/$1".into(),
                status_code: 302,
                is_regex: true,
            },
            RedirectRule {
                id: "r-allowed-origin".into(),
                from_path: "/community-portal".into(),
                to_path: "https://community.sap.com/t5/developers".into(),
                status_code: 301,
                is_regex: false,
            },
        ];

        let engine = RedirectEngine::new(
            rules,
            vec!["https://community.sap.com".into()],
            StaticDirIndex::default(),
        )
        .unwrap();

        let hit1 = engine.resolve("/old-home?ref=nav").unwrap();
        assert_eq!(hit1.location, "/new-home?ref=nav");
        assert_eq!(hit1.status_code, 301);
        assert_eq!(hit1.id.as_deref(), Some("r-exact"));

        let hit2 = engine.resolve("/legacy/doc/cap-java-intro").unwrap();
        assert_eq!(hit2.location, "/tutorials/cap-java-intro");
        assert_eq!(hit2.status_code, 302);

        let hit3 = engine.resolve("/community-portal").unwrap();
        assert_eq!(hit3.location, "https://community.sap.com/t5/developers");

        let drained = engine.drain_hits();
        assert_eq!(drained.get("r-exact"), Some(&1));
        assert_eq!(drained.get("r-regex"), Some(&1));
        assert_eq!(drained.get("r-allowed-origin"), Some(&1));
        assert!(engine.drain_hits().is_empty());
    }

    #[test]
    fn blocks_open_redirects_exact_protocol_relative_and_regex_capture() {
        let rules = vec![
            RedirectRule {
                id: "evil-abs".into(),
                from_path: "/phish".into(),
                to_path: "https://evil.example/phish".into(),
                status_code: 302,
                is_regex: false,
            },
            RedirectRule {
                id: "evil-proto-rel".into(),
                from_path: "/proto-rel".into(),
                to_path: "//evil.example/phish".into(),
                status_code: 302,
                is_regex: false,
            },
            RedirectRule {
                id: "evil-backslash".into(),
                from_path: "/backslash".into(),
                to_path: "/\\evil.example/phish".into(),
                status_code: 302,
                is_regex: false,
            },
            RedirectRule {
                id: "regex-sneaky".into(),
                from_path: r"^/go/(.*)$".into(),
                to_path: "/$1".into(),
                status_code: 302,
                is_regex: true,
            },
        ];

        let engine = RedirectEngine::new(
            rules,
            vec!["https://developers.sap.com".into()],
            StaticDirIndex::default(),
        )
        .unwrap();

        assert!(engine.resolve("/phish").is_none());
        assert!(engine.resolve("/proto-rel").is_none());
        assert!(engine.resolve("/backslash").is_none());
        // Regex capture `/go//evil.example` expands to `//evil.example` -> blocked!
        assert!(engine.resolve("/go//evil.example").is_none());
        // Benign regex capture `/go/tutorials/intro` expands to `/tutorials/intro` -> allowed!
        assert_eq!(
            engine.resolve("/go/tutorials/intro").unwrap().location,
            "/tutorials/intro"
        );

        assert!(!is_safe_redirect_target(
            "https://evil.example/phish",
            &["https://developers.sap.com".into()]
        ));
        assert!(is_safe_redirect_target(
            "https://developers.sap.com/tutorials",
            &["https://developers.sap.com".into()]
        ));
    }

    #[test]
    fn normalizes_legacy_aem_and_hugo_catalog_urls() {
        let engine = RedirectEngine::new(vec![], vec![], StaticDirIndex::default()).unwrap();

        let g = engine.resolve("/group.foo.html").unwrap();
        assert_eq!(g.status_code, 301);
        assert_eq!(g.location, "/tutorials/group-foo");

        let m = engine.resolve("/mission.CAP-Cloud.html?utm=1").unwrap();
        assert_eq!(m.status_code, 301);
        assert_eq!(m.location, "/tutorials/mission-cap-cloud?utm=1");

        let idx = engine.resolve("/missions/?lang=en").unwrap();
        assert_eq!(idx.location, "/tutorial-navigator/?type=mission&lang=en");

        let dir_item = engine.resolve("/groups/group-btp-setup/").unwrap();
        assert_eq!(dir_item.location, "/tutorials/group-btp-setup");

        // Embedded dot in slug is rejected so normal 404 handles it.
        assert!(engine.resolve("/group.bad.slug.html").is_none());
    }

    #[test]
    fn preindexed_static_dir_catches_html_without_per_request_fs_syscalls() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("topics").join("abap");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("index.html"), "<html>abap</html>").unwrap();

        let index = StaticDirIndex::scan(tmp.path()).unwrap();
        assert!(index.contains_dir("/topics/abap/"));
        assert!(!index.contains_dir("/topics/missing/"));

        let engine = RedirectEngine::new(vec![], vec![], index).unwrap();

        // Remove the directory from disk to prove resolution uses O(1) RAM index, NOT fs::metadata!
        std::fs::remove_dir_all(tmp.path().join("topics")).unwrap();

        let hit = engine.resolve("/topics/abap.html?v=2").unwrap();
        assert_eq!(hit.status_code, 301);
        assert_eq!(hit.location, "/topics/abap/?v=2");

        assert!(engine.resolve("/topics/missing.html").is_none());
    }
}
