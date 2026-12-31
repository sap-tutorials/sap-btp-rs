//! Pre-V8 pure-Rust GraphQL depth, complexity, and introspection guard (`[graphql_guard]`).
//!
//! Lexes and analyzes incoming GraphQL documents (`POST` JSON `{"query": "..."}`,
//! `POST` `application/graphql`, and `GET ?query=...`) BEFORE Node.js / V8 sees them,
//! rejecting queries that violate nesting depth, field complexity, or public schema
//! introspection rules with HTTP `400` and standard GraphQL error JSON
//! (`{ "errors": [{ "message": "..." }] }`).
//!
//! Mirrors `srv/lib/graphql-guard.js` in `tutorials-ims`.

use std::collections::{HashMap, HashSet};

use axum::body::Body;
use axum::extract::Request;
use axum::response::Response;
use http::header;
use http::{HeaderMap, Method, StatusCode};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::error::{CapEdgeError, Result};
use crate::json_waf::{
    BoundedBodyError, declared_content_length, is_json_content_type, path_matches_prefix,
    read_bounded_body, rebuild_buffered_request,
};

/// Default maximum GraphQL HTTP request body / query length in bytes (128 KiB).
pub const DEFAULT_GRAPHQL_MAX_BODY_BYTES: usize = 131_072;

/// Default maximum GraphQL selection-set nesting depth (matches `BASELINE_GQL_MAX_DEPTH`).
pub const DEFAULT_GRAPHQL_MAX_DEPTH: usize = 15;

/// Default maximum GraphQL field-selection complexity count (matches `BASELINE_GQL_MAX_COMPLEXITY`).
pub const DEFAULT_GRAPHQL_MAX_COMPLEXITY: usize = 1_000;

/// Hard syntax-nesting safety cap during parsing to prevent call-stack exhaustion.
const MAX_PARSE_NESTING_MARGIN: usize = 128;

/// Classification of a matched GraphQL endpoint path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GraphqlEndpointKind {
    /// Anonymous/public endpoint (subject to `block_introspection_on_public`).
    Public,
    /// Authenticated endpoint (enforces depth & complexity without blocking introspection).
    Auth,
}

/// Declarative configuration for the pre-V8 GraphQL guard (`[graphql_guard]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphqlGuardConfig {
    /// Master enable switch (default `false`).
    #[serde(default)]
    pub enabled: bool,

    /// Public GraphQL paths (e.g. `["/graphql/public"]`).
    #[serde(default)]
    pub public_paths: Vec<String>,

    /// Authenticated GraphQL paths (e.g. `["/graphql"]`).
    #[serde(default)]
    pub auth_paths: Vec<String>,

    /// Maximum accepted GraphQL request body / query size in bytes (default `131072` / 128 KiB).
    #[serde(default = "default_graphql_max_body_bytes")]
    pub max_body_bytes: usize,

    /// Maximum allowed selection-set nesting depth (default `15`).
    #[serde(default = "default_graphql_max_depth")]
    pub max_depth: usize,

    /// Maximum allowed total field-selection count per operation (default `1000`).
    #[serde(default = "default_graphql_max_complexity")]
    pub max_complexity: usize,

    /// When `true`, rejects `__schema` and `__type` fields on `public_paths` (default `false`).
    #[serde(default)]
    pub block_introspection_on_public: bool,
}

impl Default for GraphqlGuardConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            public_paths: Vec::new(),
            auth_paths: Vec::new(),
            max_body_bytes: DEFAULT_GRAPHQL_MAX_BODY_BYTES,
            max_depth: DEFAULT_GRAPHQL_MAX_DEPTH,
            max_complexity: DEFAULT_GRAPHQL_MAX_COMPLEXITY,
            block_introspection_on_public: false,
        }
    }
}

impl GraphqlGuardConfig {
    /// Validate configured paths and numeric limits.
    pub fn validate(&self) -> Result<()> {
        for p in &self.public_paths {
            if !p.starts_with('/') {
                return Err(CapEdgeError::Config(format!(
                    "graphql_guard.public_paths entries must start with '/': {p:?}"
                )));
            }
        }
        for p in &self.auth_paths {
            if !p.starts_with('/') {
                return Err(CapEdgeError::Config(format!(
                    "graphql_guard.auth_paths entries must start with '/': {p:?}"
                )));
            }
        }
        if self.max_body_bytes == 0 {
            return Err(CapEdgeError::Config(
                "graphql_guard.max_body_bytes must be greater than 0".into(),
            ));
        }
        if self.max_depth == 0 {
            return Err(CapEdgeError::Config(
                "graphql_guard.max_depth must be greater than 0".into(),
            ));
        }
        if self.max_complexity == 0 {
            return Err(CapEdgeError::Config(
                "graphql_guard.max_complexity must be greater than 0".into(),
            ));
        }
        Ok(())
    }

    /// Classify `path` against `public_paths` and `auth_paths` by longest matching prefix.
    ///
    /// Returns `None` when disabled or when `path` does not match any configured GraphQL path.
    #[must_use]
    pub fn classify_path(&self, path: &str) -> Option<GraphqlEndpointKind> {
        if !self.enabled {
            return None;
        }
        let best_public = self
            .public_paths
            .iter()
            .filter(|p| path_matches_prefix(path, p))
            .map(|p| p.trim_end_matches('/').len())
            .max();
        let best_auth = self
            .auth_paths
            .iter()
            .filter(|p| path_matches_prefix(path, p))
            .map(|p| p.trim_end_matches('/').len())
            .max();

        match (best_public, best_auth) {
            (Some(pub_len), Some(auth_len)) => {
                if pub_len >= auth_len {
                    Some(GraphqlEndpointKind::Public)
                } else {
                    Some(GraphqlEndpointKind::Auth)
                }
            }
            (Some(_), None) => Some(GraphqlEndpointKind::Public),
            (None, Some(_)) => Some(GraphqlEndpointKind::Auth),
            (None, None) => None,
        }
    }
}

/// Summary metrics returned when a GraphQL document passes [`validate_graphql_query`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GraphqlAnalysis {
    /// Maximum selection-set depth observed across all operations in the document.
    pub max_depth: usize,
    /// Maximum field-selection count observed across all operations in the document.
    pub max_complexity: usize,
}

/// Violation returned by [`validate_graphql_query`] or the HTTP GraphQL guard.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum GraphqlGuardViolation {
    /// Request body or query string exceeded `max_body_bytes`.
    #[error("GraphQL request body exceeds maximum size of {max_body_bytes} bytes.")]
    PayloadTooLarge {
        /// Configured byte ceiling.
        max_body_bytes: usize,
    },

    /// Operation selection-set nesting depth exceeded `max_depth`.
    #[error("Query exceeds maximum depth of {max_depth} (depth {observed}).")]
    MaxDepth {
        /// Configured depth ceiling.
        max_depth: usize,
        /// Observed depth (at least `max_depth + 1`).
        observed: usize,
    },

    /// Operation field-selection count exceeded `max_complexity`.
    #[error("Query exceeds maximum complexity of {max_complexity} (cost {observed}).")]
    MaxComplexity {
        /// Configured complexity ceiling.
        max_complexity: usize,
        /// Observed complexity (at least `max_complexity + 1`).
        observed: usize,
    },

    /// Blocked schema introspection field (`__schema` or `__type`) on a public endpoint.
    #[error("GraphQL introspection is not allowed on this endpoint (field '{field}').")]
    IntrospectionBlocked {
        /// Blocked introspection field name.
        field: String,
    },

    /// Lexer, parser, or HTTP envelope syntax error.
    #[error("Invalid GraphQL request: {0}")]
    InvalidRequest(String),
}

impl GraphqlGuardViolation {
    /// HTTP status code associated with this violation (`400` for GraphQL errors, `413` for size).
    #[must_use]
    pub const fn status_code(&self) -> StatusCode {
        match self {
            Self::PayloadTooLarge { .. } => StatusCode::PAYLOAD_TOO_LARGE,
            Self::MaxDepth { .. }
            | Self::MaxComplexity { .. }
            | Self::IntrospectionBlocked { .. }
            | Self::InvalidRequest(_) => StatusCode::BAD_REQUEST,
        }
    }

    /// Build a standard GraphQL error JSON response (`{ "errors": [{ "message": "..." }] }`).
    #[must_use]
    pub fn to_response(&self) -> Response {
        let payload = serde_json::json!({
            "errors": [{ "message": self.to_string() }],
        })
        .to_string();
        Response::builder()
            .status(self.status_code())
            .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
            .header(header::CACHE_CONTROL, "no-store")
            .body(Body::from(payload))
            .unwrap_or_else(|_| Response::new(Body::empty()))
    }
}

// ---------------------------------------------------------------------------
// Pure-Rust GraphQL Lexer
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token<'a> {
    Name(&'a str),
    String,
    Number,
    LBrace,
    RBrace,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Colon,
    At,
    Equals,
    Dollar,
    Bang,
    Amp,
    Pipe,
    Spread,
}

struct Lexer<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Lexer<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    fn tokenize(mut self) -> std::result::Result<Vec<Token<'a>>, GraphqlGuardViolation> {
        let mut tokens = Vec::new();
        while let Some(tok) = self.next_token()? {
            tokens.push(tok);
        }
        Ok(tokens)
    }

    fn skip_ignored(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\n' | b'\r' | b',' => {
                    self.pos += 1;
                }
                // UTF-8 BOM (EF BB BF)
                0xEF if self.bytes[self.pos..].starts_with(&[0xEF, 0xBB, 0xBF]) => {
                    self.pos += 3;
                }
                // Comment `# ...` through end of line
                b'#' => {
                    self.pos += 1;
                    while self.pos < self.bytes.len()
                        && self.bytes[self.pos] != b'\n'
                        && self.bytes[self.pos] != b'\r'
                    {
                        self.pos += 1;
                    }
                }
                _ => break,
            }
        }
    }

    fn next_token(&mut self) -> std::result::Result<Option<Token<'a>>, GraphqlGuardViolation> {
        self.skip_ignored();
        if self.pos >= self.bytes.len() {
            return Ok(None);
        }

        let b = self.bytes[self.pos];
        match b {
            b'{' => {
                self.pos += 1;
                Ok(Some(Token::LBrace))
            }
            b'}' => {
                self.pos += 1;
                Ok(Some(Token::RBrace))
            }
            b'(' => {
                self.pos += 1;
                Ok(Some(Token::LParen))
            }
            b')' => {
                self.pos += 1;
                Ok(Some(Token::RParen))
            }
            b'[' => {
                self.pos += 1;
                Ok(Some(Token::LBracket))
            }
            b']' => {
                self.pos += 1;
                Ok(Some(Token::RBracket))
            }
            b':' => {
                self.pos += 1;
                Ok(Some(Token::Colon))
            }
            b'@' => {
                self.pos += 1;
                Ok(Some(Token::At))
            }
            b'=' => {
                self.pos += 1;
                Ok(Some(Token::Equals))
            }
            b'$' => {
                self.pos += 1;
                Ok(Some(Token::Dollar))
            }
            b'!' => {
                self.pos += 1;
                Ok(Some(Token::Bang))
            }
            b'&' => {
                self.pos += 1;
                Ok(Some(Token::Amp))
            }
            b'|' => {
                self.pos += 1;
                Ok(Some(Token::Pipe))
            }
            b'.' => {
                if self.bytes[self.pos..].starts_with(b"...") {
                    self.pos += 3;
                    Ok(Some(Token::Spread))
                } else {
                    Err(GraphqlGuardViolation::InvalidRequest(format!(
                        "unexpected '.' at byte offset {}",
                        self.pos
                    )))
                }
            }
            b'"' => {
                if self.bytes[self.pos..].starts_with(b"\"\"\"") {
                    self.scan_block_string()?;
                } else {
                    self.scan_single_line_string()?;
                }
                Ok(Some(Token::String))
            }
            b'_' | b'A'..=b'Z' | b'a'..=b'z' => {
                let start = self.pos;
                self.pos += 1;
                while self.pos < self.bytes.len()
                    && (self.bytes[self.pos].is_ascii_alphanumeric()
                        || self.bytes[self.pos] == b'_')
                {
                    self.pos += 1;
                }
                Ok(Some(Token::Name(&self.src[start..self.pos])))
            }
            b'-' | b'0'..=b'9' => {
                self.scan_number()?;
                Ok(Some(Token::Number))
            }
            _ => Err(GraphqlGuardViolation::InvalidRequest(format!(
                "unexpected byte 0x{b:02x} at byte offset {}",
                self.pos
            ))),
        }
    }

    fn scan_block_string(&mut self) -> std::result::Result<(), GraphqlGuardViolation> {
        self.pos += 3; // skip opening """
        while self.pos < self.bytes.len() {
            if self.bytes[self.pos..].starts_with(b"\\\"\"\"") {
                self.pos += 4;
                continue;
            }
            if self.bytes[self.pos..].starts_with(b"\"\"\"") {
                self.pos += 3;
                return Ok(());
            }
            self.pos += 1;
        }
        Err(GraphqlGuardViolation::InvalidRequest(
            "unterminated GraphQL block string".into(),
        ))
    }

    fn scan_single_line_string(&mut self) -> std::result::Result<(), GraphqlGuardViolation> {
        self.pos += 1; // skip opening "
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b'"' => {
                    self.pos += 1;
                    return Ok(());
                }
                b'\\' => {
                    self.pos += 1;
                    if self.pos >= self.bytes.len() {
                        return Err(GraphqlGuardViolation::InvalidRequest(
                            "unterminated escape sequence in GraphQL string".into(),
                        ));
                    }
                    self.pos += 1;
                }
                b'\n' | b'\r' => {
                    return Err(GraphqlGuardViolation::InvalidRequest(
                        "unterminated single-line GraphQL string".into(),
                    ));
                }
                _ => {
                    self.pos += 1;
                }
            }
        }
        Err(GraphqlGuardViolation::InvalidRequest(
            "unterminated GraphQL string".into(),
        ))
    }

    fn scan_number(&mut self) -> std::result::Result<(), GraphqlGuardViolation> {
        if self.bytes[self.pos] == b'-' {
            self.pos += 1;
        }
        if self.pos >= self.bytes.len() || !self.bytes[self.pos].is_ascii_digit() {
            return Err(GraphqlGuardViolation::InvalidRequest(format!(
                "invalid GraphQL number at byte offset {}",
                self.pos
            )));
        }
        if self.bytes[self.pos] == b'0' {
            self.pos += 1;
            if self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                return Err(GraphqlGuardViolation::InvalidRequest(format!(
                    "invalid leading zero in GraphQL number at byte offset {}",
                    self.pos
                )));
            }
        } else {
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b'.' {
            self.pos += 1;
            if self.pos >= self.bytes.len() || !self.bytes[self.pos].is_ascii_digit() {
                return Err(GraphqlGuardViolation::InvalidRequest(format!(
                    "invalid fractional GraphQL number at byte offset {}",
                    self.pos
                )));
            }
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }
        if self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b'e' | b'E') {
            self.pos += 1;
            if self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b'+' | b'-') {
                self.pos += 1;
            }
            if self.pos >= self.bytes.len() || !self.bytes[self.pos].is_ascii_digit() {
                return Err(GraphqlGuardViolation::InvalidRequest(format!(
                    "invalid exponent in GraphQL number at byte offset {}",
                    self.pos
                )));
            }
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Minimal Selection-Set AST & Parser
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct SelectionSet<'a> {
    selections: Vec<Selection<'a>>,
}

#[derive(Debug)]
enum Selection<'a> {
    Field {
        name: &'a str,
        selection_set: Option<SelectionSet<'a>>,
    },
    InlineFragment {
        selection_set: SelectionSet<'a>,
    },
    FragmentSpread {
        name: &'a str,
    },
}

#[derive(Debug)]
struct ParsedDocument<'a> {
    operations: Vec<SelectionSet<'a>>,
    fragments: HashMap<&'a str, SelectionSet<'a>>,
}

struct Parser<'a> {
    tokens: Vec<Token<'a>>,
    pos: usize,
    configured_max_depth: usize,
    max_parse_depth: usize,
}

impl<'a> Parser<'a> {
    fn new(tokens: Vec<Token<'a>>, configured_max_depth: usize, max_parse_depth: usize) -> Self {
        Self {
            tokens,
            pos: 0,
            configured_max_depth,
            max_parse_depth,
        }
    }

    fn peek(&self) -> Option<&Token<'a>> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<Token<'a>> {
        if self.pos < self.tokens.len() {
            let tok = self.tokens[self.pos].clone();
            self.pos += 1;
            Some(tok)
        } else {
            None
        }
    }

    fn parse_document(mut self) -> std::result::Result<ParsedDocument<'a>, GraphqlGuardViolation> {
        let mut operations = Vec::new();
        let mut fragments = HashMap::new();

        if self.tokens.is_empty() {
            return Err(GraphqlGuardViolation::InvalidRequest(
                "GraphQL query document is empty".into(),
            ));
        }

        while let Some(tok) = self.peek().cloned() {
            match tok {
                Token::LBrace => {
                    // Shorthand anonymous query operation `{ ... }`.
                    let sel = self.parse_selection_set(0)?;
                    operations.push(sel);
                }
                Token::Name("query" | "mutation" | "subscription") => {
                    self.pos += 1;
                    // Optional operation name.
                    if matches!(self.peek(), Some(Token::Name(_))) {
                        self.pos += 1;
                    }
                    // Optional variable definitions `(...)`.
                    if matches!(self.peek(), Some(Token::LParen)) {
                        self.skip_balanced(Token::LParen, Token::RParen, 0)?;
                    }
                    // Optional directives `@dir(...)`.
                    self.skip_directives(0)?;
                    let sel = self.parse_selection_set(0)?;
                    operations.push(sel);
                }
                Token::Name("fragment") => {
                    self.pos += 1;
                    let frag_name = match self.next() {
                        Some(Token::Name(name)) if name != "on" => name,
                        _ => {
                            return Err(GraphqlGuardViolation::InvalidRequest(
                                "expected fragment name after 'fragment'".into(),
                            ));
                        }
                    };
                    match self.next() {
                        Some(Token::Name("on")) => {}
                        _ => {
                            return Err(GraphqlGuardViolation::InvalidRequest(format!(
                                "expected 'on' after fragment name '{frag_name}'"
                            )));
                        }
                    }
                    match self.next() {
                        Some(Token::Name(_type_cond)) => {}
                        _ => {
                            return Err(GraphqlGuardViolation::InvalidRequest(format!(
                                "expected type condition in fragment '{frag_name}'"
                            )));
                        }
                    }
                    self.skip_directives(0)?;
                    let sel = self.parse_selection_set(0)?;
                    fragments.insert(frag_name, sel);
                }
                other => {
                    return Err(GraphqlGuardViolation::InvalidRequest(format!(
                        "unexpected top-level token {other:?}"
                    )));
                }
            }
        }

        Ok(ParsedDocument {
            operations,
            fragments,
        })
    }

    fn parse_selection_set(
        &mut self,
        parse_depth: usize,
    ) -> std::result::Result<SelectionSet<'a>, GraphqlGuardViolation> {
        if parse_depth > self.max_parse_depth {
            return Err(GraphqlGuardViolation::MaxDepth {
                max_depth: self.configured_max_depth,
                observed: parse_depth,
            });
        }

        match self.next() {
            Some(Token::LBrace) => {}
            other => {
                return Err(GraphqlGuardViolation::InvalidRequest(format!(
                    "expected '{{' to start selection set, got {other:?}"
                )));
            }
        }

        let mut selections = Vec::new();
        while let Some(tok) = self.peek().cloned() {
            match tok {
                Token::RBrace => {
                    self.pos += 1;
                    return Ok(SelectionSet { selections });
                }
                Token::Spread => {
                    self.pos += 1;
                    match self.peek().cloned() {
                        Some(Token::Name("on")) => {
                            // Inline fragment with type condition: `... on Type @dir { ... }`
                            self.pos += 1;
                            match self.next() {
                                Some(Token::Name(_type_cond)) => {}
                                _ => {
                                    return Err(GraphqlGuardViolation::InvalidRequest(
                                        "expected type name after '... on'".into(),
                                    ));
                                }
                            }
                            self.skip_directives(parse_depth + 1)?;
                            let sel = self.parse_selection_set(parse_depth + 1)?;
                            selections.push(Selection::InlineFragment { selection_set: sel });
                        }
                        Some(Token::At | Token::LBrace) => {
                            // Inline fragment without type condition: `... @dir { ... }` or `... { ... }`
                            self.skip_directives(parse_depth + 1)?;
                            let sel = self.parse_selection_set(parse_depth + 1)?;
                            selections.push(Selection::InlineFragment { selection_set: sel });
                        }
                        Some(Token::Name(frag_name)) => {
                            // Named fragment spread: `...FragName @dir`
                            self.pos += 1;
                            self.skip_directives(parse_depth + 1)?;
                            selections.push(Selection::FragmentSpread { name: frag_name });
                        }
                        other => {
                            return Err(GraphqlGuardViolation::InvalidRequest(format!(
                                "unexpected token after '...': {other:?}"
                            )));
                        }
                    }
                }
                Token::Name(first_name) => {
                    self.pos += 1;
                    // Handle field alias `alias: realFieldName`.
                    let field_name = if matches!(self.peek(), Some(Token::Colon)) {
                        self.pos += 1;
                        match self.next() {
                            Some(Token::Name(real_name)) => real_name,
                            other => {
                                return Err(GraphqlGuardViolation::InvalidRequest(format!(
                                    "expected field name after alias '{first_name}:', got {other:?}"
                                )));
                            }
                        }
                    } else {
                        first_name
                    };

                    // Optional arguments `(...)`.
                    if matches!(self.peek(), Some(Token::LParen)) {
                        self.skip_balanced(Token::LParen, Token::RParen, parse_depth + 1)?;
                    }
                    // Optional directives `@dir(...)`.
                    self.skip_directives(parse_depth + 1)?;
                    // Optional nested selection set `{ ... }`.
                    let selection_set = if matches!(self.peek(), Some(Token::LBrace)) {
                        Some(self.parse_selection_set(parse_depth + 1)?)
                    } else {
                        None
                    };

                    selections.push(Selection::Field {
                        name: field_name,
                        selection_set,
                    });
                }
                other => {
                    return Err(GraphqlGuardViolation::InvalidRequest(format!(
                        "unexpected token inside selection set: {other:?}"
                    )));
                }
            }
        }

        Err(GraphqlGuardViolation::InvalidRequest(
            "unclosed GraphQL selection set (missing '}')".into(),
        ))
    }

    fn skip_directives(
        &mut self,
        parse_depth: usize,
    ) -> std::result::Result<(), GraphqlGuardViolation> {
        while matches!(self.peek(), Some(Token::At)) {
            self.pos += 1;
            match self.next() {
                Some(Token::Name(_)) => {}
                other => {
                    return Err(GraphqlGuardViolation::InvalidRequest(format!(
                        "expected directive name after '@', got {other:?}"
                    )));
                }
            }
            if matches!(self.peek(), Some(Token::LParen)) {
                self.skip_balanced(Token::LParen, Token::RParen, parse_depth + 1)?;
            }
        }
        Ok(())
    }

    fn skip_balanced(
        &mut self,
        open: Token<'a>,
        close: Token<'a>,
        parse_depth: usize,
    ) -> std::result::Result<(), GraphqlGuardViolation> {
        if parse_depth > self.max_parse_depth {
            return Err(GraphqlGuardViolation::InvalidRequest(
                "argument nesting depth limit exceeded".into(),
            ));
        }
        let Some(first) = self.next() else {
            return Err(GraphqlGuardViolation::InvalidRequest(
                "unexpected end of input while skipping balanced delimiters".into(),
            ));
        };
        if first != open {
            return Err(GraphqlGuardViolation::InvalidRequest(format!(
                "expected {open:?}, got {first:?}"
            )));
        }

        let mut depth: usize = 1;
        while let Some(tok) = self.next() {
            if tok == open {
                depth += 1;
                if depth > self.max_parse_depth {
                    return Err(GraphqlGuardViolation::InvalidRequest(
                        "argument nesting depth limit exceeded".into(),
                    ));
                }
            } else if tok == close {
                depth -= 1;
                if depth == 0 {
                    return Ok(());
                }
            }
        }

        Err(GraphqlGuardViolation::InvalidRequest(format!(
            "unclosed delimiter {open:?} (missing {close:?})"
        )))
    }
}

// ---------------------------------------------------------------------------
// Selection-Set Analyzer (Depth + Complexity + Introspection)
// ---------------------------------------------------------------------------

fn check_introspection_selection_set(
    sel_set: &SelectionSet<'_>,
) -> std::result::Result<(), GraphqlGuardViolation> {
    for sel in &sel_set.selections {
        match sel {
            Selection::Field {
                name,
                selection_set,
            } => {
                if *name == "__schema" || *name == "__type" {
                    return Err(GraphqlGuardViolation::IntrospectionBlocked {
                        field: (*name).to_string(),
                    });
                }
                if let Some(child) = selection_set {
                    check_introspection_selection_set(child)?;
                }
            }
            Selection::InlineFragment { selection_set } => {
                check_introspection_selection_set(selection_set)?;
            }
            Selection::FragmentSpread { .. } => {}
        }
    }
    Ok(())
}

struct AnalyzeBudget {
    max_depth: usize,
    max_complexity: usize,
    max_steps: usize,
    fields: usize,
    steps: usize,
    max_observed_depth: usize,
}

fn analyze_selection_set<'a>(
    sel_set: &SelectionSet<'a>,
    fragments: &HashMap<&'a str, SelectionSet<'a>>,
    visited: &mut HashSet<&'a str>,
    depth: usize,
    budget: &mut AnalyzeBudget,
) -> std::result::Result<(), GraphqlGuardViolation> {
    for sel in &sel_set.selections {
        budget.steps += 1;
        if budget.steps > budget.max_steps {
            return Err(GraphqlGuardViolation::MaxComplexity {
                max_complexity: budget.max_complexity,
                observed: budget.fields.max(budget.max_complexity + 1),
            });
        }

        match sel {
            Selection::Field { selection_set, .. } => {
                budget.fields += 1;
                let field_depth = depth + 1;
                if field_depth > budget.max_observed_depth {
                    budget.max_observed_depth = field_depth;
                }
                if field_depth > budget.max_depth {
                    return Err(GraphqlGuardViolation::MaxDepth {
                        max_depth: budget.max_depth,
                        observed: field_depth,
                    });
                }
                if budget.fields > budget.max_complexity {
                    return Err(GraphqlGuardViolation::MaxComplexity {
                        max_complexity: budget.max_complexity,
                        observed: budget.fields,
                    });
                }
                if let Some(child) = selection_set {
                    analyze_selection_set(child, fragments, visited, field_depth, budget)?;
                }
            }
            Selection::InlineFragment { selection_set } => {
                // Inline fragments do NOT add a nesting level (matches `graphql-guard.js`).
                analyze_selection_set(selection_set, fragments, visited, depth, budget)?;
            }
            Selection::FragmentSpread { name } => {
                if visited.contains(name) {
                    // Cycle guard (matches `graphql-guard.js`).
                    continue;
                }
                let Some(frag_set) = fragments.get(name) else {
                    continue;
                };
                visited.insert(name);
                let res = analyze_selection_set(frag_set, fragments, visited, depth, budget);
                visited.remove(name);
                res?;
            }
        }
    }
    Ok(())
}

/// Lex, parse, and validate a GraphQL document against [`GraphqlGuardConfig`].
///
/// Enforces:
/// - Introspection blocking (`__schema` / `__type`) when `is_public && cfg.block_introspection_on_public`,
/// - Maximum selection-set nesting depth (`cfg.max_depth`), and
/// - Maximum field-selection complexity (`cfg.max_complexity`) with fragment spread expansion
///   and cycle / exponential-fragment-bomb protection.
pub fn validate_graphql_query(
    source: &str,
    cfg: &GraphqlGuardConfig,
    is_public: bool,
) -> std::result::Result<GraphqlAnalysis, GraphqlGuardViolation> {
    if source.len() > cfg.max_body_bytes {
        return Err(GraphqlGuardViolation::PayloadTooLarge {
            max_body_bytes: cfg.max_body_bytes,
        });
    }

    let tokens = Lexer::new(source).tokenize()?;
    let max_parse_depth = cfg
        .max_depth
        .saturating_add(MAX_PARSE_NESTING_MARGIN)
        .max(256);
    let doc = Parser::new(tokens, cfg.max_depth, max_parse_depth).parse_document()?;

    // 1. Introspection check across all operations and fragments when configured on public endpoints.
    if is_public && cfg.block_introspection_on_public {
        for op in &doc.operations {
            check_introspection_selection_set(op)?;
        }
        for frag in doc.fragments.values() {
            check_introspection_selection_set(frag)?;
        }
    }

    // 2. Depth & complexity analysis per operation (matching `graphql-guard.js`).
    let mut overall_max_depth = 0usize;
    let mut overall_max_complexity = 0usize;
    let max_steps = cfg.max_complexity.max(1_000).saturating_mul(16);

    for op in &doc.operations {
        let mut budget = AnalyzeBudget {
            max_depth: cfg.max_depth,
            max_complexity: cfg.max_complexity,
            max_steps,
            fields: 0,
            steps: 0,
            max_observed_depth: 0,
        };
        let mut visited = HashSet::new();
        analyze_selection_set(op, &doc.fragments, &mut visited, 0, &mut budget)?;

        overall_max_depth = overall_max_depth.max(budget.max_observed_depth);
        overall_max_complexity = overall_max_complexity.max(budget.fields);
    }

    Ok(GraphqlAnalysis {
        max_depth: overall_max_depth,
        max_complexity: overall_max_complexity,
    })
}

// ---------------------------------------------------------------------------
// HTTP Request Pipeline Integration (POST JSON, POST application/graphql, GET ?query=...)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(untagged)]
enum GraphqlJsonEnvelope {
    Single(GraphqlJsonOperation),
    Batch(Vec<GraphqlJsonOperation>),
}

#[derive(Deserialize)]
struct GraphqlJsonOperation {
    #[serde(default)]
    query: Option<serde_json::Value>,
}

fn is_graphql_content_type(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|raw| {
            raw.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("application/graphql")
        })
}

/// Inspect an incoming HTTP request against [`GraphqlGuardConfig`].
///
/// Supports:
/// - `GET <path>?query=...`
/// - `POST <path>` with `Content-Type: application/json` (or `application/*+json`) `{"query": "..."}` (and batched JSON arrays)
/// - `POST <path>` with `Content-Type: application/graphql`
///
/// Returns `Ok(req)` (preserving exact buffered bytes on `POST`) or `Err(response)` with
/// standard GraphQL error JSON (`{ "errors": [{ "message": "..." }] }`).
pub(crate) async fn inspect_graphql_request(
    req: Request,
    cfg: &GraphqlGuardConfig,
) -> std::result::Result<Request, Response> {
    let Some(endpoint_kind) = cfg.classify_path(req.uri().path()) else {
        return Ok(req);
    };
    let is_public = endpoint_kind == GraphqlEndpointKind::Public;

    match *req.method() {
        Method::GET => {
            let query_param = req.uri().query().and_then(|q| {
                url::form_urlencoded::parse(q.as_bytes())
                    .find(|(k, _)| k == "query")
                    .map(|(_, v)| v.into_owned())
            });
            if let Some(query) = query_param
                && let Err(violation) = validate_graphql_query(&query, cfg, is_public)
            {
                tracing::debug!(
                    path = %req.uri().path(),
                    is_public,
                    violation = %violation,
                    "GraphQL guard rejected GET query"
                );
                return Err(violation.to_response());
            }
            Ok(req)
        }
        Method::POST => {
            // 1. Content-Length pre-check before touching the body stream.
            if let Some(clen) = declared_content_length(req.headers())
                && clen > cfg.max_body_bytes
            {
                tracing::debug!(
                    path = %req.uri().path(),
                    content_length = clen,
                    max_body_bytes = cfg.max_body_bytes,
                    "GraphQL guard rejected POST on Content-Length pre-check"
                );
                return Err(GraphqlGuardViolation::PayloadTooLarge {
                    max_body_bytes: cfg.max_body_bytes,
                }
                .to_response());
            }

            let is_raw_graphql = is_graphql_content_type(req.headers());
            let is_json = is_json_content_type(req.headers());
            if !is_raw_graphql && !is_json {
                return Ok(req);
            }

            // 2. Bounded body buffer.
            let (parts, body) = req.into_parts();
            let bytes = match read_bounded_body(body, cfg.max_body_bytes).await {
                Ok(b) => b,
                Err(BoundedBodyError::TooLarge) => {
                    tracing::debug!(
                        path = %parts.uri.path(),
                        max_body_bytes = cfg.max_body_bytes,
                        "GraphQL guard rejected streaming POST body exceeding max_body_bytes"
                    );
                    return Err(GraphqlGuardViolation::PayloadTooLarge {
                        max_body_bytes: cfg.max_body_bytes,
                    }
                    .to_response());
                }
                Err(BoundedBodyError::ReadFailed(msg)) => {
                    return Err(GraphqlGuardViolation::InvalidRequest(msg).to_response());
                }
            };

            // 3. Extract and validate query document(s).
            if is_raw_graphql {
                let query = match std::str::from_utf8(&bytes) {
                    Ok(s) => s,
                    Err(_) => {
                        return Err(GraphqlGuardViolation::InvalidRequest(
                            "GraphQL query body must be valid UTF-8".into(),
                        )
                        .to_response());
                    }
                };
                if let Err(violation) = validate_graphql_query(query, cfg, is_public) {
                    tracing::debug!(
                        path = %parts.uri.path(),
                        is_public,
                        violation = %violation,
                        "GraphQL guard rejected application/graphql POST"
                    );
                    return Err(violation.to_response());
                }
            } else {
                let envelope: GraphqlJsonEnvelope = match serde_json::from_slice(&bytes) {
                    Ok(parsed) => parsed,
                    Err(err) => {
                        return Err(GraphqlGuardViolation::InvalidRequest(format!(
                            "malformed JSON body: {err}"
                        ))
                        .to_response());
                    }
                };

                let ops: Vec<GraphqlJsonOperation> = match envelope {
                    GraphqlJsonEnvelope::Single(op) => vec![op],
                    GraphqlJsonEnvelope::Batch(ops) => ops,
                };

                for op in ops {
                    match op.query {
                        Some(serde_json::Value::String(query)) => {
                            if let Err(violation) = validate_graphql_query(&query, cfg, is_public) {
                                tracing::debug!(
                                    path = %parts.uri.path(),
                                    is_public,
                                    violation = %violation,
                                    "GraphQL guard rejected JSON POST query"
                                );
                                return Err(violation.to_response());
                            }
                        }
                        Some(serde_json::Value::Null) | None => {
                            // Persisted-query / extension-only payload; let upstream handle.
                        }
                        Some(_) => {
                            return Err(GraphqlGuardViolation::InvalidRequest(
                                "GraphQL 'query' field must be a string".into(),
                            )
                            .to_response());
                        }
                    }
                }
            }

            Ok(rebuild_buffered_request(parts, bytes))
        }
        _ => Ok(req),
    }
}

const fn default_graphql_max_body_bytes() -> usize {
    DEFAULT_GRAPHQL_MAX_BODY_BYTES
}

const fn default_graphql_max_depth() -> usize {
    DEFAULT_GRAPHQL_MAX_DEPTH
}

const fn default_graphql_max_complexity() -> usize {
    DEFAULT_GRAPHQL_MAX_COMPLEXITY
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_cfg() -> GraphqlGuardConfig {
        GraphqlGuardConfig {
            enabled: true,
            public_paths: vec!["/graphql/public".into()],
            auth_paths: vec!["/graphql".into()],
            max_body_bytes: 131_072,
            max_depth: 4,
            max_complexity: 12,
            block_introspection_on_public: true,
        }
    }

    #[test]
    fn classifies_public_vs_auth_paths_by_longest_prefix() {
        let cfg = test_cfg();
        assert_eq!(
            cfg.classify_path("/graphql/public"),
            Some(GraphqlEndpointKind::Public)
        );
        assert_eq!(
            cfg.classify_path("/graphql/public/"),
            Some(GraphqlEndpointKind::Public)
        );
        assert_eq!(
            cfg.classify_path("/graphql"),
            Some(GraphqlEndpointKind::Auth)
        );
        assert_eq!(
            cfg.classify_path("/graphql/"),
            Some(GraphqlEndpointKind::Auth)
        );
        assert_eq!(cfg.classify_path("/graphql-other"), None);
        assert_eq!(cfg.classify_path("/odata/v4/Books"), None);
    }

    #[test]
    fn analyzes_comments_strings_block_strings_aliases_inline_and_named_fragments() {
        let cfg = test_cfg();
        let query = r#"
            # Top-level comment with fake { { { braces and __schema
            query GetTutorials($filter: String = """
                block string with \""" escaped quotes and { fake { depth } } and __schema
            """) @cached(ttl: 60) {
                list: tutorials(
                    search: "escaped \"quote\" with { fake { depth } } and __schema"
                    opts: { nestedArgObj: { a: 1, b: [2, 3] } }
                ) {
                    __typename
                    ...TutorialFields
                    ... on Tutorial @include(if: true) {
                        author {
                            name
                        }
                    }
                }
            }

            fragment TutorialFields on Tutorial {
                slug
                title
                tags {
                    label
                }
            }
        "#;
        // Fields counted:
        // list (d1), __typename (d2), slug (d2), title (d2), tags (d2), label (d3),
        // author (d2), name (d3) -> max_depth = 3, fields = 8
        let analysis = validate_graphql_query(query, &cfg, true).expect("valid query");
        assert_eq!(analysis.max_depth, 3);
        assert_eq!(analysis.max_complexity, 8);
    }

    #[test]
    fn rejects_queries_exceeding_max_depth_including_via_fragments() {
        let cfg = test_cfg(); // max_depth = 4
        let deep = "{ a { b { c { d { e } } } } }";
        assert_eq!(
            validate_graphql_query(deep, &cfg, true),
            Err(GraphqlGuardViolation::MaxDepth {
                max_depth: 4,
                observed: 5,
            })
        );

        // Depth violation hidden inside a named fragment spread:
        let deep_frag = r#"
            query { a { b { ...DeepFrag } } }
            fragment DeepFrag on Node { c { d { e } } }
        "#;
        assert_eq!(
            validate_graphql_query(deep_frag, &cfg, false),
            Err(GraphqlGuardViolation::MaxDepth {
                max_depth: 4,
                observed: 5,
            })
        );
    }

    #[test]
    fn rejects_queries_exceeding_max_complexity_including_fragment_bombs() {
        let cfg = test_cfg(); // max_complexity = 12
        let wide = "{ f1 f2 f3 f4 f5 f6 f7 f8 f9 f10 f11 f12 f13 }";
        assert_eq!(
            validate_graphql_query(wide, &cfg, false),
            Err(GraphqlGuardViolation::MaxComplexity {
                max_complexity: 12,
                observed: 13,
            })
        );

        // Exponential fragment bomb (2^10 = 1024 expansions) terminates immediately at 13!
        let bomb = r#"
            query { ...F0 }
            fragment F0 on Q { ...F1 ...F1 }
            fragment F1 on Q { ...F2 ...F2 }
            fragment F2 on Q { ...F3 ...F3 }
            fragment F3 on Q { ...F4 ...F4 }
            fragment F4 on Q { ...F5 ...F5 }
            fragment F5 on Q { id }
        "#;
        assert_eq!(
            validate_graphql_query(bomb, &cfg, true),
            Err(GraphqlGuardViolation::MaxComplexity {
                max_complexity: 12,
                observed: 13,
            })
        );
    }

    #[test]
    fn guards_against_cyclic_fragments_without_infinite_recursion() {
        let cfg = test_cfg();
        let cyclic = r#"
            query { ...A }
            fragment A on Query { x ...B }
            fragment B on Query { y ...A }
        "#;
        let analysis = validate_graphql_query(cyclic, &cfg, true).expect("cycle terminates");
        assert_eq!(analysis.max_depth, 1);
        assert_eq!(analysis.max_complexity, 2);
    }

    #[test]
    fn blocks_introspection_on_public_including_aliases_and_fragments_but_allows_on_auth() {
        let cfg = test_cfg();

        // Direct __schema on public -> blocked
        let schema_q = "{ __schema { types { name } } }";
        assert_eq!(
            validate_graphql_query(schema_q, &cfg, true),
            Err(GraphqlGuardViolation::IntrospectionBlocked {
                field: "__schema".into()
            })
        );
        // Allowed on auth path!
        assert!(validate_graphql_query(schema_q, &cfg, false).is_ok());

        // Aliased __type on public -> blocked
        let aliased_type_q = r#"{ peek: __type(name: "Tutorial") { name } }"#;
        assert_eq!(
            validate_graphql_query(aliased_type_q, &cfg, true),
            Err(GraphqlGuardViolation::IntrospectionBlocked {
                field: "__type".into()
            })
        );

        // Introspection hidden inside a fragment on public -> blocked
        let frag_introspection = r#"
            query { ...Sneaky }
            fragment Sneaky on Query { s: __schema { queryType { name } } }
        "#;
        assert_eq!(
            validate_graphql_query(frag_introspection, &cfg, true),
            Err(GraphqlGuardViolation::IntrospectionBlocked {
                field: "__schema".into()
            })
        );

        // __typename is NOT schema introspection -> allowed on public!
        assert!(validate_graphql_query("{ tutorials { __typename slug } }", &cfg, true).is_ok());

        // When block_introspection_on_public = false, __schema is allowed on public too
        let mut dev_cfg = cfg;
        dev_cfg.block_introspection_on_public = false;
        assert!(validate_graphql_query(schema_q, &dev_cfg, true).is_ok());
    }

    #[test]
    fn handles_mutations_untyped_inline_fragments_deep_nesting_and_empty_fragment_bombs() {
        let cfg = test_cfg();

        // Mutation with variables, directives, and untyped inline fragment hiding __type
        let mutation_q = r#"
            mutation UpdateItem($id: ID!, $input: ItemInput = { flag: true }) @auth {
                updateItem(id: $id, input: $input) {
                    ... @include(if: true) {
                        id
                        title
                    }
                }
            }
        "#;
        let analysis = validate_graphql_query(mutation_q, &cfg, true).expect("valid mutation");
        assert_eq!(analysis.max_depth, 2);
        assert_eq!(analysis.max_complexity, 3);

        // Untyped inline fragment hiding __type on public -> blocked!
        let hidden_inline = "{ ... { __type(name: \"User\") { name } } }";
        assert_eq!(
            validate_graphql_query(hidden_inline, &cfg, true),
            Err(GraphqlGuardViolation::IntrospectionBlocked {
                field: "__type".into()
            })
        );

        // 500-level deep nesting attack must reject cleanly without call-stack overflow
        let deep_attack = format!("{}{}", "{ a ".repeat(500), "}".repeat(500));
        let err = validate_graphql_query(&deep_attack, &cfg, true).unwrap_err();
        assert!(
            matches!(err, GraphqlGuardViolation::MaxDepth { max_depth: 4, .. }),
            "expected MaxDepth with configured max_depth=4, got {err:?}"
        );

        // Zero-field exponential empty fragment bomb terminates via step budget
        let empty_bomb = r#"
            query { ...F0 }
            fragment F0 on Q { ...F1 ...F1 }
            fragment F1 on Q { ...F2 ...F2 }
            fragment F2 on Q { ...F3 ...F3 }
            fragment F3 on Q { ...F4 ...F4 }
            fragment F4 on Q { ...F5 ...F5 }
            fragment F5 on Q { ...F6 ...F6 }
            fragment F6 on Q { ...F7 ...F7 }
            fragment F7 on Q { ...F8 ...F8 }
            fragment F8 on Q { ...F9 ...F9 }
            fragment F9 on Q { ...F10 ...F10 }
            fragment F10 on Q { ...F11 ...F11 }
            fragment F11 on Q { ...F12 ...F12 }
            fragment F12 on Q { ...F13 ...F13 }
            fragment F13 on Q { ...F14 ...F14 }
            fragment F14 on Q { ...F15 ...F15 }
            fragment F15 on Q { }
        "#;
        let bomb_err = validate_graphql_query(empty_bomb, &cfg, true).unwrap_err();
        assert!(matches!(
            bomb_err,
            GraphqlGuardViolation::MaxComplexity { .. }
        ));
    }
}
