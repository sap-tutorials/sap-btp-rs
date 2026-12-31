//! Pure-Rust, zero-`unsafe`, XXE-proof RDF parser, serializer, and bidirectional format converter.
//!
//! Supports:
//! - Turtle (`'ttl'`, `'turtle'`, `'text/turtle'`) via [`oxttl::TurtleParser`] / [`oxttl::TurtleSerializer`]
//! - N-Triples (`'nt'`, `'ntriples'`, `'n-triples'`, `'application/n-triples'`) via [`oxttl::NTriplesParser`] / [`oxttl::NTriplesSerializer`]
//! - RDF/XML / OWL (`'owl'`, `'rdf'`, `'rdfxml'`, `'rdf+xml'`, `'xml'`, `'application/rdf+xml'`) via [`oxrdfxml::RdfXmlParser`] / [`oxrdfxml::RdfXmlSerializer`]
//! - JSON-LD (`'jsonld'`, `'json-ld'`, `'json'`, `'application/ld+json'`) isomorphic `@context` + `@graph` representation matching `packages/ontology/format-converters.js`.
//!
//! External XML entity (XXE) declarations (`<!DOCTYPE ... SYSTEM/PUBLIC>` and `<!ENTITY ... SYSTEM/PUBLIC>`)
//! are explicitly rejected before parsing, and `oxrdfxml`/`quick-xml` never performs network or filesystem I/O.

use std::collections::{BTreeMap, BTreeSet};

use oxrdf::{BlankNode, Literal, NamedNode, NamedOrBlankNode, Term, Triple};
use oxrdfxml::{RdfXmlParser, RdfXmlSerializer};
use oxttl::{NTriplesParser, NTriplesSerializer, TurtleParser, TurtleSerializer};
use serde::{Deserialize, Serialize};
use serde_json::{Map as JsonMap, Value as JsonValue};

const RDF_TYPE: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";
const XSD_STRING: &str = "http://www.w3.org/2001/XMLSchema#string";
const XSD_INTEGER: &str = "http://www.w3.org/2001/XMLSchema#integer";
const XSD_DECIMAL: &str = "http://www.w3.org/2001/XMLSchema#decimal";
const XSD_BOOLEAN: &str = "http://www.w3.org/2001/XMLSchema#boolean";

/// Default Knowledge Graph / Ontology Studio prefix map matching `packages/ontology/constants.js`.
#[must_use]
pub fn default_rdf_prefixes() -> BTreeMap<String, String> {
    [
        ("dcterms", "http://purl.org/dc/terms/"),
        ("kg", "https://developers.sap.com/kg/"),
        ("owl", "http://www.w3.org/2002/07/owl#"),
        ("rdf", "http://www.w3.org/1999/02/22-rdf-syntax-ns#"),
        ("rdfs", "http://www.w3.org/2000/01/rdf-schema#"),
        ("sh", "http://www.w3.org/ns/shacl#"),
        ("skos", "http://www.w3.org/2004/02/skos/core#"),
        ("xsd", "http://www.w3.org/2001/XMLSchema#"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect()
}

/// Canonical RDF serialization format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RdfFormat {
    /// W3C Turtle (`.ttl`).
    Ttl,
    /// W3C N-Triples (`.nt`).
    Nt,
    /// JSON-LD `@context` + `@graph` (`.jsonld`).
    JsonLd,
    /// W3C RDF/XML (`.owl` / `.rdf`).
    Owl,
}

impl RdfFormat {
    /// Normalize a format alias, file extension, or MIME type into a canonical [`RdfFormat`].
    pub fn parse(fmt: &str) -> Result<Self, String> {
        let f = fmt.trim().to_ascii_lowercase();
        let f = f.strip_prefix('.').unwrap_or(&f);
        match f {
            "ttl" | "turtle" | "text/turtle" => Ok(Self::Ttl),
            "nt" | "ntriples" | "n-triples" | "application/n-triples" => Ok(Self::Nt),
            "jsonld" | "json-ld" | "json" | "application/ld+json" => Ok(Self::JsonLd),
            "owl" | "rdf" | "rdfxml" | "rdf+xml" | "xml" | "application/rdf+xml" => Ok(Self::Owl),
            _ => Err(format!("Unsupported RDF format: '{fmt}'")),
        }
    }
}

/// A single RDF term (`NamedNode`, `BlankNode`, or `Literal`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RdfTerm {
    /// `"NamedNode"`, `"BlankNode"`, or `"Literal"`.
    pub term_type: String,
    /// IRI string, blank node ID (without `_:` prefix), or literal lexical form.
    pub value: String,
    /// Optional BCP-47 language tag (for language-tagged literals).
    pub language: Option<String>,
    /// Optional datatype IRI (for literals).
    pub datatype: Option<String>,
}

/// A single RDF quad/triple.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RdfQuad {
    /// Subject term (`NamedNode` or `BlankNode`).
    pub subject: RdfTerm,
    /// Predicate term (`NamedNode`).
    pub predicate: RdfTerm,
    /// Object term (`NamedNode`, `BlankNode`, or `Literal`).
    pub object: RdfTerm,
    /// Optional named graph (`None` for the default graph).
    pub graph: Option<RdfTerm>,
}

/// Structured output returned by [`parse_rdf_quads`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdfParseResult {
    /// Deduplicated, deterministically sorted RDF quads.
    pub quads: Vec<RdfQuad>,
    /// Namespace prefix map extracted from the input merged with [`default_rdf_prefixes`].
    pub prefixes: BTreeMap<String, String>,
}

/// Structured output returned by [`convert_rdf_format`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdfConvertResult {
    /// Serialized RDF document in the requested target format.
    pub output: String,
    /// Number of deduplicated quads/triples serialized.
    pub quad_count: usize,
    /// Effective namespace prefix map used during serialization.
    pub prefixes: BTreeMap<String, String>,
}

fn subject_to_rdf_term(subject: &NamedOrBlankNode) -> RdfTerm {
    match subject {
        NamedOrBlankNode::NamedNode(nn) => RdfTerm {
            term_type: "NamedNode".to_string(),
            value: nn.as_str().to_string(),
            language: None,
            datatype: None,
        },
        NamedOrBlankNode::BlankNode(bn) => RdfTerm {
            term_type: "BlankNode".to_string(),
            value: bn.as_str().to_string(),
            language: None,
            datatype: None,
        },
    }
}

fn named_node_to_rdf_term(nn: &NamedNode) -> RdfTerm {
    RdfTerm {
        term_type: "NamedNode".to_string(),
        value: nn.as_str().to_string(),
        language: None,
        datatype: None,
    }
}

fn term_to_rdf_term(term: &Term) -> RdfTerm {
    match term {
        Term::NamedNode(nn) => named_node_to_rdf_term(nn),
        Term::BlankNode(bn) => RdfTerm {
            term_type: "BlankNode".to_string(),
            value: bn.as_str().to_string(),
            language: None,
            datatype: None,
        },
        Term::Literal(lit) => RdfTerm {
            term_type: "Literal".to_string(),
            value: lit.value().to_string(),
            language: lit.language().map(ToOwned::to_owned),
            datatype: Some(lit.datatype().as_str().to_string()),
        },
    }
}

fn triple_to_quad(triple: &Triple) -> RdfQuad {
    RdfQuad {
        subject: subject_to_rdf_term(&triple.subject),
        predicate: named_node_to_rdf_term(&triple.predicate),
        object: term_to_rdf_term(&triple.object),
        graph: None,
    }
}

fn triple_sort_key(triple: &Triple) -> (String, String, String) {
    (
        triple.subject.to_string(),
        triple.predicate.to_string(),
        triple.object.to_string(),
    )
}

fn is_valid_pn_local(local: &str) -> bool {
    let mut chars = local.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    let mut last = first;
    for ch in chars {
        if !(ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' || ch == '.') {
            return false;
        }
        last = ch;
    }
    last != '.'
}

fn compact_iri_bare(iri: &str, prefixes: &BTreeMap<String, String>) -> String {
    let mut best_prefix: Option<&str> = None;
    let mut best_ns_len = 0usize;
    for (prefix, ns) in prefixes {
        if ns.is_empty() || !iri.starts_with(ns.as_str()) {
            continue;
        }
        if ns.len() > best_ns_len {
            let local = &iri[ns.len()..];
            if is_valid_pn_local(local) {
                best_prefix = Some(prefix.as_str());
                best_ns_len = ns.len();
            }
        }
    }
    match best_prefix {
        Some(prefix) => format!("{prefix}:{}", &iri[best_ns_len..]),
        None => iri.to_string(),
    }
}

fn expand_iri(value: &str, prefixes: &BTreeMap<String, String>) -> String {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.starts_with('<') && trimmed.ends_with('>') && trimmed.len() >= 2 {
        return trimmed[1..trimmed.len() - 1].to_string();
    }
    if trimmed.starts_with("http://")
        || trimmed.starts_with("https://")
        || trimmed.starts_with("urn:")
    {
        return trimmed.to_string();
    }
    if let Some(colon) = trimmed.find(':') {
        let prefix = &trimmed[..colon];
        let local = &trimmed[colon + 1..];
        if let Some(ns) = prefixes.get(prefix) {
            return format!("{ns}{local}");
        }
    }
    trimmed.to_string()
}

fn reject_xxe_declarations(xml: &str) -> Result<(), String> {
    let upper = xml.to_ascii_uppercase();
    if upper.contains("<!ENTITY") {
        return Err(
            "XML ENTITY declarations are forbidden for XXE/billion-laughs protection".to_string(),
        );
    }
    if let Some(doctype_pos) = upper.find("<!DOCTYPE") {
        let rest = &upper[doctype_pos..];
        let end = rest.find('>').unwrap_or(rest.len());
        let decl = &rest[..end];
        if decl.contains("SYSTEM") || decl.contains("PUBLIC") {
            return Err(
                "External XML DOCTYPE declarations are forbidden for XXE protection".to_string(),
            );
        }
    }
    Ok(())
}

fn parse_to_triples(
    input: &str,
    fmt: RdfFormat,
) -> Result<(Vec<Triple>, BTreeMap<String, String>), String> {
    let mut prefixes = default_rdf_prefixes();
    let mut seen: BTreeSet<(String, String, String)> = BTreeSet::new();
    let mut triples: Vec<Triple> = Vec::new();

    match fmt {
        RdfFormat::Ttl => {
            let mut parser = TurtleParser::new().for_slice(input.as_bytes());
            for item in &mut parser {
                let triple = item.map_err(|e| format!("Turtle parse error: {e}"))?;
                if seen.insert(triple_sort_key(&triple)) {
                    triples.push(triple);
                }
            }
            for (prefix, ns) in parser.prefixes() {
                prefixes.insert(prefix.to_string(), ns.to_string());
            }
        }
        RdfFormat::Nt => {
            let parser = NTriplesParser::new().for_slice(input.as_bytes());
            for item in parser {
                let triple = item.map_err(|e| format!("N-Triples parse error: {e}"))?;
                if seen.insert(triple_sort_key(&triple)) {
                    triples.push(triple);
                }
            }
        }
        RdfFormat::Owl => {
            reject_xxe_declarations(input)?;
            let mut parser = RdfXmlParser::new().for_slice(input.as_bytes());
            for item in &mut parser {
                let triple = item.map_err(|e| format!("RDF/XML parse error: {e}"))?;
                if seen.insert(triple_sort_key(&triple)) {
                    triples.push(triple);
                }
            }
            for (prefix, ns) in parser.prefixes() {
                prefixes.insert(prefix.to_string(), ns.to_string());
            }
        }
        RdfFormat::JsonLd => {
            let (parsed_triples, parsed_prefixes) = parse_jsonld(input)?;
            prefixes = parsed_prefixes;
            for triple in parsed_triples {
                if seen.insert(triple_sort_key(&triple)) {
                    triples.push(triple);
                }
            }
        }
    }

    triples.sort_by_key(triple_sort_key);
    Ok((triples, prefixes))
}

fn parse_jsonld(input: &str) -> Result<(Vec<Triple>, BTreeMap<String, String>), String> {
    let doc: JsonValue =
        serde_json::from_str(input).map_err(|e| format!("JSON-LD parse error: {e}"))?;
    if !doc.is_object() && !doc.is_array() {
        return Err("JSON-LD input must be a JSON object or array".to_string());
    }

    let mut prefixes = default_rdf_prefixes();
    if let Some(ctx_obj) = doc.get("@context").and_then(JsonValue::as_object) {
        for (k, v) in ctx_obj {
            if let Some(ns) = v.as_str()
                && (ns.starts_with("http://")
                    || ns.starts_with("https://")
                    || ns.starts_with("urn:"))
            {
                prefixes.insert(k.clone(), ns.to_string());
            }
        }
    }

    let mut triples = Vec::new();
    let mut bn_counter: usize = 0;

    let nodes: Vec<&JsonValue> = if let Some(arr) = doc.as_array() {
        arr.iter().collect()
    } else if let Some(graph) = doc.get("@graph").and_then(JsonValue::as_array) {
        graph.iter().collect()
    } else {
        vec![&doc]
    };

    for node in nodes {
        ingest_jsonld_node(node, &prefixes, &mut bn_counter, &mut triples)?;
    }

    Ok((triples, prefixes))
}

fn jsonld_to_subject(
    raw_id: Option<&str>,
    prefixes: &BTreeMap<String, String>,
    bn_counter: &mut usize,
) -> Result<NamedOrBlankNode, String> {
    match raw_id {
        None | Some("") => {
            *bn_counter += 1;
            let bn = BlankNode::new(format!("b_{bn_counter}"))
                .map_err(|e| format!("Invalid blank node ID: {e}"))?;
            Ok(NamedOrBlankNode::BlankNode(bn))
        }
        Some(id) if id.starts_with("_:") => {
            let bn =
                BlankNode::new(&id[2..]).map_err(|e| format!("Invalid blank node '{id}': {e}"))?;
            Ok(NamedOrBlankNode::BlankNode(bn))
        }
        Some(id) => {
            let expanded = expand_iri(id, prefixes);
            let nn = NamedNode::new(expanded.clone())
                .map_err(|e| format!("Invalid IRI '{expanded}': {e}"))?;
            Ok(NamedOrBlankNode::NamedNode(nn))
        }
    }
}

fn ingest_jsonld_node(
    node: &JsonValue,
    prefixes: &BTreeMap<String, String>,
    bn_counter: &mut usize,
    triples: &mut Vec<Triple>,
) -> Result<Option<NamedOrBlankNode>, String> {
    let Some(obj) = node.as_object() else {
        return Ok(None);
    };

    let subj = jsonld_to_subject(
        obj.get("@id").and_then(JsonValue::as_str),
        prefixes,
        bn_counter,
    )?;

    if let Some(type_val) = obj.get("@type") {
        let rdf_type = NamedNode::new(RDF_TYPE).expect("valid RDF_TYPE IRI");
        let types: Vec<&str> = match type_val {
            JsonValue::String(s) => vec![s.as_str()],
            JsonValue::Array(arr) => arr.iter().filter_map(JsonValue::as_str).collect(),
            _ => Vec::new(),
        };
        for t in types {
            let target = jsonld_to_subject(Some(t), prefixes, bn_counter)?;
            let target_term: Term = match target {
                NamedOrBlankNode::NamedNode(nn) => Term::NamedNode(nn),
                NamedOrBlankNode::BlankNode(bn) => Term::BlankNode(bn),
            };
            triples.push(Triple::new(subj.clone(), rdf_type.clone(), target_term));
        }
    }

    for (key, raw_val) in obj {
        if key.starts_with('@') {
            continue;
        }
        let pred_iri = expand_iri(key, prefixes);
        if pred_iri.is_empty() {
            continue;
        }
        let pred = NamedNode::new(pred_iri.clone())
            .map_err(|e| format!("Invalid predicate IRI '{pred_iri}': {e}"))?;

        let vals: Vec<&JsonValue> = match raw_val {
            JsonValue::Array(arr) => arr.iter().collect(),
            other => vec![other],
        };

        for v in vals {
            match v {
                JsonValue::Null => continue,
                JsonValue::String(s) => {
                    triples.push(Triple::new(
                        subj.clone(),
                        pred.clone(),
                        Term::Literal(Literal::new_simple_literal(s)),
                    ));
                }
                JsonValue::Number(num) => {
                    let dt = if num.is_i64() || num.is_u64() {
                        XSD_INTEGER
                    } else {
                        XSD_DECIMAL
                    };
                    let dt_node = NamedNode::new(dt).expect("valid XSD IRI");
                    triples.push(Triple::new(
                        subj.clone(),
                        pred.clone(),
                        Term::Literal(Literal::new_typed_literal(num.to_string(), dt_node)),
                    ));
                }
                JsonValue::Bool(b) => {
                    let dt_node = NamedNode::new(XSD_BOOLEAN).expect("valid XSD IRI");
                    triples.push(Triple::new(
                        subj.clone(),
                        pred.clone(),
                        Term::Literal(Literal::new_typed_literal(b.to_string(), dt_node)),
                    ));
                }
                JsonValue::Object(v_obj) => {
                    if let Some(lit_val) = v_obj.get("@value") {
                        let lex = match lit_val {
                            JsonValue::String(s) => s.clone(),
                            other => other.to_string(),
                        };
                        let lit = if let Some(lang) =
                            v_obj.get("@language").and_then(JsonValue::as_str)
                        {
                            Literal::new_language_tagged_literal(lex, lang)
                                .map_err(|e| format!("Invalid language tag '{lang}': {e}"))?
                        } else if let Some(dt_raw) = v_obj.get("@type").and_then(JsonValue::as_str)
                        {
                            let dt_iri = expand_iri(dt_raw, prefixes);
                            let dt_node = NamedNode::new(dt_iri.clone())
                                .map_err(|e| format!("Invalid datatype IRI '{dt_iri}': {e}"))?;
                            Literal::new_typed_literal(lex, dt_node)
                        } else {
                            Literal::new_simple_literal(lex)
                        };
                        triples.push(Triple::new(subj.clone(), pred.clone(), Term::Literal(lit)));
                    } else if v_obj.len() == 1 && v_obj.contains_key("@id") {
                        let id_str = v_obj.get("@id").and_then(JsonValue::as_str);
                        let target = jsonld_to_subject(id_str, prefixes, bn_counter)?;
                        let target_term: Term = match target {
                            NamedOrBlankNode::NamedNode(nn) => Term::NamedNode(nn),
                            NamedOrBlankNode::BlankNode(bn) => Term::BlankNode(bn),
                        };
                        triples.push(Triple::new(subj.clone(), pred.clone(), target_term));
                    } else if let Some(nested) =
                        ingest_jsonld_node(v, prefixes, bn_counter, triples)?
                    {
                        let nested_term: Term = match nested {
                            NamedOrBlankNode::NamedNode(nn) => Term::NamedNode(nn),
                            NamedOrBlankNode::BlankNode(bn) => Term::BlankNode(bn),
                        };
                        triples.push(Triple::new(subj.clone(), pred.clone(), nested_term));
                    }
                }
                JsonValue::Array(_) => continue,
            }
        }
    }

    Ok(Some(subj))
}

fn serialize_jsonld(
    triples: &[Triple],
    prefixes: &BTreeMap<String, String>,
) -> Result<String, String> {
    struct NodeAcc {
        types: BTreeSet<String>,
        props: BTreeMap<String, Vec<JsonValue>>,
    }

    let mut by_subj: BTreeMap<String, NodeAcc> = BTreeMap::new();

    for t in triples {
        let s_id = match &t.subject {
            NamedOrBlankNode::NamedNode(nn) => compact_iri_bare(nn.as_str(), prefixes),
            NamedOrBlankNode::BlankNode(bn) => format!("_:{}", bn.as_str()),
        };
        let acc = by_subj.entry(s_id).or_insert_with(|| NodeAcc {
            types: BTreeSet::new(),
            props: BTreeMap::new(),
        });

        if t.predicate.as_str() == RDF_TYPE {
            let t_val = match &t.object {
                Term::NamedNode(nn) => compact_iri_bare(nn.as_str(), prefixes),
                Term::BlankNode(bn) => format!("_:{}", bn.as_str()),
                Term::Literal(lit) => lit.value().to_string(),
            };
            acc.types.insert(t_val);
            continue;
        }

        let p_key = compact_iri_bare(t.predicate.as_str(), prefixes);
        let val_json = match &t.object {
            Term::NamedNode(nn) => {
                let mut m = JsonMap::new();
                m.insert(
                    "@id".to_string(),
                    JsonValue::String(compact_iri_bare(nn.as_str(), prefixes)),
                );
                JsonValue::Object(m)
            }
            Term::BlankNode(bn) => {
                let mut m = JsonMap::new();
                m.insert(
                    "@id".to_string(),
                    JsonValue::String(format!("_:{}", bn.as_str())),
                );
                JsonValue::Object(m)
            }
            Term::Literal(lit) => {
                let mut m = JsonMap::new();
                m.insert(
                    "@value".to_string(),
                    JsonValue::String(lit.value().to_string()),
                );
                if let Some(lang) = lit.language() {
                    m.insert("@language".to_string(), JsonValue::String(lang.to_string()));
                } else {
                    let dt = lit.datatype().as_str();
                    if dt != XSD_STRING {
                        m.insert(
                            "@type".to_string(),
                            JsonValue::String(compact_iri_bare(dt, prefixes)),
                        );
                    }
                }
                JsonValue::Object(m)
            }
        };
        acc.props.entry(p_key).or_default().push(val_json);
    }

    let mut graph = Vec::with_capacity(by_subj.len());
    for (s_id, acc) in by_subj {
        let mut node_map = JsonMap::new();
        node_map.insert("@id".to_string(), JsonValue::String(s_id));
        if !acc.types.is_empty() {
            let types: Vec<JsonValue> = acc.types.into_iter().map(JsonValue::String).collect();
            if types.len() == 1 {
                node_map.insert("@type".to_string(), types.into_iter().next().unwrap());
            } else {
                node_map.insert("@type".to_string(), JsonValue::Array(types));
            }
        }
        for (k, vals) in acc.props {
            if vals.len() == 1 {
                node_map.insert(k, vals.into_iter().next().unwrap());
            } else {
                node_map.insert(k, JsonValue::Array(vals));
            }
        }
        graph.push(JsonValue::Object(node_map));
    }

    let mut ctx_map = JsonMap::new();
    for (k, v) in prefixes {
        ctx_map.insert(k.clone(), JsonValue::String(v.clone()));
    }

    let mut root = JsonMap::new();
    root.insert("@context".to_string(), JsonValue::Object(ctx_map));
    root.insert("@graph".to_string(), JsonValue::Array(graph));

    let mut serialized = serde_json::to_string_pretty(&JsonValue::Object(root))
        .map_err(|e| format!("JSON-LD serialize error: {e}"))?;
    serialized.push('\n');
    Ok(serialized)
}

fn serialize_triples(
    triples: &[Triple],
    fmt: RdfFormat,
    prefixes: &BTreeMap<String, String>,
) -> Result<String, String> {
    match fmt {
        RdfFormat::Nt => {
            let mut writer = NTriplesSerializer::new().for_writer(Vec::new());
            for t in triples {
                writer
                    .serialize_triple(t)
                    .map_err(|e| format!("N-Triples serialize error: {e}"))?;
            }
            let bytes = writer.finish();
            let raw =
                String::from_utf8(bytes).map_err(|e| format!("N-Triples UTF-8 error: {e}"))?;
            let mut lines: Vec<&str> = raw.lines().filter(|l| !l.trim().is_empty()).collect();
            lines.sort_unstable();
            Ok(lines.join("\n"))
        }
        RdfFormat::Ttl => {
            let mut ser = TurtleSerializer::new();
            for (prefix, ns) in prefixes {
                if let Ok(next) = ser.clone().with_prefix(prefix, ns) {
                    ser = next;
                }
            }
            let mut writer = ser.for_writer(Vec::new());
            for t in triples {
                writer
                    .serialize_triple(t)
                    .map_err(|e| format!("Turtle serialize error: {e}"))?;
            }
            let bytes = writer
                .finish()
                .map_err(|e| format!("Turtle finish error: {e}"))?;
            String::from_utf8(bytes).map_err(|e| format!("Turtle UTF-8 error: {e}"))
        }
        RdfFormat::Owl => {
            let mut ser = RdfXmlSerializer::new();
            for (prefix, ns) in prefixes {
                if !prefix.is_empty()
                    && let Ok(next) = ser.clone().with_prefix(prefix, ns)
                {
                    ser = next;
                }
            }
            let mut writer = ser.for_writer(Vec::new());
            for t in triples {
                writer
                    .serialize_triple(t)
                    .map_err(|e| format!("RDF/XML serialize error: {e}"))?;
            }
            let bytes = writer
                .finish()
                .map_err(|e| format!("RDF/XML finish error: {e}"))?;
            String::from_utf8(bytes).map_err(|e| format!("RDF/XML UTF-8 error: {e}"))
        }
        RdfFormat::JsonLd => serialize_jsonld(triples, prefixes),
    }
}

/// Parse an RDF document (`'ttl'`, `'nt'`, `'jsonld'`, or `'owl'`) into deduplicated quads
/// and extracted namespace prefixes.
pub fn parse_rdf_quads(input: &str, format: &str) -> Result<RdfParseResult, String> {
    let fmt = RdfFormat::parse(format)?;
    let (triples, prefixes) = parse_to_triples(input, fmt)?;
    let quads = triples.iter().map(triple_to_quad).collect();
    Ok(RdfParseResult { quads, prefixes })
}

/// Convert an RDF document between any two supported formats (`'ttl'`, `'nt'`, `'jsonld'`, `'owl'`).
pub fn convert_rdf_format(
    input: &str,
    from_format: &str,
    to_format: &str,
    prefixes: Option<&BTreeMap<String, String>>,
) -> Result<RdfConvertResult, String> {
    let from_fmt = RdfFormat::parse(from_format)?;
    let to_fmt = RdfFormat::parse(to_format)?;
    let (triples, mut merged_prefixes) = parse_to_triples(input, from_fmt)?;
    if let Some(custom) = prefixes {
        for (k, v) in custom {
            merged_prefixes.insert(k.clone(), v.clone());
        }
    }
    let output = serialize_triples(&triples, to_fmt, &merged_prefixes)?;
    Ok(RdfConvertResult {
        output,
        quad_count: triples.len(),
        prefixes: merged_prefixes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_TTL: &str = r#"
@prefix kg: <https://developers.sap.com/kg/> .
@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .

kg:Tutorial a owl:Class ;
    rdfs:label "Tutorial"@en ;
    kg:difficulty 2 .

kg:cap-intro a kg:Tutorial ;
    rdfs:label "CAP Intro"@en ;
    kg:isPublished true .
"#;

    #[test]
    fn parses_turtle_quads_and_prefixes() {
        let res = parse_rdf_quads(SAMPLE_TTL, "ttl").expect("parse ttl");
        assert_eq!(res.quads.len(), 6);
        assert_eq!(
            res.prefixes.get("kg").map(String::as_str),
            Some("https://developers.sap.com/kg/")
        );
        assert!(res.quads.iter().any(|q| {
            q.subject.value == "https://developers.sap.com/kg/Tutorial"
                && q.predicate.value == "http://www.w3.org/2000/01/rdf-schema#label"
                && q.object.value == "Tutorial"
                && q.object.language.as_deref() == Some("en")
        }));
    }

    #[test]
    fn round_trips_across_all_four_formats() {
        // TTL -> NT -> OWL -> JSONLD -> TTL
        let nt = convert_rdf_format(SAMPLE_TTL, "ttl", "nt", None).expect("ttl->nt");
        assert_eq!(nt.quad_count, 6);
        assert!(
            nt.output
                .contains("<https://developers.sap.com/kg/Tutorial>")
        );

        let owl = convert_rdf_format(&nt.output, "nt", "owl", None).expect("nt->owl");
        assert_eq!(owl.quad_count, 6);
        assert!(owl.output.contains("<rdf:RDF"));

        let jsonld = convert_rdf_format(&owl.output, "owl", "jsonld", None).expect("owl->jsonld");
        assert_eq!(jsonld.quad_count, 6);
        assert!(jsonld.output.contains("\"@context\""));
        assert!(jsonld.output.contains("\"@graph\""));
        assert!(jsonld.output.contains("\"kg:Tutorial\""));

        let back_ttl =
            convert_rdf_format(&jsonld.output, "jsonld", "ttl", None).expect("jsonld->ttl");
        assert_eq!(back_ttl.quad_count, 6);

        let orig_quads = parse_rdf_quads(SAMPLE_TTL, "ttl").unwrap().quads;
        let final_quads = parse_rdf_quads(&back_ttl.output, "ttl").unwrap().quads;
        assert_eq!(orig_quads, final_quads);
    }

    #[test]
    fn jsonld_serialization_is_deterministic_and_supports_nested_nodes() {
        let jsonld_input = r#"{
            "@context": {
                "ex": "https://example.org/ns/"
            },
            "@graph": [
                {
                    "@id": "ex:b",
                    "@type": ["ex:Thing", "ex:Alpha"],
                    "ex:count": 42,
                    "ex:score": 3.5,
                    "ex:active": true,
                    "ex:child": {
                        "@id": "ex:c",
                        "ex:name": { "@value": "Child", "@language": "en" }
                    }
                }
            ]
        }"#;

        let parsed = parse_rdf_quads(jsonld_input, "application/ld+json").expect("parse jsonld");
        assert_eq!(parsed.quads.len(), 7);

        let out1 = convert_rdf_format(jsonld_input, "jsonld", "jsonld", None).unwrap();
        let out2 = convert_rdf_format(&out1.output, "jsonld", "jsonld", None).unwrap();
        assert_eq!(
            out1.output, out2.output,
            "JSON-LD serialization must be idempotent"
        );
    }

    #[test]
    fn blocks_xxe_and_entity_declarations_in_rdfxml() {
        let xxe = r#"<?xml version="1.0"?>
<!DOCTYPE rdf:RDF [
  <!ENTITY xxe SYSTEM "file:///etc/passwd">
]>
<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">
  <rdf:Description rdf:about="http://example.org/x">
    <rdf:value>&xxe;</rdf:value>
  </rdf:Description>
</rdf:RDF>"#;

        let err = parse_rdf_quads(xxe, "owl").expect_err("XXE must be rejected");
        assert!(err.contains("XXE"));

        let ext_doctype = r#"<?xml version="1.0"?>
<!DOCTYPE rdf:RDF SYSTEM "http://169.254.169.254/evil.dtd">
<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"/>"#;
        let err2 = parse_rdf_quads(ext_doctype, "rdf+xml").expect_err("external DOCTYPE rejected");
        assert!(err2.contains("XXE"));
    }

    #[test]
    fn rejects_unsupported_format_and_malformed_input() {
        assert!(parse_rdf_quads(SAMPLE_TTL, "nquads-unknown").is_err());
        assert!(parse_rdf_quads("not valid turtle {{{", "ttl").is_err());
        assert!(parse_rdf_quads("{bad json", "jsonld").is_err());
    }
}
