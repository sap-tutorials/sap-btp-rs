//! Pure-Rust streaming RSS 2.0 XML parser backed by [`quick_xml`].
//!
//! Replaces the regex-based `srv/lib/rss-parse.js` with a linear-time, zero-backtracking
//! streaming XML state machine while maintaining full behavioral parity:
//!
//! - Captures channel-level `<language>` (outside any `<item>`) as a fallback when items omit
//!   their own `<language>`.
//! - Extracts `<title>`, `<link>`, `<pubDate>` (normalized to UTC ISO-8601 via [`chrono`]),
//!   `<description>`, `<dc:creator>` (preferred) / `<author>`, `<guid>`, and multiple
//!   `<category>` elements.
//! - Handles `<![CDATA[...]]>` sections and standard XML/character entities cleanly.
//! - Drops incomplete items missing either `<title>` or `<link>`.

use chrono::{DateTime, NaiveDate, NaiveDateTime, SecondsFormat, Utc};
use quick_xml::Reader;
use quick_xml::escape::resolve_xml_entity;
use quick_xml::events::{BytesRef, Event};
use serde::{Deserialize, Serialize};

/// A single parsed RSS `<item>` record matching `srv/lib/rss-parse.js`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RssItem {
    /// Required item title (trimmed).
    pub title: String,
    /// Required item link URL (trimmed).
    pub link: String,
    /// UTC ISO-8601 timestamp (`YYYY-MM-DDTHH:MM:SS.000Z`) parsed from `<pubDate>`, if valid.
    pub published_at: Option<String>,
    /// Optional item `<description>` text (trimmed).
    pub description: Option<String>,
    /// Optional author (`<dc:creator>` takes precedence over `<author>`).
    pub author: Option<String>,
    /// Lowercased item `<language>`, falling back to channel-level `<language>`.
    pub language: Option<String>,
    /// Optional `<guid>` identifier.
    pub guid: Option<String>,
    /// Zero or more `<category>` values.
    pub categories: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveField {
    None,
    ChannelLanguage,
    Title,
    Link,
    PubDate,
    Description,
    DcCreator,
    Author,
    ItemLanguage,
    Guid,
    Category,
}

#[derive(Debug, Default)]
struct ItemBuilder {
    title: Option<String>,
    link: Option<String>,
    pub_date: Option<String>,
    description: Option<String>,
    dc_creator: Option<String>,
    author: Option<String>,
    language: Option<String>,
    guid: Option<String>,
    categories: Vec<String>,
}

fn decode_general_ref(eref: &BytesRef<'_>) -> String {
    if let Ok(Some(ch)) = eref.resolve_char_ref() {
        return ch.to_string();
    }
    let name = eref.as_ref();
    if let Some(resolved) = resolve_xml_entity(name) {
        return resolved.to_string();
    }
    format!("&{name};")
}

/// Parse an RSS `<pubDate>` string into canonical UTC ISO-8601 (`YYYY-MM-DDTHH:MM:SS.000Z`).
///
/// Returns `None` if the date cannot be parsed rather than failing the whole feed.
#[must_use]
pub fn parse_rss_pub_date(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    // 1. Standard RSS 2.0 RFC 2822 (e.g. "Mon, 06 Sep 2021 12:34:56 +0000" or "GMT").
    if let Some(iso) = try_parse_rfc2822(trimmed) {
        return Some(iso);
    }

    // Real-world RSS feeds occasionally emit a mismatched day-of-week prefix (e.g. "Mon, 12 Jul 2026 ...").
    // JS `new Date(...)` ignores the weekday mismatch; strip `<day>, ` and retry RFC 2822 / naive formats.
    if let Some(comma) = trimmed.find(',') {
        let day_part = trimmed[..comma].trim();
        if day_part.len() == 3 && day_part.chars().all(|c| c.is_ascii_alphabetic()) {
            let without_day = trimmed[comma + 1..].trim();
            if let Some(iso) = try_parse_rfc2822(without_day) {
                return Some(iso);
            }
        }
    }

    // 2. RFC 3339 / ISO-8601 (e.g. "2026-07-12T10:20:30Z" or "2026-07-12T10:20:30+02:00").
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Some(
            dt.with_timezone(&Utc)
                .to_rfc3339_opts(SecondsFormat::Millis, true),
        );
    }

    // 3. Common naive timestamp fallbacks (treated as UTC).
    for fmt in [
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
        "%d %b %Y %H:%M:%S",
        "%a, %d %b %Y %H:%M:%S",
    ] {
        if let Ok(naive) = NaiveDateTime::parse_from_str(trimmed, fmt) {
            return Some(naive.and_utc().to_rfc3339_opts(SecondsFormat::Millis, true));
        }
    }

    // 4. Date-only ISO fallback ("2026-07-12").
    if let Ok(date) = NaiveDate::parse_from_str(trimmed, "%Y-%m-%d")
        && let Some(naive) = date.and_hms_opt(0, 0, 0)
    {
        return Some(naive.and_utc().to_rfc3339_opts(SecondsFormat::Millis, true));
    }

    None
}

fn try_parse_rfc2822(s: &str) -> Option<String> {
    if let Ok(dt) = DateTime::parse_from_rfc2822(s) {
        return Some(
            dt.with_timezone(&Utc)
                .to_rfc3339_opts(SecondsFormat::Millis, true),
        );
    }
    // Normalize common timezone abbreviations ("UTC", "Z") that chrono's strict RFC 2822
    // parser doesn't accept directly.
    let normalized = s
        .strip_suffix(" UTC")
        .or_else(|| s.strip_suffix(" utc"))
        .or_else(|| s.strip_suffix(" Z"))
        .map(|prefix| format!("{prefix} +0000"));
    if let Some(norm) = &normalized
        && let Ok(dt) = DateTime::parse_from_rfc2822(norm)
    {
        return Some(
            dt.with_timezone(&Utc)
                .to_rfc3339_opts(SecondsFormat::Millis, true),
        );
    }
    None
}

/// Stream-parse RSS `<item>` blocks from an XML string.
///
/// Linear-time, zero-regex-backtracking replacement for `srv/lib/rss-parse.js`.
#[must_use]
pub fn parse_rss_xml(xml: &str) -> Vec<RssItem> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);
    reader.config_mut().check_end_names = false;

    let mut channel_language: Option<String> = None;
    let mut items: Vec<RssItem> = Vec::new();

    let mut in_item = false;
    // Depth relative to the `<item>` element: 0 = inside `<item>` directly, 1 = inside direct child.
    let mut item_child_depth: usize = 0;
    let mut current_item = ItemBuilder::default();
    let mut active_field = ActiveField::None;
    let mut field_buf = String::new();

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let raw_name = e.name();
                let tag = raw_name.as_ref().to_ascii_lowercase();

                if !in_item {
                    if tag == "item" {
                        in_item = true;
                        item_child_depth = 0;
                        current_item = ItemBuilder::default();
                        active_field = ActiveField::None;
                        field_buf.clear();
                    } else if tag == "language" && channel_language.is_none() {
                        active_field = ActiveField::ChannelLanguage;
                        field_buf.clear();
                    }
                } else {
                    item_child_depth += 1;
                    if item_child_depth == 1 {
                        active_field = match tag.as_str() {
                            "title" => ActiveField::Title,
                            "link" => ActiveField::Link,
                            "pubdate" => ActiveField::PubDate,
                            "description" => ActiveField::Description,
                            "dc:creator" => ActiveField::DcCreator,
                            "author" => ActiveField::Author,
                            "language" => ActiveField::ItemLanguage,
                            "guid" => ActiveField::Guid,
                            "category" => ActiveField::Category,
                            _ => ActiveField::None,
                        };
                        field_buf.clear();
                    }
                }
            }
            Ok(Event::Text(e)) => {
                if active_field != ActiveField::None {
                    field_buf.push_str(e.as_ref());
                }
            }
            Ok(Event::CData(e)) => {
                if active_field != ActiveField::None {
                    field_buf.push_str(e.as_ref());
                }
            }
            Ok(Event::GeneralRef(e)) => {
                if active_field != ActiveField::None {
                    field_buf.push_str(&decode_general_ref(&e));
                }
            }
            Ok(Event::End(e)) => {
                let raw_name = e.name();
                let tag = raw_name.as_ref().to_ascii_lowercase();

                if !in_item {
                    if tag == "language" && active_field == ActiveField::ChannelLanguage {
                        let val = field_buf.trim().to_ascii_lowercase();
                        if !val.is_empty() && channel_language.is_none() {
                            channel_language = Some(val);
                        }
                        active_field = ActiveField::None;
                        field_buf.clear();
                    }
                } else if tag == "item" && item_child_depth == 0 {
                    in_item = false;
                    active_field = ActiveField::None;
                    field_buf.clear();

                    let title = current_item.title.take().unwrap_or_default();
                    let link = current_item.link.take().unwrap_or_default();
                    if !title.is_empty() && !link.is_empty() {
                        let published_at = current_item
                            .pub_date
                            .as_deref()
                            .and_then(parse_rss_pub_date);
                        let author = current_item.dc_creator.or(current_item.author);
                        items.push(RssItem {
                            title,
                            link,
                            published_at,
                            description: current_item.description,
                            author,
                            language: current_item.language,
                            guid: current_item.guid,
                            categories: current_item.categories,
                        });
                    }
                    current_item = ItemBuilder::default();
                } else if item_child_depth > 0 {
                    if item_child_depth == 1 && active_field != ActiveField::None {
                        let val = field_buf.trim().to_string();
                        match active_field {
                            ActiveField::Title
                                if current_item.title.is_none() && !val.is_empty() =>
                            {
                                current_item.title = Some(val);
                            }
                            ActiveField::Link if current_item.link.is_none() && !val.is_empty() => {
                                current_item.link = Some(val);
                            }
                            ActiveField::PubDate
                                if current_item.pub_date.is_none() && !val.is_empty() =>
                            {
                                current_item.pub_date = Some(val);
                            }
                            ActiveField::Description
                                if current_item.description.is_none() && !val.is_empty() =>
                            {
                                current_item.description = Some(val);
                            }
                            ActiveField::DcCreator
                                if current_item.dc_creator.is_none() && !val.is_empty() =>
                            {
                                current_item.dc_creator = Some(val);
                            }
                            ActiveField::Author
                                if current_item.author.is_none() && !val.is_empty() =>
                            {
                                current_item.author = Some(val);
                            }
                            ActiveField::ItemLanguage
                                if current_item.language.is_none() && !val.is_empty() =>
                            {
                                current_item.language = Some(val.to_ascii_lowercase());
                            }
                            ActiveField::Guid if current_item.guid.is_none() && !val.is_empty() => {
                                current_item.guid = Some(val);
                            }
                            ActiveField::Category if !val.is_empty() => {
                                current_item.categories.push(val);
                            }
                            _ => {}
                        }
                        active_field = ActiveField::None;
                        field_buf.clear();
                    }
                    item_child_depth -= 1;
                }
            }
            Ok(Event::Eof) => break,
            Err(_) => break,
            _ => {}
        }
    }

    // Apply channel-level <language> fallback to any item without an explicit item <language>.
    if let Some(ch_lang) = channel_language {
        for item in &mut items {
            if item.language.is_none() {
                item.language = Some(ch_lang.clone());
            }
        }
    }

    items
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sap_community_rss_with_cdata_dc_creator_categories_and_channel_language() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:dc="http://purl.org/dc/elements/1.1/">
  <channel>
    <title>SAP Community Blogs</title>
    <language>en-US</language>
    <item>
      <title><![CDATA[What's New in SAP CAP 10 &amp; BTP]]></title>
      <link>https://community.sap.com/t5/cap-10/ba-p/1001</link>
      <pubDate>Mon, 12 Jul 2026 14:30:00 GMT</pubDate>
      <description><![CDATA[<p>Deep dive into CAP 10 features.</p>]]></description>
      <author>ignored@example.com</author>
      <dc:creator><![CDATA[Thomas Jung]]></dc:creator>
      <guid isPermaLink="false">sap-blog-1001</guid>
      <category><![CDATA[SAP BTP]]></category>
      <category>CAP</category>
      <category>   </category>
    </item>
    <item>
      <title>SAP HANA Cloud &amp; Knowledge Graph</title>
      <link>https://community.sap.com/t5/hana-kg/ba-p/1002</link>
      <pubDate>2026-07-13T08:15:00Z</pubDate>
      <author>author@sap.com</author>
      <language>DE</language>
    </item>
    <item>
      <title>Missing Link Should Be Dropped</title>
    </item>
    <item>
      <link>https://community.sap.com/missing-title</link>
    </item>
  </channel>
</rss>"#;

        let items = parse_rss_xml(xml);
        assert_eq!(items.len(), 2);

        let first = &items[0];
        assert_eq!(first.title, "What's New in SAP CAP 10 &amp; BTP");
        assert_eq!(first.link, "https://community.sap.com/t5/cap-10/ba-p/1001");
        assert_eq!(
            first.published_at.as_deref(),
            Some("2026-07-12T14:30:00.000Z")
        );
        assert_eq!(
            first.description.as_deref(),
            Some("<p>Deep dive into CAP 10 features.</p>")
        );
        // dc:creator wins over <author>
        assert_eq!(first.author.as_deref(), Some("Thomas Jung"));
        // Falls back to channel <language>
        assert_eq!(first.language.as_deref(), Some("en-us"));
        assert_eq!(first.guid.as_deref(), Some("sap-blog-1001"));
        assert_eq!(first.categories, vec!["SAP BTP", "CAP"]);

        let second = &items[1];
        assert_eq!(second.title, "SAP HANA Cloud & Knowledge Graph");
        assert_eq!(
            second.published_at.as_deref(),
            Some("2026-07-13T08:15:00.000Z")
        );
        assert_eq!(second.author.as_deref(), Some("author@sap.com"));
        // Item-level language overrides channel language
        assert_eq!(second.language.as_deref(), Some("de"));
        assert!(second.guid.is_none());
        assert!(second.categories.is_empty());
    }

    #[test]
    fn handles_unparseable_pubdate_and_late_channel_language() {
        let xml = r#"
<rss version="2.0">
  <channel>
    <item>
      <title>Hello</title>
      <link>https://example.org/1</link>
      <pubDate>not-a-valid-date</pubDate>
    </item>
    <language>EN</language>
  </channel>
</rss>"#;

        let items = parse_rss_xml(xml);
        assert_eq!(items.len(), 1);
        assert!(items[0].published_at.is_none());
        assert_eq!(items[0].language.as_deref(), Some("en"));
    }

    #[test]
    fn handles_utc_suffix_and_empty_input() {
        assert_eq!(
            parse_rss_pub_date("Tue, 01 Dec 2026 09:00:00 UTC").as_deref(),
            Some("2026-12-01T09:00:00.000Z")
        );
        assert!(parse_rss_xml("").is_empty());
        assert!(parse_rss_xml("not xml at all").is_empty());
    }
}
