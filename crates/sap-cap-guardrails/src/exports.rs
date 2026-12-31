//! Off-heap RFC-4180 CSV-ZIP and Excel `.xlsx` export builders.
//!
//! Pure-Rust, zero-`unsafe` archive and spreadsheet generation using `zip` (`deflate-flate2` /
//! `miniz_oxide`) and `rust_xlsxwriter` so large analytics and data exports stay off the Node.js
//! V8 heap.

use std::borrow::Cow;
use std::io::{Cursor, Write};

use rust_xlsxwriter::{Format, Workbook};
use serde::{Deserialize, Serialize};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

/// A single CSV file entry to package into a ZIP archive via [`build_csv_zip`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CsvZipEntry {
    /// Entry file name inside the archive (e.g. `"completions.csv"`). Must be non-empty and
    /// free of path traversal segments (`..`) or leading slashes.
    pub file_name: String,
    /// Column headers written as the first row (omitted if empty).
    pub headers: Vec<String>,
    /// Data rows written below `headers`.
    pub rows: Vec<Vec<String>>,
}

/// Escape a single CSV field per RFC-4180: quotes fields containing `,`, `"`, `\n`, or `\r`
/// and doubles internal `"` characters.
#[must_use]
pub fn escape_csv_field(value: &str) -> Cow<'_, str> {
    if !value
        .bytes()
        .any(|b| matches!(b, b',' | b'"' | b'\n' | b'\r'))
    {
        return Cow::Borrowed(value);
    }

    let mut escaped = String::with_capacity(value.len() + 2);
    escaped.push('"');
    for ch in value.chars() {
        if ch == '"' {
            escaped.push('"');
        }
        escaped.push(ch);
    }
    escaped.push('"');
    Cow::Owned(escaped)
}

fn write_csv_row<W: Write>(writer: &mut W, fields: &[String]) -> Result<(), String> {
    for (idx, field) in fields.iter().enumerate() {
        if idx > 0 {
            writer
                .write_all(b",")
                .map_err(|e| format!("failed writing CSV comma: {e}"))?;
        }
        let escaped = escape_csv_field(field);
        writer
            .write_all(escaped.as_bytes())
            .map_err(|e| format!("failed writing CSV field: {e}"))?;
    }
    writer
        .write_all(b"\r\n")
        .map_err(|e| format!("failed writing CSV CRLF: {e}"))
}

fn validate_zip_entry_name(name: &str) -> Result<&str, String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err("ZIP entry file_name cannot be empty".to_string());
    }
    if trimmed.starts_with('/') || trimmed.starts_with('\\') || trimmed.contains('\\') {
        return Err(format!("invalid ZIP entry file_name '{trimmed}'"));
    }
    if trimmed.split('/').any(|seg| seg.is_empty() || seg == "..") {
        return Err(format!(
            "ZIP entry file_name '{trimmed}' contains unsafe path segment"
        ));
    }
    Ok(trimmed)
}

/// Build an in-memory Deflate-compressed ZIP archive containing one or more RFC-4180 CSV files.
pub fn build_csv_zip(files: &[CsvZipEntry]) -> Result<Vec<u8>, String> {
    let cursor = Cursor::new(Vec::new());
    let mut zip = ZipWriter::new(cursor);
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

    for entry in files {
        let name = validate_zip_entry_name(&entry.file_name)?;
        zip.start_file(name, options)
            .map_err(|e| format!("failed starting ZIP entry '{name}': {e}"))?;

        if !entry.headers.is_empty() {
            write_csv_row(&mut zip, &entry.headers)?;
        }
        for row in &entry.rows {
            write_csv_row(&mut zip, row)?;
        }
    }

    let finished = zip
        .finish()
        .map_err(|e| format!("failed finalizing ZIP archive: {e}"))?;
    Ok(finished.into_inner())
}

/// Sanitize an Excel worksheet tab name: strips forbidden characters (`\ / ? * [ ] :`),
/// trims whitespace, caps length to 31 characters, and falls back to `"Sheet1"` if empty.
fn sanitize_sheet_name(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|&ch| !matches!(ch, '\\' | '/' | '?' | '*' | '[' | ']' | ':'))
        .collect();
    let trimmed = cleaned.trim().trim_matches('\'');
    let capped: String = trimmed.chars().take(31).collect();
    if capped.is_empty() {
        "Sheet1".to_string()
    } else {
        capped
    }
}

/// Build an in-memory `.xlsx` workbook with a bold header row and string data cells.
pub fn build_analytics_xlsx(
    sheet_name: &str,
    headers: &[String],
    rows: &[Vec<String>],
) -> Result<Vec<u8>, String> {
    let mut workbook = Workbook::new();
    let worksheet = workbook.add_worksheet();

    let safe_name = sanitize_sheet_name(sheet_name);
    worksheet
        .set_name(&safe_name)
        .map_err(|e| format!("failed setting worksheet name '{safe_name}': {e}"))?;

    let header_format = Format::new().set_bold();
    let mut row_idx: u32 = 0;

    if !headers.is_empty() {
        for (col_idx, header) in headers.iter().enumerate() {
            let col = u16::try_from(col_idx)
                .map_err(|_| format!("column index {col_idx} exceeds Excel maximum"))?;
            worksheet
                .write_string_with_format(row_idx, col, header, &header_format)
                .map_err(|e| format!("failed writing header cell (0, {col}): {e}"))?;
        }
        row_idx += 1;
    }

    for row in rows {
        for (col_idx, cell) in row.iter().enumerate() {
            let col = u16::try_from(col_idx)
                .map_err(|_| format!("column index {col_idx} exceeds Excel maximum"))?;
            worksheet
                .write_string(row_idx, col, cell)
                .map_err(|e| format!("failed writing cell ({row_idx}, {col}): {e}"))?;
        }
        row_idx = row_idx
            .checked_add(1)
            .ok_or_else(|| "row count exceeds u32 maximum".to_string())?;
    }

    workbook
        .save_to_buffer()
        .map_err(|e| format!("failed serializing XLSX workbook: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use zip::ZipArchive;

    #[test]
    fn rfc4180_csv_escaping_handles_special_chars() {
        assert_eq!(escape_csv_field("plain"), "plain");
        assert_eq!(escape_csv_field("hello, world"), "\"hello, world\"");
        assert_eq!(escape_csv_field("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(escape_csv_field("line1\nline2"), "\"line1\nline2\"");
        assert_eq!(escape_csv_field("cr\rhere"), "\"cr\rhere\"");
    }

    #[test]
    fn builds_valid_deflated_csv_zip_archive() {
        let bytes = build_csv_zip(&[
            CsvZipEntry {
                file_name: "users.csv".into(),
                headers: vec!["id".into(), "note".into()],
                rows: vec![
                    vec!["1".into(), "plain".into()],
                    vec!["2".into(), "hello, \"SAP\"\nBTP".into()],
                ],
            },
            CsvZipEntry {
                file_name: "nested/summary.csv".into(),
                headers: vec!["metric".into(), "value".into()],
                rows: vec![vec!["completions".into(), "42".into()]],
            },
        ])
        .expect("zip build should succeed");

        let mut archive = ZipArchive::new(Cursor::new(bytes)).expect("valid ZIP archive");
        assert_eq!(archive.len(), 2);

        let mut users_csv = String::new();
        archive
            .by_name("users.csv")
            .unwrap()
            .read_to_string(&mut users_csv)
            .unwrap();
        assert_eq!(
            users_csv,
            "id,note\r\n1,plain\r\n2,\"hello, \"\"SAP\"\"\nBTP\"\r\n"
        );

        let mut summary_csv = String::new();
        archive
            .by_name("nested/summary.csv")
            .unwrap()
            .read_to_string(&mut summary_csv)
            .unwrap();
        assert_eq!(summary_csv, "metric,value\r\ncompletions,42\r\n");
    }

    #[test]
    fn rejects_unsafe_zip_entry_names() {
        assert!(
            build_csv_zip(&[CsvZipEntry {
                file_name: "../evil.csv".into(),
                headers: vec![],
                rows: vec![],
            }])
            .is_err()
        );
        assert!(
            build_csv_zip(&[CsvZipEntry {
                file_name: "/abs.csv".into(),
                headers: vec![],
                rows: vec![],
            }])
            .is_err()
        );
        assert!(
            build_csv_zip(&[CsvZipEntry {
                file_name: "   ".into(),
                headers: vec![],
                rows: vec![],
            }])
            .is_err()
        );
    }

    #[test]
    fn builds_valid_xlsx_workbook_with_sanitized_sheet_name() {
        let bytes = build_analytics_xlsx(
            "Analytics: Q4/2026 [Very Long Worksheet Name Exceeding 31 Chars]",
            &["Slug".into(), "Completions".into()],
            &[
                vec!["cap-node-intro".into(), "1250".into()],
                vec!["abap-cloud-rap".into(), "980".into()],
            ],
        )
        .expect("xlsx build should succeed");

        // `.xlsx` is an OOXML ZIP archive containing xl/workbook.xml and xl/worksheets/sheet1.xml.
        let mut archive = ZipArchive::new(Cursor::new(bytes)).expect("XLSX must be a valid ZIP");
        let mut workbook_xml = String::new();
        archive
            .by_name("xl/workbook.xml")
            .unwrap()
            .read_to_string(&mut workbook_xml)
            .unwrap();
        assert!(workbook_xml.contains("Analytics Q42026 Very Long Work"));

        let mut shared_or_sheet = String::new();
        if let Ok(mut f) = archive.by_name("xl/sharedStrings.xml") {
            f.read_to_string(&mut shared_or_sheet).unwrap();
        }
        let mut sheet_xml = String::new();
        archive
            .by_name("xl/worksheets/sheet1.xml")
            .unwrap()
            .read_to_string(&mut sheet_xml)
            .unwrap();
        let combined = format!("{shared_or_sheet}\n{sheet_xml}");
        assert!(combined.contains("cap-node-intro"));
        assert!(combined.contains("abap-cloud-rap"));
        assert!(combined.contains("Completions"));
    }

    #[test]
    fn handles_empty_zip_headerless_csv_and_blank_xlsx_sheet_name() {
        let empty_zip = build_csv_zip(&[]).expect("empty zip is valid");
        let archive = ZipArchive::new(Cursor::new(empty_zip)).expect("valid empty ZIP");
        assert_eq!(archive.len(), 0);

        let headerless = build_csv_zip(&[CsvZipEntry {
            file_name: "raw.csv".into(),
            headers: vec![],
            rows: vec![vec!["a".into(), "b".into()]],
        }])
        .expect("headerless csv zip");
        let mut archive = ZipArchive::new(Cursor::new(headerless)).unwrap();
        let mut content = String::new();
        archive
            .by_name("raw.csv")
            .unwrap()
            .read_to_string(&mut content)
            .unwrap();
        assert_eq!(content, "a,b\r\n");

        // Punctuation-only sheet name falls back cleanly to "Sheet1".
        let xlsx = build_analytics_xlsx(
            "***:::///",
            &[],
            &[vec!["SAP BTP — Café".into(), "100%".into()]],
        )
        .expect("fallback sheet name xlsx");
        let mut xl_archive = ZipArchive::new(Cursor::new(xlsx)).unwrap();
        let mut wb = String::new();
        xl_archive
            .by_name("xl/workbook.xml")
            .unwrap()
            .read_to_string(&mut wb)
            .unwrap();
        assert!(wb.contains("Sheet1"));
    }
}
