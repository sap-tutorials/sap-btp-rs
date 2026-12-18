//! Strict input validation for Credential Store namespaces, aliases, and write payloads.

use crate::error::{CredStoreError, Result};

/// Maximum permitted length for a Credential Store namespace or alias.
pub const MAX_IDENTIFIER_LEN: usize = 128;

/// Validate a Credential Store namespace (`sapcp-credstore-namespace` header).
///
/// Must match `^[A-Za-z0-9_.-]{1,128}$` and must not contain path-traversal segments (`..` or `.`).
pub fn validate_namespace(namespace: &str) -> Result<()> {
    validate_identifier("namespace", namespace)
}

/// Validate a Credential Store credential alias (`name` query/body parameter).
///
/// Must match `^[A-Za-z0-9_.-]{1,128}$` and must not contain path-traversal segments (`..` or `.`).
pub fn validate_alias(alias: &str) -> Result<()> {
    validate_identifier("alias", alias)
}

/// Validate that a secret value being written is non-empty.
pub fn validate_write_value(value: &str) -> Result<()> {
    if value.is_empty() {
        return Err(CredStoreError::Validation(
            "secret write value must not be empty".to_string(),
        ));
    }
    Ok(())
}

fn validate_identifier(kind: &str, value: &str) -> Result<()> {
    if value.is_empty() {
        return Err(CredStoreError::Validation(format!(
            "{kind} must not be empty"
        )));
    }
    if value.len() > MAX_IDENTIFIER_LEN {
        return Err(CredStoreError::Validation(format!(
            "{kind} exceeds maximum length of {MAX_IDENTIFIER_LEN} characters"
        )));
    }
    if value == "." || value == ".." || value.contains("..") {
        return Err(CredStoreError::Validation(format!(
            "{kind} contains forbidden path-traversal sequence"
        )));
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err(CredStoreError::Validation(format!(
            "{kind} must match ^[A-Za-z0-9_.-]{{1,{MAX_IDENTIFIER_LEN}}}$"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_valid_namespaces_and_aliases() {
        for valid in [
            "a",
            "default",
            "my-app.prod_01",
            "sap.btp-credstore_ns.v2",
            &"a".repeat(MAX_IDENTIFIER_LEN),
        ] {
            assert!(validate_namespace(valid).is_ok(), "namespace {valid:?}");
            assert!(validate_alias(valid).is_ok(), "alias {valid:?}");
        }
    }

    #[test]
    fn rejects_empty_and_overlong_identifiers() {
        assert!(validate_namespace("").is_err());
        assert!(validate_alias("").is_err());

        let too_long = "x".repeat(MAX_IDENTIFIER_LEN + 1);
        assert!(validate_namespace(&too_long).is_err());
        assert!(validate_alias(&too_long).is_err());
    }

    #[test]
    fn rejects_path_traversal_and_control_characters() {
        for invalid in [
            ".",
            "..",
            "../secret",
            "foo/bar",
            "foo\\bar",
            "a..b",
            "has space",
            "line\nbreak",
            "cr\r\nheader-inject",
            "null\0byte",
            "query?name=x",
            "pct%2e%2e",
            "unicode-\u{00e9}",
        ] {
            assert!(
                validate_namespace(invalid).is_err(),
                "namespace {invalid:?} should be rejected"
            );
            assert!(
                validate_alias(invalid).is_err(),
                "alias {invalid:?} should be rejected"
            );
        }
    }

    #[test]
    fn rejects_empty_write_value() {
        assert!(validate_write_value("").is_err());
        assert!(validate_write_value("s3cr3t").is_ok());
    }
}
