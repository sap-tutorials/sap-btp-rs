/**
 * TypeScript definitions for `@sap-tutorials/cap-native` — Rust guardrails
 * backed by `sap-cap-guardrails` (`sqlparser`, `spargebra`, memory & similarity checks).
 */

export interface MemoryGuardrailOptions {
  /** Maximum permitted character length of a memory entry. */
  maxLength?: number;
  /** Whether to reject entries containing suspected credentials or secrets. */
  blockSecrets?: boolean;
  /** Whether to reject entries containing prompt-injection patterns. */
  blockPromptInjection?: boolean;
}

export interface MemoryGuardrailResult {
  /** `true` when the text passed all configured memory guardrails. */
  allowed: boolean;
  /** Human-readable reason codes when `allowed` is `false`. */
  reasons: string[];
  /** Sanitized or normalized text when applicable. */
  sanitized?: string;
}

export interface SqlValidationOptions {
  /** Optional allowlist of permitted table or view identifiers (case-insensitive). */
  allowedTables?: string[];
  /** Maximum number of statements permitted (defaults to `1`). */
  maxStatements?: number;
}

export interface SparqlValidationOptions {
  /** Permit `ASK` queries in addition to `SELECT` (defaults to `true`). */
  allowAsk?: boolean;
  /** Permit `CONSTRUCT` queries in addition to `SELECT` (defaults to `true`). */
  allowConstruct?: boolean;
  /** Permit `DESCRIBE` queries in addition to `SELECT` (defaults to `true`). */
  allowDescribe?: boolean;
}

export interface ValidationResult {
  /** `true` when the query AST passed read-only validation. */
  valid: boolean;
  /** Diagnostic error message when `valid` is `false`. */
  reason?: string;
}

/**
 * Inspect text intended for persistent agent/user memory against secret-leakage,
 * prompt-injection, and length guardrails.
 */
export function checkMemoryGuardrails(
  text: string,
  options?: MemoryGuardrailOptions
): MemoryGuardrailResult;

/**
 * Compute normalized token-set Jaccard similarity in `[0.0, 1.0]` between two strings.
 */
export function jaccardSimilarity(a: string, b: string): number;

/**
 * Parse and validate via `sqlparser` AST that `sql` is strictly a read-only `SELECT`
 * statement (rejecting DML, DDL, multi-statement injection, and disallowed tables).
 */
export function validateSelectSql(
  sql: string,
  options?: SqlValidationOptions
): ValidationResult;

/**
 * Parse and validate via `spargebra` AST that `sparql` is strictly a read-only SPARQL
 * query (rejecting `INSERT`, `DELETE`, `LOAD`, `CLEAR`, `DROP`, `CREATE`, etc.).
 */
export function validateReadonlySparql(
  sparql: string,
  options?: SparqlValidationOptions
): ValidationResult;
