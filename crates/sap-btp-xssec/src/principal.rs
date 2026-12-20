//! Authenticated principal / security context extracted from validated XSUAA or IAS JWTs.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::{Result, XssecError};

/// Prefix resolved against the bound XSUAA `xsappname` when checking local application scopes.
pub const XSAPPNAME_PREFIX: &str = "$XSAPPNAME.";

/// Identity provider that issued and signed the validated JWT.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthProvider {
    /// SAP Authorization and Trust Management Service (XSUAA).
    Xsuaa,
    /// SAP Cloud Identity Services (IAS / Identity Authentication).
    Ias,
}

impl fmt::Display for AuthProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Xsuaa => f.write_str("xsuaa"),
            Self::Ias => f.write_str("ias"),
        }
    }
}

/// Validated identity and authorization context extracted from an XSUAA or IAS JWT.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthenticatedPrincipal {
    /// Provider that issued the token (`Xsuaa` or `Ias`).
    pub provider: AuthProvider,
    /// Subject identifier (`sub` claim).
    pub subject: String,
    /// User UUID / SAP ID (`user_uuid` claim in XSUAA, where `sap.default` tokens carry
    /// the canonical SAP ID such as `I809764`, or `user_uuid`/`scim_id` in IAS).
    #[serde(default)]
    pub user_uuid: Option<String>,
    /// Username (`user_name` for XSUAA or `preferred_username` for IAS).
    pub user_name: Option<String>,
    /// Email address (`email` claim).
    pub email: Option<String>,
    /// Given / first name (`given_name` claim).
    pub given_name: Option<String>,
    /// Family / last name (`family_name` claim).
    pub family_name: Option<String>,
    /// Identity origin (`origin` for XSUAA, `ias_iss` or `iss` for IAS).
    pub origin: Option<String>,
    /// Tenant / identity zone GUID (`zid` for XSUAA or `app_tid` for IAS).
    pub zone_uuid: Option<String>,
    /// OAuth2 client ID (`cid` for XSUAA or `azp` for IAS).
    pub client_id: Option<String>,
    /// Token issuer (`iss` claim).
    pub issuer: String,
    /// Raw scopes granted by the JWT (`scope` claim).
    pub scopes: Vec<String>,
    /// Bound XSUAA `xsappname` used to expand `$XSAPPNAME.<Scope>` checks.
    pub xsappname: Option<String>,
}

/// Alias matching SAP `@sap/xssec` terminology (`SecurityContext`).
pub type SecurityContext = AuthenticatedPrincipal;

impl AuthenticatedPrincipal {
    /// Check whether the principal holds `scope`.
    ///
    /// Accepts both fully-qualified scopes (e.g. `"my-app!t1.Admin"`, `"openid"`) and
    /// `$XSAPPNAME.<Scope>` placeholders (e.g. `"$XSAPPNAME.Admin"`), which are resolved
    /// against [`Self::xsappname`].
    #[must_use]
    pub fn has_scope(&self, scope: &str) -> bool {
        if let Some(local) = scope.strip_prefix(XSAPPNAME_PREFIX) {
            return self.has_local_scope(local);
        }
        self.scopes.iter().any(|s| s == scope)
    }

    /// Check whether the principal holds the application-local scope `<xsappname>.<local_scope>`.
    ///
    /// Returns `false` if [`Self::xsappname`] is not configured or empty.
    #[must_use]
    pub fn has_local_scope(&self, local_scope: &str) -> bool {
        let local = local_scope
            .strip_prefix(XSAPPNAME_PREFIX)
            .unwrap_or(local_scope);
        let Some(app) = self.xsappname.as_deref().filter(|a| !a.is_empty()) else {
            return false;
        };
        let expected = format!("{app}.{local}");
        self.scopes.iter().any(|s| s == &expected)
    }

    /// Ensure the principal holds `scope` (supports both full scopes and `$XSAPPNAME.<Scope>`),
    /// returning [`XssecError::Forbidden`] if missing.
    pub fn require_scope(&self, scope: &str) -> Result<()> {
        if self.has_scope(scope) {
            Ok(())
        } else {
            Err(XssecError::Forbidden(format!(
                "missing required scope '{scope}'"
            )))
        }
    }

    /// Return a human-friendly display name for logging, audit trails, and UI greetings.
    ///
    /// Resolution order:
    /// 1. `given_name` + `family_name` (when non-empty)
    /// 2. `user_name`
    /// 3. `email`
    /// 4. `subject`
    #[must_use]
    pub fn display_name(&self) -> String {
        let given = self
            .given_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let family = self
            .family_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        match (given, family) {
            (Some(g), Some(f)) => format!("{g} {f}"),
            (Some(g), None) => g.to_string(),
            (None, Some(f)) => f.to_string(),
            (None, None) => self
                .user_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    self.email
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                })
                .unwrap_or(&self.subject)
                .to_string(),
        }
    }
}
