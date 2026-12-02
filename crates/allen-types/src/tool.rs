//! Model-visible tool schema descriptor.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Model-visible tool schema kept in `allen-types` so model and policy/sandbox crates stay independent.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ToolDeclaration {
    /// Registered name exposed to the model.
    pub name: String,
    /// Plain-language description of what the tool does and when to invoke it.
    pub description: String,
    /// JSON Schema object describing the tool's expected arguments.
    pub parameters: serde_json::Value,
    /// Optional provider strict-schema enforcement flag.
    pub strict: Option<bool>,
}

impl ToolDeclaration {
    /// Computes the deterministic lowercase SHA-256 hex digest of this tool's name and serialized JSON schema.
    #[must_use]
    pub fn schema_sha256(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.name.as_bytes());
        hasher.update(b"\0");
        let serialized = serde_json::to_string(&self.parameters).unwrap_or_default();
        hasher.update(serialized.as_bytes());
        let bytes = hasher.finalize();
        let mut out = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            use std::fmt::Write as _;
            let _ = write!(out, "{b:02x}");
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_sha256_is_deterministic_and_sensitive_to_name_and_schema() {
        let a = ToolDeclaration {
            name: "read".to_owned(),
            description: "Read a file".to_owned(),
            parameters: serde_json::json!({"type": "object", "properties": {"path": {"type": "string"}}}),
            strict: Some(true),
        };
        let b = ToolDeclaration {
            description: "Different description".to_owned(),
            ..a.clone()
        };
        let c = ToolDeclaration {
            name: "write".to_owned(),
            ..a.clone()
        };
        assert_eq!(a.schema_sha256(), b.schema_sha256());
        assert_ne!(a.schema_sha256(), c.schema_sha256());
        assert_eq!(a.schema_sha256().len(), 64);
    }
}
