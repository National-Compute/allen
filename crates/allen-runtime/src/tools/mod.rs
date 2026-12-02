//! Policy-gated [`Tool`] trait, [`TypedTool`] adapter, and [`ToolRegistry`] abstractions.
//!
//! Runtime callers invoke tools through [`ToolRegistry`] and authorize every invocation via
//! [`Tool::describe`] + [`Permit`] verification against [`PolicyGate::verify_permit`] before
//! execution. External tool authors can implement [`TypedTool`] and wrap it in
//! [`TypedToolAdapter`] for automatic JSON deserialization and schema enforcement.

pub mod typed;

#[cfg(feature = "schemars")]
#[cfg_attr(docsrs, doc(cfg(feature = "schemars")))]
pub use typed::json_schema_for;
pub use typed::{TypedTool, TypedToolAdapter};

use allen_policy::policy::{ActionDescriptor, EffectClass, Permit, PolicyGate, ToolIdentity};
use allen_types::tool::ToolDeclaration;
use futures_util::future::BoxFuture;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Arc, PoisonError, RwLock};

/// Concurrency scheduling hint reported by [`Tool::mode`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecutionMode {
    /// Tool has no workspace side effects and may execute concurrently with other parallel
    /// tool calls in the same turn (`read`, `ls`, `find`, `grep`).
    Parallel,
    /// Tool mutates workspace state or spawns a subprocess and must run sequentially
    /// (`write`, `edit`, `bash`).
    Sequential,
}

/// Typed argument validation error returned by [`Tool::describe`].
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ToolDescribeError {
    /// Required JSON argument was omitted or set to `null`.
    MissingArgument(&'static str),
    /// Provided JSON argument had an invalid type or value.
    InvalidArgument {
        /// Parameter key from the tool's JSON schema.
        name: &'static str,
        /// Explanation of why the argument was rejected.
        reason: String,
    },
    /// Whole-payload JSON deserialization failed (for example, in [`TypedToolAdapter`]).
    InvalidArguments(String),
}

impl fmt::Display for ToolDescribeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingArgument(name) => write!(f, "missing required argument '{name}'"),
            Self::InvalidArgument { name, reason } => {
                write!(f, "invalid argument '{name}': {reason}")
            }
            Self::InvalidArguments(reason) => write!(f, "invalid arguments: {reason}"),
        }
    }
}

impl std::error::Error for ToolDescribeError {}

/// Error returned when constructing a [`StaticToolRegistry`].
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ToolRegistryError {
    /// Two or more supplied tools declared the same [`ToolDeclaration::name`].
    DuplicateTool(String),
}

impl fmt::Display for ToolRegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateTool(name) => write!(f, "duplicate tool name '{name}'"),
        }
    }
}

impl std::error::Error for ToolRegistryError {}

/// Outcome returned by [`Tool::execute`], distinguishing successful (possibly truncated)
/// tool output from policy, argument, cancellation, or backend errors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ToolOutput {
    /// Tool completed normally and produced model-visible UTF-8 text.
    Ok {
        /// Response text returned to the caller or model.
        text: String,
        /// `true` when line limits, walk caps, or byte caps shortened the response.
        truncated: bool,
    },
    /// Tool rejected arguments, failed permit verification, was cancelled, or hit an I/O or
    /// command error.
    Err(String),
}

impl ToolOutput {
    /// Constructs a successful [`Self::Ok`] tool output with its truncation flag.
    #[must_use]
    pub fn ok(text: impl Into<String>, truncated: bool) -> Self {
        Self::Ok {
            text: text.into(),
            truncated,
        }
    }

    /// Constructs a failed [`Self::Err`] tool output.
    #[must_use]
    pub fn err(text: impl Into<String>) -> Self {
        Self::Err(text.into())
    }

    /// Returns `true` when this output is [`Self::Err`].
    #[must_use]
    pub const fn is_error(&self) -> bool {
        matches!(self, Self::Err(_))
    }

    /// Returns the underlying text payload for both [`Self::Ok`] and [`Self::Err`].
    #[must_use]
    pub fn text(&self) -> &str {
        match self {
            Self::Ok { text, .. } | Self::Err(text) => text,
        }
    }

    /// Consumes `self` and returns the inner text payload for either variant.
    #[must_use]
    pub fn into_text(self) -> String {
        match self {
            Self::Ok { text, .. } | Self::Err(text) => text,
        }
    }

    /// Returns `true` when this output succeeded and was truncated; always `false` for
    /// [`Self::Err`].
    #[must_use]
    pub const fn truncated(&self) -> bool {
        match self {
            Self::Ok { truncated, .. } => *truncated,
            Self::Err(_) => false,
        }
    }
}

/// Policy-checked tool callable by an agent runtime.
///
/// Callers first pass raw JSON arguments to [`Self::describe`] to build an
/// [`ActionDescriptor`] for [`PolicyGate`] authorization, then supply the minted [`Permit`]
/// and the same [`PolicyGate`] to [`Self::execute`].
pub trait Tool: Send + Sync {
    /// Returns the JSON-schema declaration advertised to the model.
    fn declaration(&self) -> &ToolDeclaration;

    /// Returns the stable tool identity (name, implementation ID, and schema SHA-256) bound
    /// into [`ActionDescriptor`] and [`Permit`] checks.
    fn identity(&self) -> &ToolIdentity;

    /// Returns the side-effect class (`ReadFs`, `WriteFs`, `SpawnProcess`, etc.) checked
    /// against the caller's policy ceiling.
    fn effect_class(&self) -> EffectClass;

    /// Returns whether the runtime may schedule this tool in parallel with other calls or must
    /// run it sequentially.
    fn mode(&self) -> ExecutionMode;

    /// Validates required JSON arguments and builds the [`ActionDescriptor`] submitted to a
    /// [`PolicyGate`] prior to execution.
    ///
    /// # Errors
    ///
    /// Returns [`ToolDescribeError::MissingArgument`] when a required argument is absent or
    /// `null`, [`ToolDescribeError::InvalidArgument`] when an argument has the wrong JSON
    /// type, or [`ToolDescribeError::InvalidArguments`] when typed payload deserialization
    /// fails.
    fn describe(
        &self,
        arguments: &serde_json::Value,
    ) -> Result<ActionDescriptor, ToolDescribeError>;

    /// Re-validates `arguments` and `permit` synchronously against `gate`, then executes the
    /// tool while observing cancellation on `cancel`.
    ///
    /// Never panics on bad arguments or denied permits; instead returns [`ToolOutput::Err`].
    fn execute(
        &self,
        arguments: serde_json::Value,
        permit: Permit,
        gate: Arc<dyn PolicyGate>,
        cancel: tokio::sync::watch::Receiver<bool>,
    ) -> BoxFuture<'static, ToolOutput>;
}

/// Tool lookup and runtime allowlist-filtering interface consumed by agent runtimes.
///
/// Supports static tool sets ([`StaticToolRegistry`]), dynamic allowlist narrowing, and
/// external tool providers (such as MCP servers or skills).
pub trait ToolRegistry: Send + Sync {
    /// Returns all registered tools currently permitted by the active allowlist filter.
    fn active_tools(&self) -> Vec<Arc<dyn Tool>>;

    /// Looks up a single tool by its declared name, returning `None` if it is unregistered or
    /// excluded by the active allowlist filter.
    fn lookup(&self, name: &str) -> Option<Arc<dyn Tool>>;

    /// Replaces the active allowlist filter; `Some(names)` restricts visibility to those tool
    /// names, and `None` restores all registered tools.
    fn set_allowed_names(&self, allowed: Option<Vec<String>>);

    /// Returns a copy of the active allowlist filter, or `None` when unfiltered.
    fn allowed_names(&self) -> Option<Vec<String>> {
        None
    }

    /// Returns `true` unless an active allowlist filter explicitly excludes `name`.
    fn is_allowed_by_filter(&self, _name: &str) -> bool {
        true
    }
}

/// Thread-safe [`ToolRegistry`] backed by a deterministic [`BTreeMap`] that rejects duplicate
/// tool names at construction and supports dynamic allowlist filtering via [`RwLock`].
///
/// # Examples
///
/// ```rust
/// use allen_policy::policy::{ActionDescriptor, EffectClass, Permit, PolicyGate, ToolIdentity};
/// use allen_runtime::tools::{
///     ExecutionMode, StaticToolRegistry, Tool, ToolDescribeError, ToolOutput, ToolRegistry,
/// };
/// use allen_types::tool::ToolDeclaration;
/// use futures_util::future::BoxFuture;
/// use std::sync::Arc;
/// use tokio::sync::watch;
///
/// struct MockTool {
///     decl: ToolDeclaration,
///     ident: ToolIdentity,
/// }
///
/// impl MockTool {
///     fn new(name: &str) -> Self {
///         let decl = ToolDeclaration {
///             name: name.to_owned(),
///             description: "Mock tool".to_owned(),
///             parameters: serde_json::json!({"type": "object", "properties": {}}),
///             strict: None,
///         };
///         let ident = ToolIdentity {
///             name: name.to_owned(),
///             implementation_id: "mock".into(),
///             schema_sha256: decl.schema_sha256(),
///         };
///         Self { decl, ident }
///     }
/// }
///
/// impl Tool for MockTool {
///     fn declaration(&self) -> &ToolDeclaration { &self.decl }
///     fn identity(&self) -> &ToolIdentity { &self.ident }
///     fn effect_class(&self) -> EffectClass { EffectClass::ReadFs }
///     fn mode(&self) -> ExecutionMode { ExecutionMode::Parallel }
///     fn describe(&self, args: &serde_json::Value) -> Result<ActionDescriptor, ToolDescribeError> {
///         Ok(ActionDescriptor::new(
///             self.ident.clone(),
///             EffectClass::ReadFs,
///             vec![],
///             args,
///         ))
///     }
///     fn execute(&self, _args: serde_json::Value, _permit: Permit, _gate: Arc<dyn PolicyGate>, _cancel: watch::Receiver<bool>) -> BoxFuture<'static, ToolOutput> {
///         Box::pin(async { ToolOutput::ok("ok", false) })
///     }
/// }
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let reg = StaticToolRegistry::try_new(vec![Arc::new(MockTool::new("ping")), Arc::new(MockTool::new("status"))])?;
/// assert_eq!(reg.active_tools().len(), 2);
///
/// // Narrow the active tool set dynamically without rebuilding the registry.
/// reg.set_allowed_names(Some(vec!["ping".to_owned()]));
/// assert!(reg.lookup("ping").is_some());
/// assert!(reg.lookup("status").is_none());
/// assert!(!reg.is_allowed_by_filter("status"));
/// # Ok(())
/// # }
/// ```
#[derive(Default)]
pub struct StaticToolRegistry {
    tools: BTreeMap<String, Arc<dyn Tool>>,
    allowed: RwLock<Option<BTreeSet<String>>>,
}

impl StaticToolRegistry {
    /// Builds a registry from `tools` indexed by [`ToolDeclaration::name`].
    ///
    /// # Errors
    ///
    /// Returns [`ToolRegistryError::DuplicateTool`] if two tools declare the same name.
    pub fn try_new(tools: Vec<Arc<dyn Tool>>) -> Result<Self, ToolRegistryError> {
        let mut map = BTreeMap::new();
        for tool in tools {
            let name = tool.declaration().name.clone();
            if map.contains_key(&name) {
                return Err(ToolRegistryError::DuplicateTool(name));
            }
            map.insert(name, tool);
        }
        Ok(Self {
            tools: map,
            allowed: RwLock::new(None),
        })
    }
}

impl ToolRegistry for StaticToolRegistry {
    fn active_tools(&self) -> Vec<Arc<dyn Tool>> {
        let allowed = self.allowed.read().unwrap_or_else(PoisonError::into_inner);
        self.tools
            .iter()
            .filter(|(name, _)| allowed.as_ref().is_none_or(|set| set.contains(*name)))
            .map(|(_, tool)| Arc::clone(tool))
            .collect()
    }

    fn lookup(&self, name: &str) -> Option<Arc<dyn Tool>> {
        let allowed = self.allowed.read().unwrap_or_else(PoisonError::into_inner);
        if let Some(ref set) = *allowed
            && !set.contains(name)
        {
            return None;
        }
        self.tools.get(name).cloned()
    }

    fn set_allowed_names(&self, allowed: Option<Vec<String>>) {
        let mut guard = self.allowed.write().unwrap_or_else(PoisonError::into_inner);
        *guard = allowed.map(|v| v.into_iter().collect());
    }

    fn allowed_names(&self) -> Option<Vec<String>> {
        let guard = self.allowed.read().unwrap_or_else(PoisonError::into_inner);
        guard.as_ref().map(|set| set.iter().cloned().collect())
    }

    fn is_allowed_by_filter(&self, name: &str) -> bool {
        let allowed = self.allowed.read().unwrap_or_else(PoisonError::into_inner);
        allowed.as_ref().is_none_or(|set| set.contains(name))
    }
}
