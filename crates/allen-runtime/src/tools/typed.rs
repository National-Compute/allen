//! Ergonomic typed-argument layer ([`TypedTool`] and [`TypedToolAdapter`]) for external
//! tool authors.

use super::{ExecutionMode, Tool, ToolDescribeError, ToolOutput};
use allen_policy::policy::{ActionDescriptor, EffectClass, Permit, PolicyGate, ToolIdentity};
use allen_types::tool::ToolDeclaration;
use futures_util::future::BoxFuture;
use serde::de::DeserializeOwned;
use std::sync::Arc;

/// Derives a JSON Schema [`serde_json::Value`] for any `T` implementing [`schemars::JsonSchema`].
///
/// Use this inside [`TypedTool::parameters_schema`] so the advertised tool schema stays in
/// sync with the `serde::Deserialize` argument struct.
///
/// # Examples
///
/// ```rust
/// use allen_runtime::tools::json_schema_for;
/// use schemars::JsonSchema;
/// use serde::Deserialize;
///
/// #[derive(Deserialize, JsonSchema)]
/// struct LookupArgs {
///     query: String,
///     limit: Option<u32>,
/// }
///
/// let schema = json_schema_for::<LookupArgs>();
/// assert_eq!(schema["type"], "object");
/// assert!(schema["properties"]["query"].is_object());
/// ```
#[cfg(feature = "schemars")]
#[cfg_attr(docsrs, doc(cfg(feature = "schemars")))]
#[must_use]
pub fn json_schema_for<T: schemars::JsonSchema>() -> serde_json::Value {
    schemars::schema_for!(T).to_value()
}

/// Strongly typed tool contract wrapped by [`TypedToolAdapter`] into a [`Tool`].
///
/// Implement this trait instead of [`Tool`] when your arguments map cleanly to a
/// `serde::Deserialize` struct. [`TypedToolAdapter`] caches the [`ToolDeclaration`] at
/// construction, deserializes raw JSON into [`Self::Args`] during both [`Tool::describe`]
/// and [`Tool::execute`], and verifies the minted [`Permit`] synchronously against
/// [`PolicyGate::verify_permit`] before calling [`Self::execute_typed`].
///
/// # Examples
///
/// ```rust
/// use allen_policy::policy::{
///     ActionDescriptor, Allowlist, EffectClass, ExecutionRole, Permit, PolicyCeiling, PolicyGate,
///     StaticPolicyGate, ToolIdentity,
/// };
/// use allen_runtime::tools::{
///     ExecutionMode, Tool, ToolDescribeError, ToolOutput, TypedTool, TypedToolAdapter,
/// };
/// use allen_types::tool::ToolDeclaration;
/// use futures_util::future::BoxFuture;
/// use serde::Deserialize;
/// use std::sync::Arc;
///
/// #[derive(Deserialize)]
/// struct EchoArgs {
///     message: String,
/// }
///
/// struct EchoTool;
///
/// impl TypedTool for EchoTool {
///     type Args = EchoArgs;
///
///     fn identity(&self) -> ToolIdentity {
///         let decl = ToolDeclaration {
///             name: "echo".to_owned(),
///             description: self.description().to_owned(),
///             parameters: self.parameters_schema(),
///             strict: self.strict(),
///         };
///         ToolIdentity {
///             name: decl.name.clone(),
///             implementation_id: "example::echo".to_owned(),
///             schema_sha256: decl.schema_sha256(),
///         }
///     }
///
///     fn description(&self) -> &str {
///         "Echo a UTF-8 message back to the caller."
///     }
///
///     fn parameters_schema(&self) -> serde_json::Value {
///         serde_json::json!({
///             "type": "object",
///             "properties": { "message": { "type": "string" } },
///             "required": ["message"]
///         })
///     }
///
///     fn effect_class(&self) -> EffectClass {
///         EffectClass::ReadFs
///     }
///
///     fn describe_typed(
///         &self,
///         args: &Self::Args,
///         raw: &serde_json::Value,
///     ) -> Result<ActionDescriptor, ToolDescribeError> {
///         Ok(ActionDescriptor::new(
///             self.identity(),
///             self.effect_class(),
///             vec![args.message.clone()],
///             raw,
///         ))
///     }
///
///     fn execute_typed(
///         &self,
///         args: Self::Args,
///         _permit: Permit,
///         _gate: Arc<dyn PolicyGate>,
///         _cancel: tokio::sync::watch::Receiver<bool>,
///     ) -> BoxFuture<'static, ToolOutput> {
///         Box::pin(async move { ToolOutput::ok(args.message, false) })
///     }
/// }
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let tool = TypedToolAdapter::new(EchoTool);
/// assert_eq!(tool.declaration().name, "echo");
/// assert_eq!(tool.mode(), ExecutionMode::Parallel);
///
/// let gate: Arc<dyn PolicyGate> = Arc::new(StaticPolicyGate::new(
///     PolicyCeiling::try_new(
///         ExecutionRole::Auditor,
///         vec![EffectClass::ReadFs],
///         Allowlist::Only(vec!["echo".to_owned()]),
///         Allowlist::Any,
///         Allowlist::deny_all(),
///         None,
///         0,
///     )?,
///     1,
/// ));
/// let raw = serde_json::json!({ "message": "hello" });
/// let action = tool.describe(&raw)?;
/// let permit = gate.authorize(&action)?;
/// let (_tx, cancel) = tokio::sync::watch::channel(false);
///
/// let rt = tokio::runtime::Builder::new_current_thread().build()?;
/// let out = rt.block_on(tool.execute(raw, permit, gate, cancel));
/// assert_eq!(out, ToolOutput::ok("hello", false));
/// # Ok(())
/// # }
/// ```
pub trait TypedTool: Send + Sync + 'static {
    /// Strongly typed argument payload deserialized from the caller's JSON arguments.
    type Args: DeserializeOwned + Send + 'static;

    /// Returns the tool's stable [`ToolIdentity`] (name, implementation ID, and schema digest).
    fn identity(&self) -> ToolIdentity;

    /// Returns the plain-language tool description advertised to the model.
    fn description(&self) -> &str;

    /// Returns the JSON Schema object describing [`Self::Args`].
    ///
    /// When the `schemars` feature is enabled, callers can derive `schemars::JsonSchema` on
    /// [`Self::Args`] and return `json_schema_for::<Self::Args>()`.
    fn parameters_schema(&self) -> serde_json::Value;

    /// Returns the [`EffectClass`] enforced against the caller's policy ceiling.
    fn effect_class(&self) -> EffectClass;

    /// Returns whether the runtime may schedule this tool in parallel or must run it
    /// sequentially. Defaults to [`ExecutionMode::Parallel`].
    fn mode(&self) -> ExecutionMode {
        ExecutionMode::Parallel
    }

    /// Returns the optional provider strict-schema enforcement flag placed in the cached
    /// [`ToolDeclaration`]. Defaults to `Some(false)`.
    fn strict(&self) -> Option<bool> {
        Some(false)
    }

    /// Builds an [`ActionDescriptor`] from the already-deserialized `args` and original `raw`
    /// JSON arguments for policy authorization.
    ///
    /// # Errors
    ///
    /// Return a [`ToolDescribeError`] if `args` fails domain-level validation beyond JSON
    /// deserialization.
    fn describe_typed(
        &self,
        args: &Self::Args,
        raw: &serde_json::Value,
    ) -> Result<ActionDescriptor, ToolDescribeError>;

    /// Executes the tool using the deserialized `args` after [`TypedToolAdapter`] has
    /// verified `permit` against `gate` and checked that `cancel` is not already signalled.
    fn execute_typed(
        &self,
        args: Self::Args,
        permit: Permit,
        gate: Arc<dyn PolicyGate>,
        cancel: tokio::sync::watch::Receiver<bool>,
    ) -> BoxFuture<'static, ToolOutput>;
}

/// Adapts any [`TypedTool`] into an object-safe [`Tool`] with cached declaration metadata,
/// JSON argument deserialization, and synchronous permit verification.
///
/// At construction, [`Self::new`] caches the [`ToolDeclaration`] and [`ToolIdentity`] from the
/// wrapped tool. When [`Tool::describe`] runs, it deserializes the raw JSON into `T::Args`,
/// mapping schema or type mismatches to [`ToolDescribeError::InvalidArguments`]. When
/// [`Tool::execute`] runs, it deserializes the arguments again, rebuilds the
/// [`ActionDescriptor`] via [`TypedTool::describe_typed`], calls
/// [`PolicyGate::verify_permit`] synchronously, checks for pre-cancellation, and only then
/// delegates to [`TypedTool::execute_typed`].
pub struct TypedToolAdapter<T: TypedTool> {
    inner: T,
    declaration: ToolDeclaration,
    identity: ToolIdentity,
}

impl<T: TypedTool> TypedToolAdapter<T> {
    /// Wraps `inner` and caches its [`ToolDeclaration`] and [`ToolIdentity`].
    #[must_use]
    pub fn new(inner: T) -> Self {
        let identity = inner.identity();
        let declaration = ToolDeclaration {
            name: identity.name.clone(),
            description: inner.description().to_owned(),
            parameters: inner.parameters_schema(),
            strict: inner.strict(),
        };
        Self {
            inner,
            declaration,
            identity,
        }
    }

    /// Borrows the wrapped [`TypedTool`].
    #[must_use]
    pub fn inner(&self) -> &T {
        &self.inner
    }

    /// Unwraps this adapter and returns the underlying [`TypedTool`].
    #[must_use]
    pub fn into_inner(self) -> T {
        self.inner
    }
}

impl<T: TypedTool> Tool for TypedToolAdapter<T> {
    fn declaration(&self) -> &ToolDeclaration {
        &self.declaration
    }

    fn identity(&self) -> &ToolIdentity {
        &self.identity
    }

    fn effect_class(&self) -> EffectClass {
        self.inner.effect_class()
    }

    fn mode(&self) -> ExecutionMode {
        self.inner.mode()
    }

    fn describe(
        &self,
        arguments: &serde_json::Value,
    ) -> Result<ActionDescriptor, ToolDescribeError> {
        let args: T::Args = serde_json::from_value(arguments.clone())
            .map_err(|err| ToolDescribeError::InvalidArguments(err.to_string()))?;
        self.inner.describe_typed(&args, arguments)
    }

    fn execute(
        &self,
        arguments: serde_json::Value,
        permit: Permit,
        gate: Arc<dyn PolicyGate>,
        cancel: tokio::sync::watch::Receiver<bool>,
    ) -> BoxFuture<'static, ToolOutput> {
        let args: T::Args = match serde_json::from_value(arguments.clone()) {
            Ok(parsed) => parsed,
            Err(err) => {
                let msg = ToolDescribeError::InvalidArguments(err.to_string()).to_string();
                return Box::pin(async move { ToolOutput::err(msg) });
            }
        };
        let action = match self.inner.describe_typed(&args, &arguments) {
            Ok(action) => action,
            Err(err) => return Box::pin(async move { ToolOutput::err(err.to_string()) }),
        };
        if let Err(err) = gate.verify_permit(&permit, &action) {
            return Box::pin(async move { ToolOutput::err(format!("policy denied: {err}")) });
        }
        if *cancel.borrow() {
            return Box::pin(async move { ToolOutput::err("cancelled") });
        }
        self.inner.execute_typed(args, permit, gate, cancel)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use allen_policy::policy::{Allowlist, ExecutionRole, PolicyCeiling, StaticPolicyGate};
    use serde::Deserialize;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Debug, Deserialize)]
    #[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
    #[serde(deny_unknown_fields)]
    struct RepeatArgs {
        word: String,
        count: usize,
    }

    struct RepeatTool {
        calls: Arc<AtomicUsize>,
        mode: ExecutionMode,
    }

    impl RepeatTool {
        fn new(mode: ExecutionMode) -> (Self, Arc<AtomicUsize>) {
            let calls = Arc::new(AtomicUsize::new(0));
            (
                Self {
                    calls: Arc::clone(&calls),
                    mode,
                },
                calls,
            )
        }
    }

    impl TypedTool for RepeatTool {
        type Args = RepeatArgs;

        fn identity(&self) -> ToolIdentity {
            let decl = ToolDeclaration {
                name: "repeat".to_owned(),
                description: self.description().to_owned(),
                parameters: self.parameters_schema(),
                strict: self.strict(),
            };
            ToolIdentity {
                name: decl.name.clone(),
                implementation_id: "test::repeat".to_owned(),
                schema_sha256: decl.schema_sha256(),
            }
        }

        fn description(&self) -> &str {
            "Repeat a word `count` times."
        }

        fn parameters_schema(&self) -> serde_json::Value {
            #[cfg(feature = "schemars")]
            {
                json_schema_for::<RepeatArgs>()
            }
            #[cfg(not(feature = "schemars"))]
            {
                serde_json::json!({
                    "type": "object",
                    "properties": {
                        "word": { "type": "string" },
                        "count": { "type": "integer", "minimum": 0 }
                    },
                    "required": ["word", "count"],
                    "additionalProperties": false
                })
            }
        }

        fn effect_class(&self) -> EffectClass {
            EffectClass::ReadFs
        }

        fn mode(&self) -> ExecutionMode {
            self.mode
        }

        fn describe_typed(
            &self,
            args: &Self::Args,
            raw: &serde_json::Value,
        ) -> Result<ActionDescriptor, ToolDescribeError> {
            if args.count > 10 {
                return Err(ToolDescribeError::InvalidArgument {
                    name: "count",
                    reason: "must be <= 10".to_owned(),
                });
            }
            Ok(ActionDescriptor::new(
                self.identity(),
                self.effect_class(),
                vec![args.word.clone()],
                raw,
            ))
        }

        fn execute_typed(
            &self,
            args: Self::Args,
            _permit: Permit,
            _gate: Arc<dyn PolicyGate>,
            _cancel: tokio::sync::watch::Receiver<bool>,
        ) -> BoxFuture<'static, ToolOutput> {
            let calls = Arc::clone(&self.calls);
            Box::pin(async move {
                calls.fetch_add(1, Ordering::SeqCst);
                let out = std::iter::repeat_n(args.word, args.count)
                    .collect::<Vec<_>>()
                    .join("-");
                ToolOutput::ok(out, false)
            })
        }
    }

    fn make_gate(allowed: Vec<&str>) -> Arc<dyn PolicyGate> {
        Arc::new(StaticPolicyGate::new(
            PolicyCeiling::try_new(
                ExecutionRole::Auditor,
                vec![EffectClass::ReadFs],
                Allowlist::Only(allowed.into_iter().map(str::to_owned).collect()),
                Allowlist::Any,
                Allowlist::deny_all(),
                None,
                0,
            )
            .unwrap(),
            1,
        ))
    }

    #[tokio::test]
    async fn typed_tool_adapter_validates_permits_executes_and_rejects_bad_args() {
        let (raw_tool, calls) = RepeatTool::new(ExecutionMode::Sequential);
        let adapter = TypedToolAdapter::new(raw_tool);

        assert_eq!(adapter.declaration().name, "repeat");
        assert_eq!(adapter.declaration().strict, Some(false));
        assert_eq!(adapter.identity().implementation_id, "test::repeat");
        assert_eq!(adapter.effect_class(), EffectClass::ReadFs);
        assert_eq!(adapter.mode(), ExecutionMode::Sequential);
        assert_eq!(adapter.inner().calls.load(Ordering::SeqCst), 0);

        // Schema mismatch returns ToolDescribeError::InvalidArguments.
        let missing = adapter.describe(&serde_json::json!({ "word": "hi" }));
        assert!(matches!(
            missing,
            Err(ToolDescribeError::InvalidArguments(_))
        ));
        let wrong_type = adapter.describe(&serde_json::json!({ "word": "hi", "count": "three" }));
        assert!(matches!(
            wrong_type,
            Err(ToolDescribeError::InvalidArguments(_))
        ));
        let unknown_field =
            adapter.describe(&serde_json::json!({ "word": "hi", "count": 1, "extra": true }));
        assert!(matches!(
            unknown_field,
            Err(ToolDescribeError::InvalidArguments(_))
        ));

        // Domain validation from describe_typed propagates cleanly.
        let too_many = adapter.describe(&serde_json::json!({ "word": "hi", "count": 99 }));
        assert_eq!(
            too_many.unwrap_err(),
            ToolDescribeError::InvalidArgument {
                name: "count",
                reason: "must be <= 10".to_owned(),
            }
        );

        let gate = make_gate(vec!["repeat"]);
        let (_tx, cancel) = tokio::sync::watch::channel(false);

        // Valid execution succeeds.
        let ok_args = serde_json::json!({ "word": "ok", "count": 3 });
        let action = adapter.describe(&ok_args).unwrap();
        let permit = gate.authorize(&action).unwrap();
        let out = adapter
            .execute(ok_args.clone(), permit, Arc::clone(&gate), cancel.clone())
            .await;
        assert_eq!(out, ToolOutput::ok("ok-ok-ok", false));
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Permit minted for different arguments is rejected synchronously before execute_typed.
        let other_args = serde_json::json!({ "word": "other", "count": 2 });
        let other_permit = gate
            .authorize(&adapter.describe(&other_args).unwrap())
            .unwrap();
        let denied = adapter
            .execute(ok_args.clone(), other_permit, Arc::clone(&gate), cancel)
            .await;
        assert!(denied.is_error());
        assert!(denied.text().contains("policy denied"));
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Bad JSON in execute returns ToolOutput::Err without running execute_typed.
        let valid_permit = gate.authorize(&action).unwrap();
        let (_tx2, cancel2) = tokio::sync::watch::channel(false);
        let bad_exec = adapter
            .execute(
                serde_json::json!({ "word": 123 }),
                valid_permit,
                Arc::clone(&gate),
                cancel2,
            )
            .await;
        assert!(bad_exec.is_error());
        assert!(bad_exec.text().contains("invalid arguments"));
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Pre-cancelled token aborts before execute_typed.
        let cancel_permit = gate.authorize(&action).unwrap();
        let (_tx3, cancelled) = tokio::sync::watch::channel(true);
        let cancelled_out = adapter
            .execute(ok_args, cancel_permit, gate, cancelled)
            .await;
        assert!(cancelled_out.is_error());
        assert_eq!(cancelled_out.text(), "cancelled");
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        let unwrapped = adapter.into_inner();
        assert_eq!(unwrapped.calls.load(Ordering::SeqCst), 1);
    }

    #[cfg(feature = "schemars")]
    #[test]
    fn json_schema_for_emits_properties_and_required_fields() {
        let schema = json_schema_for::<RepeatArgs>();
        assert_eq!(schema["type"], "object");
        assert!(schema["properties"]["word"].is_object());
        assert!(schema["properties"]["count"].is_object());
        let required = schema["required"].as_array().unwrap();
        assert!(required.iter().any(|v| v == "word"));
        assert!(required.iter().any(|v| v == "count"));
    }
}
