//! Core session actor loop, turn execution, tool batching, and startup crash recovery.
//!
//! [`SessionRuntime`] drives [`allen_types::lifecycle`] and [`crate::turn_fsm`] against any
//! [`AgentStore`], [`ModelProvider`], [`PolicyGate`], and [`ToolRegistry`], committing every
//! durable state transition atomically through [`allen_store::CommandStore::commit_step`].

mod commit;
mod compaction;
mod helpers;
mod model_step;
mod resume;
mod session;
mod tool_step;

#[cfg(test)]
pub(crate) use helpers::{SessionState, ToolFailureTracker};
pub(crate) use helpers::{now_ms, try_next_entry_id};

use crate::events::{EventSink, NoopEventSink};
use crate::hooks::{ChildOrchestrator, FinalAnswerCheck, NoopChildOrchestrator};
use crate::tools::ToolRegistry;
use allen_model::provider::ModelProvider;
use allen_policy::policy::PolicyGate;
use allen_store::AgentStore;
use std::sync::Arc;

/// Headless, storage-agnostic agent session runtime generic over [`AgentStore`].
///
/// Construct via [`SessionRuntime::builder`], then execute either an interactive command stream
/// with [`Self::serve_session`] / [`Self::serve_session_with_outcome`] or a single-shot batch
/// prompt with [`Self::run_once`]. All durable mutations commit atomically through
/// [`allen_store::CommandStore::commit_step`] under a caller-provided [`allen_store::LeaseToken`].
pub struct SessionRuntime<S: AgentStore> {
    store: Arc<S>,
    provider: Arc<dyn ModelProvider>,
    gate: Arc<dyn PolicyGate>,
    tools: Arc<dyn ToolRegistry>,
    children: Arc<dyn ChildOrchestrator>,
    events: Arc<dyn EventSink>,
    final_check: Option<Arc<dyn FinalAnswerCheck>>,
}

/// Builder for [`SessionRuntime`] that defaults optional ports (`children` to
/// [`NoopChildOrchestrator`], `events` to [`NoopEventSink`], and `final_check` to `None`).
///
/// # Examples
///
/// ```rust
/// use allen_policy::policy::{Allowlist, EffectClass, ExecutionRole, PolicyCeiling, StaticPolicyGate};
/// use allen_model::provider::{CompletionResponse, ScriptedProvider};
/// use allen_runtime::{AnswerCheckVerdict, CollectingEventSink, FinalAnswerCheck, SessionRuntime};
/// use allen_runtime::tools::StaticToolRegistry;
/// use allen_store::InMemoryStore;
/// use std::sync::Arc;
///
/// struct NonEmptyCheck;
///
/// impl FinalAnswerCheck for NonEmptyCheck {
///     fn check(&self, resp: &CompletionResponse) -> AnswerCheckVerdict {
///         if resp.is_blank() {
///             AnswerCheckVerdict::RetryWithPrompt("Provide a concise summary.".into())
///         } else {
///             AnswerCheckVerdict::Complete
///         }
///     }
/// }
///
/// let store = Arc::new(InMemoryStore::new());
/// let provider = Arc::new(ScriptedProvider::new());
/// let ceiling = PolicyCeiling::try_new(
///     ExecutionRole::Auditor,
///     vec![EffectClass::ReadFs],
///     Allowlist::deny_all(),
///     Allowlist::Any,
///     Allowlist::deny_all(),
///     None,
///     0,
/// )
/// .unwrap();
/// let gate = Arc::new(StaticPolicyGate::new(ceiling, 1));
/// let tools = Arc::new(StaticToolRegistry::try_new(vec![]).unwrap());
/// let events = Arc::new(CollectingEventSink::new());
///
/// let runtime = SessionRuntime::builder(store, provider, gate, tools)
///     .with_events(events)
///     .with_final_check(Arc::new(NonEmptyCheck))
///     .build();
///
/// assert!(runtime.final_check().is_some());
/// ```
pub struct SessionRuntimeBuilder<S: AgentStore> {
    store: Arc<S>,
    provider: Arc<dyn ModelProvider>,
    gate: Arc<dyn PolicyGate>,
    tools: Arc<dyn ToolRegistry>,
    children: Arc<dyn ChildOrchestrator>,
    events: Arc<dyn EventSink>,
    final_check: Option<Arc<dyn FinalAnswerCheck>>,
}

impl<S: AgentStore> SessionRuntime<S> {
    /// Starts building a [`SessionRuntime`] from its four required ports: durable `store`,
    /// model `provider`, policy `gate`, and tool registry `tools`.
    #[must_use]
    pub fn builder(
        store: Arc<S>,
        provider: Arc<dyn ModelProvider>,
        gate: Arc<dyn PolicyGate>,
        tools: Arc<dyn ToolRegistry>,
    ) -> SessionRuntimeBuilder<S> {
        SessionRuntimeBuilder {
            store,
            provider,
            gate,
            tools,
            children: Arc::new(NoopChildOrchestrator),
            events: Arc::new(NoopEventSink),
            final_check: None,
        }
    }

    /// Returns the durable [`AgentStore`] attached to this runtime.
    #[must_use]
    pub fn store(&self) -> &Arc<S> {
        &self.store
    }

    /// Returns the [`ModelProvider`] used to stream assistant turns.
    #[must_use]
    pub fn provider(&self) -> &Arc<dyn ModelProvider> {
        &self.provider
    }

    /// Returns the [`PolicyGate`] that authorizes every tool action before dispatch.
    #[must_use]
    pub fn gate(&self) -> &Arc<dyn PolicyGate> {
        &self.gate
    }

    /// Returns the [`ToolRegistry`] used to look up and filter callable tools.
    #[must_use]
    pub fn tools(&self) -> &Arc<dyn ToolRegistry> {
        &self.tools
    }

    /// Returns the [`ChildOrchestrator`] configured for sub-session delegation.
    #[must_use]
    pub fn children(&self) -> &Arc<dyn ChildOrchestrator> {
        &self.children
    }

    /// Returns the [`EventSink`] receiving ephemeral [`RuntimeEvent`](crate::events::RuntimeEvent) notifications.
    #[must_use]
    pub fn events(&self) -> &Arc<dyn EventSink> {
        &self.events
    }

    /// Returns the optional [`FinalAnswerCheck`] evaluated on tool-free assistant replies.
    #[must_use]
    pub fn final_check(&self) -> Option<&Arc<dyn FinalAnswerCheck>> {
        self.final_check.as_ref()
    }

    /// Executes an out-of-band typed decision request using this runtime's [`ModelProvider`]
    /// without reading or mutating the attached [`AgentStore`].
    ///
    /// Delegates directly to [`crate::decide::decide`].
    ///
    /// # Errors
    ///
    /// Returns [`crate::decide::DecisionError`] on invalid requests/schemas, budget cap refusal,
    /// residency refusal, provider errors, or malformed/non-conforming structured output.
    pub async fn decide(
        &self,
        request: crate::decide::DecisionRequest,
        options: crate::decide::DecisionOptions,
    ) -> Result<crate::decide::DecisionResult, crate::decide::DecisionError> {
        crate::decide::decide(self.provider.as_ref(), request, options).await
    }
}

impl<S: AgentStore> SessionRuntimeBuilder<S> {
    /// Installs a custom [`ChildOrchestrator`] for spawning child sessions and relaying approvals.
    #[must_use]
    pub fn with_children(mut self, children: Arc<dyn ChildOrchestrator>) -> Self {
        self.children = children;
        self
    }

    /// Installs an [`EventSink`] to observe ephemeral [`RuntimeEvent`](crate::events::RuntimeEvent) updates during execution.
    #[must_use]
    pub fn with_events(mut self, events: Arc<dyn EventSink>) -> Self {
        self.events = events;
        self
    }

    /// Installs a [`FinalAnswerCheck`] invoked when an assistant turn ends without tool calls.
    #[must_use]
    pub fn with_final_check(mut self, final_check: Arc<dyn FinalAnswerCheck>) -> Self {
        self.final_check = Some(final_check);
        self
    }

    /// Consumes the builder and returns a ready [`SessionRuntime`].
    #[must_use]
    pub fn build(self) -> SessionRuntime<S> {
        SessionRuntime {
            store: self.store,
            provider: self.provider,
            gate: self.gate,
            tools: self.tools,
            children: self.children,
            events: self.events,
            final_check: self.final_check,
        }
    }
}
