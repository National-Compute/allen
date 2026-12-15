//! Composable transient-retry provider wrapper and single-shot stream collector.

use crate::provider::{
    CompletionRequest, CompletionResponse, ModelProvider, ProviderError, ProviderErrorKind,
    RetryPolicy, StreamEvent,
};
use futures_util::StreamExt as _;
use futures_util::stream::{self, BoxStream};
use std::sync::Arc;
use tokio::sync::mpsc;

/// [`ModelProvider`] decorator that retries pre-payload transient errors with bounded backoff.
///
/// Only retries errors where [`ProviderError::is_retryable`] is `true` and **no payload chunks**
/// (`TextDelta`, `ThinkingDelta`, or `ToolCallDelta`) have been emitted downstream yet, so a
/// streaming consumer never receives duplicated partial output. Downstream receives at most one
/// [`StreamEvent::Start`] across retries, and dropping the returned stream cancels pending sleeps
/// immediately.
///
/// # Examples
///
/// ```rust
/// # tokio::runtime::Runtime::new().unwrap().block_on(async {
/// use allen_model::provider::{
///     CompletionRequest, CompletionResponse, Message, ProviderError, ProviderErrorKind,
///     ProviderPolicy, RetryPolicy, Role, ScriptedProvider, StopReason, StreamEvent, WireProtocol,
/// };
/// use allen_model::transports::{RetryingModelProvider, collect_completion};
/// use allen_types::money::TokenUsage;
/// use allen_types::session::{ContentBlock, ThinkingLevel};
/// use std::time::Duration;
///
/// let scripted = ScriptedProvider::new();
/// scripted.push_events(vec![StreamEvent::Error(ProviderError {
///     kind: ProviderErrorKind::TransientRateLimit,
///     http_status: Some(429),
///     retry_after: Some(Duration::from_millis(1)),
///     safe_message: "rate limited".to_owned(),
/// })]);
/// scripted.push_response(CompletionResponse {
///     content: vec![ContentBlock::text("ok")],
///     stop_reason: StopReason::Stop,
///     usage: TokenUsage::default(),
///     reported_cost: None,
///     answering_provider: Some("openai".to_owned()),
///     model_id: "gpt-5".to_owned(),
/// });
///
/// let provider = RetryingModelProvider::new(
///     scripted,
///     RetryPolicy::new(2).with_base_backoff(Duration::from_millis(1)),
/// );
/// let req = CompletionRequest {
///     request_id: "req-1".to_owned(),
///     session_id: None,
///     model_id: "gpt-5".to_owned(),
///     protocol: WireProtocol::OpenAiResponses,
///     messages: vec![Message {
///         role: Role::User,
///         content: vec![ContentBlock::text("ping")],
///     }],
///     tools: Vec::new(),
///     max_output_tokens: None,
///     temperature: None,
///     thinking_level: ThinkingLevel::Off,
///     response_format: None,
///     policy: ProviderPolicy::default(),
/// };
///
/// let resp = collect_completion(&provider, req).await.unwrap();
/// assert_eq!(resp.text(), "ok");
/// # });
/// ```
pub struct RetryingModelProvider<P: ?Sized> {
    inner: Arc<P>,
    policy: RetryPolicy,
}

impl<P: ?Sized> Clone for RetryingModelProvider<P> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            policy: self.policy,
        }
    }
}

impl<P> RetryingModelProvider<P> {
    /// Wraps `inner` with the supplied [`RetryPolicy`].
    #[must_use]
    pub fn new(inner: P, policy: RetryPolicy) -> Self {
        Self {
            inner: Arc::new(inner),
            policy,
        }
    }

    /// Wraps `inner` with [`RetryPolicy::default`].
    #[must_use]
    pub fn with_default_policy(inner: P) -> Self {
        Self::new(inner, RetryPolicy::default())
    }
}

impl<P: ?Sized> RetryingModelProvider<P> {
    /// Wraps an already-shared [`Arc<P>`] (including `Arc<dyn ModelProvider>`) with the
    /// supplied [`RetryPolicy`].
    #[must_use]
    pub fn from_arc(inner: Arc<P>, policy: RetryPolicy) -> Self {
        Self { inner, policy }
    }

    /// Returns a reference to the wrapped provider.
    #[must_use]
    pub fn inner(&self) -> &P {
        &self.inner
    }

    /// Returns the active [`RetryPolicy`].
    #[must_use]
    pub const fn policy(&self) -> RetryPolicy {
        self.policy
    }
}

impl<P: ModelProvider + ?Sized + 'static> ModelProvider for RetryingModelProvider<P> {
    fn stream(&self, request: CompletionRequest) -> BoxStream<'static, StreamEvent> {
        let inner = Arc::clone(&self.inner);
        let policy = self.policy;
        let (tx, rx) = mpsc::channel(64);
        tokio::spawn(async move {
            drive_retrying_stream(inner, policy, request, tx).await;
        });
        Box::pin(stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|ev| (ev, rx))
        }))
    }
}

async fn drive_retrying_stream<P: ModelProvider + ?Sized>(
    inner: Arc<P>,
    policy: RetryPolicy,
    request: CompletionRequest,
    tx: mpsc::Sender<StreamEvent>,
) {
    let mut attempt: u32 = 0;
    let mut start_sent = false;
    loop {
        let mut s = inner.stream(request.clone());
        let mut emitted_payload = false;
        let mut retry_err: Option<ProviderError> = None;

        while let Some(ev) = tokio::select! {
            biased;
            _ = tx.closed() => return,
            next = s.next() => next,
        } {
            match ev {
                StreamEvent::Start => {
                    if !start_sent {
                        start_sent = true;
                        if tx.send(StreamEvent::Start).await.is_err() {
                            return;
                        }
                    }
                }
                ev @ (StreamEvent::TextDelta(_)
                | StreamEvent::ThinkingDelta(_)
                | StreamEvent::ToolCallDelta { .. }) => {
                    emitted_payload = true;
                    if tx.send(ev).await.is_err() {
                        return;
                    }
                }
                StreamEvent::Done(resp) => {
                    let _ = tx.send(StreamEvent::Done(resp)).await;
                    return;
                }
                StreamEvent::Error(err) => {
                    if !emitted_payload && err.is_retryable() && attempt < policy.max_retries() {
                        retry_err = Some(err);
                        break;
                    }
                    let _ = tx.send(StreamEvent::Error(err)).await;
                    return;
                }
            }
        }

        if retry_err.is_none() {
            let eof_err = ProviderError {
                kind: if emitted_payload {
                    crate::provider::ProviderErrorKind::MalformedResponse
                } else {
                    crate::provider::ProviderErrorKind::TransientUpstream
                },
                http_status: None,
                retry_after: None,
                safe_message: "upstream stream ended unexpectedly before completion".to_owned(),
            };
            if !emitted_payload && attempt < policy.max_retries() {
                retry_err = Some(eof_err);
            } else {
                let _ = tx.send(StreamEvent::Error(eof_err)).await;
                return;
            }
        }

        let Some(err) = retry_err else {
            return;
        };
        let delay = policy.delay_for_attempt(attempt, err.retry_after);
        attempt = attempt.saturating_add(1);
        if !delay.is_zero() {
            tokio::select! {
                biased;
                _ = tx.closed() => return,
                () = tokio::time::sleep(delay) => {}
            }
        }
    }
}

/// Drains a [`ModelProvider::stream`] call into its terminal [`CompletionResponse`].
///
/// Fails closed with [`ProviderErrorKind::MalformedResponse`] if the stream ends without
/// yielding either [`StreamEvent::Done`] or [`StreamEvent::Error`].
///
/// # Errors
///
/// Returns [`ProviderError`] when the provider emits [`StreamEvent::Error`] or terminates
/// prematurely before [`StreamEvent::Done`].
pub async fn collect_completion(
    provider: &dyn ModelProvider,
    request: CompletionRequest,
) -> Result<CompletionResponse, ProviderError> {
    let mut stream = provider.stream(request);
    while let Some(ev) = stream.next().await {
        match ev {
            StreamEvent::Done(resp) => return Ok(resp),
            StreamEvent::Error(err) => return Err(err),
            StreamEvent::Start
            | StreamEvent::TextDelta(_)
            | StreamEvent::ThinkingDelta(_)
            | StreamEvent::ToolCallDelta { .. } => {}
        }
    }
    Err(ProviderError {
        kind: ProviderErrorKind::MalformedResponse,
        http_status: None,
        retry_after: None,
        safe_message: "model stream ended without Done or Error event".to_owned(),
    })
}
