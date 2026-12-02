//! Shared client protocol helpers for reconnect classification, delta validation, and disconnect semantics.
//!
//! Both the terminal client and the web gateway call these pure functions to decide whether
//! a subscription can resume from a [`ReplayCursor`] or must fetch a fresh [`Snapshot`].
use crate::contracts::*;

/// Outcome returned by [`reconnect`] when a client attempts to resume a subscription.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum Reconnect {
    /// The authority retains all deltas after the given sequence number; replay can proceed.
    ReplayAfter(Counter),
    /// The client's cursor cannot be replayed incrementally and must reset to a fresh snapshot.
    Reset(Reset),
}

/// Decides whether a client holding `cursor` can resume from retained deltas or must reset.
///
/// Returns [`Reconnect::Reset`] when the scope, projection, stream epoch, sequence order,
/// or retained delta window no longer matches `snapshot`.
pub fn reconnect(
    cursor: &ReplayCursor,
    snapshot: &Snapshot,
    oldest_retained: Counter,
) -> Reconnect {
    let reason = if cursor.scope != snapshot.cursor.scope
        || cursor.projection_id != snapshot.cursor.projection_id
    {
        Some(ResetReason::ScopeChanged)
    } else if cursor.epoch != snapshot.cursor.epoch {
        Some(ResetReason::EpochChanged)
    } else if cursor.after_sequence > snapshot.cursor.after_sequence {
        Some(ResetReason::SequenceGap)
    } else if cursor.after_sequence.0.saturating_add(1) < oldest_retained.0 {
        Some(ResetReason::RetentionExpired)
    } else {
        None
    };
    match reason {
        None => Reconnect::ReplayAfter(cursor.after_sequence),
        Some(reason) => Reconnect::Reset(Reset {
            reason,
            snapshot_cursor: snapshot.cursor.clone(),
            snapshot_revision: snapshot.guard.revision,
        }),
    }
}

/// Validates that `delta` advances `snapshot` by exactly one sequence step within the same
/// scope, owner lease, and stream epoch.
///
/// Clients call this before applying fact upserts or removals to UI state. Skipped or
/// coalesced sequence ranges are rejected with [`ResetReason::SequenceGap`].
///
/// # Errors
///
/// Returns [`ResetReason::ScopeChanged`], [`ResetReason::EpochChanged`], or
/// [`ResetReason::SequenceGap`] when `delta` does not cleanly follow `snapshot`.
pub fn validate_delta(snapshot: &Snapshot, delta: &Delta) -> Result<(), ResetReason> {
    if delta.from != snapshot.cursor
        || delta.to.scope != snapshot.cursor.scope
        || delta.to.projection_id != snapshot.cursor.projection_id
        || delta.next_guard.scope != snapshot.guard.scope
        || delta.next_guard.owner != snapshot.guard.owner
    {
        return Err(ResetReason::ScopeChanged);
    }
    if delta.to.epoch != snapshot.cursor.epoch {
        return Err(ResetReason::EpochChanged);
    }
    if snapshot.cursor.after_sequence.next() != Some(delta.to.after_sequence)
        || delta.base_revision != snapshot.guard.revision
        || delta.next_guard.revision < delta.base_revision
    {
        return Err(ResetReason::SequenceGap);
    }
    Ok(())
}

/// Action taken by the server when a subscribed client disconnects.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DisconnectAction {
    /// Drops only the client's subscription without interrupting running session work.
    ReleaseSubscriptionOnly,
}

/// Returns the server's disconnect policy: disconnecting releases only the subscription.
pub fn disconnect() -> DisconnectAction {
    DisconnectAction::ReleaseSubscriptionOnly
}
