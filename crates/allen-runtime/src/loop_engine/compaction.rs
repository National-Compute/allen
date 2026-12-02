//! Runtime branch compaction helpers wrapping [`crate::compaction::build_compaction_entry`].

use super::SessionRuntime;
use super::helpers::SessionState;
use crate::compaction::{CompactionMode, build_compaction_entry};
use crate::options::RuntimeOptions;
use allen_store::{AgentStore, LeaseToken, StepCommit, StoreError};
use allen_types::ids::EntryId;
use allen_types::session::SessionEntry;

impl<S: AgentStore + 'static> SessionRuntime<S> {
    pub(crate) async fn build_compaction_entry(
        &self,
        lease: &LeaseToken,
        state: &SessionState,
        options: &RuntimeOptions,
        mode: CompactionMode,
        custom_instructions: Option<&str>,
        parent_override: Option<EntryId>,
    ) -> Option<SessionEntry> {
        build_compaction_entry(
            lease,
            &state.branch,
            options,
            mode,
            custom_instructions,
            parent_override,
        )
        .await
    }

    pub(super) async fn compact_branch(
        &self,
        lease: &LeaseToken,
        state: &mut SessionState,
        options: &RuntimeOptions,
        mode: CompactionMode,
        custom_instructions: Option<&str>,
    ) -> Result<bool, StoreError> {
        let Some(entry) = self
            .build_compaction_entry(lease, state, options, mode, custom_instructions, None)
            .await
        else {
            return Ok(false);
        };
        let mut step = StepCommit::empty(state.revision);
        step.entries.push(entry.clone());
        let committed = self.store.commit_step(lease, step).await?;
        state.revision = committed.new_revision;
        state.epochs = committed.epochs;
        state.branch.push(entry);
        Ok(true)
    }
}
