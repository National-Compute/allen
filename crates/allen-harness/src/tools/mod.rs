//! Reusable interactive dialog (`ask`) and session checklist (`todo`) tools.
//!
//! Both tools implement [`allen_runtime::tools::Tool`] with strict argument validation in
//! `describe()` before policy authorization or execution:
//!
//! - [`AskTool`] (`"ask"`): Validates 1 to 6 structured questions for human input. Interactive
//!   runtimes intercept calls to [`ASK_TOOL_NAME`] via
//!   [`allen_runtime::RuntimeOptions::with_dialog_tool_name`] and pause until the human answers.
//! - [`TodoTool`] (`"todo"`): Replaces an in-memory ordered checklist of [`TodoItem`] entries
//!   shared between the agent and its host UI.

mod ask;
mod todo;

pub use ask::{ASK_TOOL_NAME, AskTool};
pub use todo::{TODO_TOOL_NAME, TodoItem, TodoStatus, TodoTool, parse_todo_items};
