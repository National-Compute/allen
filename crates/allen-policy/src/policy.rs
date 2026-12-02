//! Three-way separation of duties, monotonic [`PolicyCeiling`] narrowing,
//! unforgeable [`Permit`] verification, and campaign governance gates.
//!
//! This module enforces authority boundaries between three disjoint classes of
//! [`ExecutionRole`]:
//!
//! | Role | Mutate Workspace | Spawn Children | Approve Merge | Independent Gate |
//! | --- | --- | --- | --- | --- |
//! | [`ExecutionRole::Sponsor`], [`ExecutionRole::Manager`] | No | Yes | Yes | No |
//! | [`ExecutionRole::Worker`], [`ExecutionRole::Support`] | Yes | No | No | No |
//! | [`ExecutionRole::Reviewer`], [`ExecutionRole::Verifier`], [`ExecutionRole::Auditor`] | No | No | No | Yes |
//!
//! # Key Guarantees
//!
//! - [`ExecutionRole::Sponsor`] is never delegable to spawned children.
//! - [`PolicyCeiling::narrow`] strictly decreases `max_depth`, never increases
//!   `max_spend`, never widens restricted [`Allowlist::Only`] sets to
//!   [`Allowlist::Any`], keeps child paths inside parent roots, and forbids
//!   write roots or mutating effects on independent gates.
//! - [`Allowlist::deny_all`] (`Only(vec![])`) fails closed and permits no items.
//! - [`StaticPolicyGate::authorize`] stamps each [`Permit`] with a private
//!   per-gate tag; [`StaticPolicyGate::verify_permit`] rejects stale revisions,
//!   mismatched action digests, and forged or cross-gate permits.
//! - [`FrozenQualification`] blocks self-review (`evaluator_id == subject_actor_id`),
//!   requires an independent gate role, and requires non-empty evidence on
//!   [`QualificationVerdict::Pass`].

use allen_types::money::MicroUsd;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::borrow::Borrow;
use std::collections::BTreeSet;
use std::collections::hash_map::RandomState;
use std::fmt;
use std::hash::{BuildHasher, Hasher};
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_GATE_ID: AtomicU64 = AtomicU64::new(1);

fn allocate_gate_tag() -> (NonZeroU64, u64) {
    let raw_id = NEXT_GATE_ID.fetch_add(1, Ordering::Relaxed);
    let gate_id = NonZeroU64::new(raw_id).unwrap_or(NonZeroU64::MIN);
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u64(raw_id);
    let gate_secret = hasher.finish() ^ raw_id.rotate_left(17);
    (gate_id, gate_secret)
}

/// Execution role enforcing three-way separation of duties (distinct from human org membership).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExecutionRole {
    /// Top-level human or campaign authority; can spawn children and approve merges, but is never delegable to a child.
    Sponsor,
    /// Orchestrating role that delegates narrowed ceilings and approves merges, without mutating workspaces directly.
    Manager,
    /// Execution role permitted to mutate workspace files and spawn processes, without spawning children or approving merges.
    Worker,
    /// Read-only independent gate that evaluates code or artifacts and issues [`FrozenQualification`] verdicts.
    Reviewer,
    /// Read-only independent gate that checks claims, tests, or reproduction evidence.
    Verifier,
    /// Read-only independent gate focused on security, policy, or compliance checks.
    Auditor,
    /// Operational helper role permitted to mutate workspaces without delegating or approving merges.
    Support,
}

/// Capability matrix derived deterministically from an [`ExecutionRole`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RoleCapabilities {
    /// `true` when the role may directly execute workspace-mutating effects (`WriteFs`, `SpawnProcess`).
    pub can_mutate_workspace: bool,
    /// `true` when the role may delegate narrowed [`PolicyCeiling`]s to child agents.
    pub can_spawn_children: bool,
    /// `true` when the role may approve merges through [`CampaignGrant::check_merge_gate`].
    pub can_approve_merge: bool,
    /// `true` when the role is a read-only independent gate eligible to issue [`FrozenQualification`].
    pub is_independent_gate: bool,
}

impl ExecutionRole {
    /// All seven [`ExecutionRole`] variants in canonical order.
    pub const ALL: [Self; 7] = [
        Self::Sponsor,
        Self::Manager,
        Self::Worker,
        Self::Reviewer,
        Self::Verifier,
        Self::Auditor,
        Self::Support,
    ];

    /// Returns the canonical lowercase kebab-case wire name of this role.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sponsor => "sponsor",
            Self::Manager => "manager",
            Self::Worker => "worker",
            Self::Reviewer => "reviewer",
            Self::Verifier => "verifier",
            Self::Auditor => "auditor",
            Self::Support => "support",
        }
    }

    /// Parses a role name (case-insensitive, trimming surrounding whitespace), returning `None` if unrecognized.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use allen_policy::policy::ExecutionRole;
    ///
    /// assert_eq!(ExecutionRole::parse(" Auditor "), Some(ExecutionRole::Auditor));
    /// assert_eq!(ExecutionRole::parse("admin"), None);
    /// ```
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "sponsor" => Some(Self::Sponsor),
            "manager" => Some(Self::Manager),
            "worker" => Some(Self::Worker),
            "reviewer" => Some(Self::Reviewer),
            "verifier" => Some(Self::Verifier),
            "auditor" => Some(Self::Auditor),
            "support" => Some(Self::Support),
            _ => None,
        }
    }

    /// Returns the static [`RoleCapabilities`] for this role.
    #[must_use]
    pub const fn capabilities(self) -> RoleCapabilities {
        match self {
            Self::Sponsor | Self::Manager => RoleCapabilities {
                can_mutate_workspace: false,
                can_spawn_children: true,
                can_approve_merge: true,
                is_independent_gate: false,
            },
            Self::Worker | Self::Support => RoleCapabilities {
                can_mutate_workspace: true,
                can_spawn_children: false,
                can_approve_merge: false,
                is_independent_gate: false,
            },
            Self::Reviewer | Self::Verifier | Self::Auditor => RoleCapabilities {
                can_mutate_workspace: false,
                can_spawn_children: false,
                can_approve_merge: false,
                is_independent_gate: true,
            },
        }
    }

    /// Returns `true` if `self` is permitted to delegate work to `target`.
    ///
    /// [`ExecutionRole::Sponsor`] is never delegable to a spawned child, and
    /// only roles with `can_spawn_children` may delegate at all.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use allen_policy::policy::ExecutionRole;
    ///
    /// assert!(ExecutionRole::Manager.can_delegate_to(ExecutionRole::Worker));
    /// assert!(!ExecutionRole::Manager.can_delegate_to(ExecutionRole::Sponsor));
    /// assert!(!ExecutionRole::Worker.can_delegate_to(ExecutionRole::Worker));
    /// ```
    #[must_use]
    pub const fn can_delegate_to(self, target: Self) -> bool {
        self.capabilities().can_spawn_children && !matches!(target, Self::Sponsor)
    }
}

/// Explicit allowlist distinguishing unrestricted access (`Any`) from a closed set (`Only`).
///
/// `Allowlist::Only(vec![])` (constructed by [`Allowlist::deny_all`]) denies
/// every entry rather than acting as a wildcard.
///
/// # Examples
///
/// ```rust
/// use allen_policy::policy::Allowlist;
///
/// let deny: Allowlist<String> = Allowlist::deny_all();
/// assert!(deny.is_deny_all());
/// assert!(!deny.is_allowed("read"));
///
/// let a = Allowlist::Only(vec!["read".to_owned(), "grep".to_owned()]);
/// let b = Allowlist::Only(vec!["grep".to_owned(), "edit".to_owned()]);
/// assert_eq!(a.intersect(&b), Allowlist::Only(vec!["grep".to_owned()]));
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Allowlist<T> {
    /// Permits any candidate entry.
    #[default]
    Any,
    /// Permits only entries equal to an element in the contained vector; an empty vector denies everything.
    Only(Vec<T>),
}

impl<T> Allowlist<T> {
    /// Constructs a fail-closed allowlist (`Only(vec![])`) that permits no entries.
    #[must_use]
    pub const fn deny_all() -> Self {
        Self::Only(Vec::new())
    }

    /// Returns `true` when this allowlist is [`Self::Any`].
    #[must_use]
    pub fn is_any(&self) -> bool {
        matches!(self, Self::Any)
    }

    /// Returns `true` when this allowlist is `Self::Only` with zero permitted entries.
    #[must_use]
    pub fn is_deny_all(&self) -> bool {
        matches!(self, Self::Only(items) if items.is_empty())
    }

    /// Returns `true` when `item` is permitted by this allowlist.
    #[must_use]
    pub fn is_allowed<Q>(&self, item: &Q) -> bool
    where
        T: Borrow<Q>,
        Q: PartialEq + ?Sized,
    {
        match self {
            Self::Any => true,
            Self::Only(items) => items.iter().any(|allowed| allowed.borrow() == item),
        }
    }

    /// Returns the monotonic intersection of `self` and `other`, deduplicating elements.
    #[must_use]
    pub fn intersect(&self, other: &Self) -> Self
    where
        T: Clone + PartialEq,
    {
        match (self, other) {
            (Self::Any, Self::Any) => Self::Any,
            (Self::Any, Self::Only(rhs)) => Self::Only(dedup_vec(rhs)),
            (Self::Only(lhs), Self::Any) => Self::Only(dedup_vec(lhs)),
            (Self::Only(lhs), Self::Only(rhs)) => {
                let mut out = Vec::new();
                for item in rhs {
                    if lhs.contains(item) && !out.contains(item) {
                        out.push(item.clone());
                    }
                }
                Self::Only(out)
            }
        }
    }
}

fn dedup_vec<T: Clone + PartialEq>(items: &[T]) -> Vec<T> {
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        if !out.contains(item) {
            out.push(item.clone());
        }
    }
    out
}

/// Coarse side-effect category checked against [`ExecutionRole`] capabilities and [`PolicyCeiling::allowed_effects`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EffectClass {
    /// Read files or metadata inside [`PolicyCeiling::read_roots`].
    ReadFs,
    /// Create, edit, or delete files inside [`PolicyCeiling::write_roots`].
    WriteFs,
    /// Spawn a child OS process or sandbox command.
    SpawnProcess,
    /// Perform a read-only outbound network request.
    NetworkRead,
    /// Perform a state-changing outbound network request.
    NetworkWrite,
    /// Spawn or delegate work to a child agent.
    Delegate,
    /// Request an interactive human approval or decision.
    HumanApproval,
}

/// Concrete identity of a registered tool bound into every [`ActionDescriptor`] and [`Permit`].
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ToolIdentity {
    /// Model-visible registered tool name.
    pub name: String,
    /// Stable implementation identifier distinguishing handlers that share a name.
    pub implementation_id: String,
    /// SHA-256 hex digest of the tool's parameter schema (see [`allen_types::tool::ToolDeclaration::schema_sha256`]).
    pub schema_sha256: String,
}

/// Immutable action descriptor whose `action_sha256` digest is bound at construction
/// to `(tool, effect, targets, arguments)`.
///
/// Keeping all fields private guarantees that an authorized [`Permit`] cannot
/// be verified against silently mutated targets or arguments.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionDescriptor {
    tool: ToolIdentity,
    effect: EffectClass,
    targets: Vec<String>,
    action_sha256: String,
}

impl ActionDescriptor {
    /// Constructs an [`ActionDescriptor`] and binds its `action_sha256` digest to the
    /// exact tool identity, effect class, target list, and arguments.
    #[must_use]
    pub fn new(
        tool: ToolIdentity,
        effect: EffectClass,
        targets: Vec<String>,
        arguments: &serde_json::Value,
    ) -> Self {
        let action_sha256 = Self::compute_digest(&tool, effect, &targets, arguments);
        Self {
            tool,
            effect,
            targets,
            action_sha256,
        }
    }

    /// Borrows the bound [`ToolIdentity`].
    #[must_use]
    pub fn tool(&self) -> &ToolIdentity {
        &self.tool
    }

    /// Returns the classified [`EffectClass`] of this action.
    #[must_use]
    pub const fn effect(&self) -> EffectClass {
        self.effect
    }

    /// Borrows the normalized or caller-supplied target paths/resources for this action.
    #[must_use]
    pub fn targets(&self) -> &[String] {
        &self.targets
    }

    /// Borrows the deterministic lowercase SHA-256 hex digest binding this action.
    #[must_use]
    pub fn action_sha256(&self) -> &str {
        &self.action_sha256
    }

    /// Computes a deterministic lowercase SHA-256 hex digest binding `tool`, `effect`,
    /// `targets`, and canonical JSON `arguments`.
    #[must_use]
    pub fn compute_digest(
        tool: &ToolIdentity,
        effect: EffectClass,
        targets: &[String],
        arguments: &serde_json::Value,
    ) -> String {
        let mut hasher = Sha256::new();
        hasher.update(tool.name.as_bytes());
        hasher.update(b"\0");
        hasher.update(tool.implementation_id.as_bytes());
        hasher.update(b"\0");
        hasher.update(tool.schema_sha256.as_bytes());
        hasher.update(b"\0");
        hasher.update(format!("{effect:?}").as_bytes());
        hasher.update(b"\0");
        for target in targets {
            hasher.update(target.as_bytes());
            hasher.update(b"\0");
        }
        let args_str = serde_json::to_string(arguments).unwrap_or_default();
        hasher.update(args_str.as_bytes());
        hex_digest(hasher.finalize().as_slice())
    }
}

/// Monotonic authority bound enforced by a [`PolicyGate`]; child ceilings can only narrow parent bounds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyCeiling {
    /// Execution role governing this agent's capabilities.
    pub role: ExecutionRole,
    /// Deduplicated set of [`EffectClass`] categories permitted within this ceiling.
    pub allowed_effects: Vec<EffectClass>,
    /// Allowlist of permitted tool names.
    pub allowed_tools: Allowlist<String>,
    /// Normalized allowlist of permitted filesystem read roots.
    pub read_roots: Allowlist<String>,
    /// Normalized allowlist of permitted filesystem write roots (must be [`Allowlist::deny_all`] for independent gates).
    pub write_roots: Allowlist<String>,
    /// Optional upper bound on spend in exact [`MicroUsd`].
    pub max_spend: Option<MicroUsd>,
    /// Maximum remaining delegation hops (`0` forbids spawning further children).
    pub max_depth: u8,
}

impl PolicyCeiling {
    /// Constructs a validated [`PolicyCeiling`], checking role-effect compatibility,
    /// independent-gate write-root prohibition, and root path normalization.
    ///
    /// Delegating roles (`Sponsor`, `Manager`) may hold `WriteFs` or
    /// `SpawnProcess` in their ceiling so they can delegate narrowed subsets to
    /// `Worker` or `Support` children, even though [`StaticPolicyGate::authorize`]
    /// still refuses direct execution of those effects by the manager.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::RoleViolation`] if `role` cannot hold a requested
    /// effect or holds non-empty `write_roots` as a non-mutating independent gate,
    /// or [`PolicyError::PathOutsideRoots`] if any root path is empty, contains
    /// NUL bytes, or contains a `..` segment.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use allen_policy::policy::{Allowlist, EffectClass, ExecutionRole, PolicyCeiling};
    /// use allen_types::money::MicroUsd;
    ///
    /// let parent = PolicyCeiling::try_new(
    ///     ExecutionRole::Manager,
    ///     vec![EffectClass::ReadFs, EffectClass::WriteFs, EffectClass::Delegate],
    ///     Allowlist::Only(vec!["read".to_owned(), "edit".to_owned()]),
    ///     Allowlist::Only(vec!["/repo".to_owned()]),
    ///     Allowlist::Only(vec!["/repo/src".to_owned()]),
    ///     Some(MicroUsd::from_usd(5.0)?),
    ///     2,
    /// )?;
    /// let requested_child = PolicyCeiling::try_new(
    ///     ExecutionRole::Worker,
    ///     vec![EffectClass::ReadFs, EffectClass::WriteFs],
    ///     Allowlist::Only(vec!["read".to_owned(), "edit".to_owned()]),
    ///     Allowlist::Only(vec!["/repo/src".to_owned()]),
    ///     Allowlist::Only(vec!["/repo/src/lib".to_owned()]),
    ///     Some(MicroUsd::from_usd(2.0)?),
    ///     5,
    /// )?;
    /// let child = parent.narrow(&requested_child)?;
    /// assert_eq!(child.max_depth, 1);
    /// assert_eq!(child.max_spend, Some(MicroUsd::from_usd(2.0)?));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn try_new(
        role: ExecutionRole,
        allowed_effects: Vec<EffectClass>,
        allowed_tools: Allowlist<String>,
        read_roots: Allowlist<String>,
        write_roots: Allowlist<String>,
        max_spend: Option<MicroUsd>,
        max_depth: u8,
    ) -> Result<Self, PolicyError> {
        let caps = role.capabilities();
        let mut deduped_effects = Vec::with_capacity(allowed_effects.len());
        for effect in allowed_effects {
            if !role_can_hold_effect(caps, effect) {
                return Err(PolicyError::RoleViolation(format!(
                    "role {} does not permit effect {effect:?}",
                    role.as_str()
                )));
            }
            if !deduped_effects.contains(&effect) {
                deduped_effects.push(effect);
            }
        }

        let allowed_tools = match allowed_tools {
            Allowlist::Any => Allowlist::Any,
            Allowlist::Only(tools) => Allowlist::Only(dedup_vec(&tools)),
        };

        let read_roots = normalize_root_allowlist(&read_roots)?;
        let write_roots = if caps.can_mutate_workspace || caps.can_spawn_children {
            normalize_root_allowlist(&write_roots)?
        } else if !write_roots.is_deny_all() {
            return Err(PolicyError::RoleViolation(format!(
                "role {} cannot hold write_roots",
                role.as_str()
            )));
        } else {
            Allowlist::deny_all()
        };

        Ok(Self {
            role,
            allowed_effects: deduped_effects,
            allowed_tools,
            read_roots,
            write_roots,
            max_spend,
            max_depth,
        })
    }

    /// Monotonically narrows `self` to produce a child [`PolicyCeiling`].
    ///
    /// Clamps `max_depth` to `requested.max_depth.min(self.max_depth - 1)` and
    /// intersects spend, effects, tools, and filesystem roots against `self`.
    ///
    /// # Errors
    ///
    /// - [`PolicyError::RoleViolation`] if `self.role` cannot delegate to
    ///   `requested.role`, or if `requested.role` cannot hold a requested
    ///   effect or write root.
    /// - [`PolicyError::CeilingEscalation`] if `self.max_depth == 0`, if
    ///   `requested.max_spend` exceeds `self.max_spend`, or if `requested`
    ///   widens restricted tools or roots.
    /// - [`PolicyError::EffectDenied`] if `requested` includes an effect absent
    ///   from `self.allowed_effects`.
    /// - [`PolicyError::PathOutsideRoots`] if any requested root escapes
    ///   `self`'s roots or fails path normalization.
    #[must_use = "narrowing returns the narrowed child ceiling or rejects an escalation"]
    pub fn narrow(&self, requested: &PolicyCeiling) -> Result<PolicyCeiling, PolicyError> {
        if !self.role.can_delegate_to(requested.role) {
            return Err(PolicyError::RoleViolation(format!(
                "role {} cannot delegate to {}",
                self.role.as_str(),
                requested.role.as_str()
            )));
        }
        if self.max_depth == 0 {
            return Err(PolicyError::CeilingEscalation(
                "delegation max_depth exhausted".to_owned(),
            ));
        }
        let next_depth = requested.max_depth.min(self.max_depth - 1);

        let caps = requested.role.capabilities();
        let parent_effects: BTreeSet<EffectClass> = self.allowed_effects.iter().copied().collect();
        let mut allowed_effects = Vec::new();
        for effect in &requested.allowed_effects {
            if !parent_effects.contains(effect) {
                return Err(PolicyError::EffectDenied(*effect));
            }
            if !role_can_hold_effect(caps, *effect) {
                return Err(PolicyError::RoleViolation(format!(
                    "role {} does not permit effect {effect:?}",
                    requested.role.as_str()
                )));
            }
            if !allowed_effects.contains(effect) {
                allowed_effects.push(*effect);
            }
        }

        let allowed_tools = narrow_tools(&self.allowed_tools, &requested.allowed_tools)?;
        let read_roots = narrow_roots(&self.read_roots, &requested.read_roots)?;
        let write_roots = if caps.can_mutate_workspace || caps.can_spawn_children {
            narrow_roots(&self.write_roots, &requested.write_roots)?
        } else if !requested.write_roots.is_deny_all() {
            return Err(PolicyError::RoleViolation(format!(
                "role {} cannot hold write_roots",
                requested.role.as_str()
            )));
        } else {
            Allowlist::deny_all()
        };

        let max_spend = match (self.max_spend, requested.max_spend) {
            (Some(parent), Some(req)) if req > parent => {
                return Err(PolicyError::CeilingEscalation(format!(
                    "requested max_spend {} exceeds parent max_spend {}",
                    req.as_micros(),
                    parent.as_micros()
                )));
            }
            (Some(parent), Some(req)) => Some(parent.min(req)),
            (Some(parent), None) => Some(parent),
            (None, Some(req)) => Some(req),
            (None, None) => None,
        };

        Ok(PolicyCeiling {
            role: requested.role,
            allowed_effects,
            allowed_tools,
            read_roots,
            write_roots,
            max_spend,
            max_depth: next_depth,
        })
    }
}

fn role_permits_effect(caps: RoleCapabilities, effect: EffectClass) -> bool {
    match effect {
        EffectClass::WriteFs => caps.can_mutate_workspace,
        EffectClass::Delegate => caps.can_spawn_children,
        EffectClass::SpawnProcess => caps.can_mutate_workspace,
        EffectClass::NetworkWrite => !caps.is_independent_gate,
        EffectClass::ReadFs | EffectClass::NetworkRead | EffectClass::HumanApproval => true,
    }
}

/// Delegating roles (`Sponsor`, `Manager`) may hold delegable effects (`WriteFs`, `SpawnProcess`)
/// in their ceiling to pass narrowed subsets to `Worker`/`Support` children, even though
/// `StaticPolicyGate::authorize` still refuses direct execution of those effects by the manager.
fn role_can_hold_effect(caps: RoleCapabilities, effect: EffectClass) -> bool {
    if caps.can_spawn_children {
        true
    } else {
        role_permits_effect(caps, effect)
    }
}

fn narrow_tools(
    parent: &Allowlist<String>,
    requested: &Allowlist<String>,
) -> Result<Allowlist<String>, PolicyError> {
    match (parent, requested) {
        (Allowlist::Any, Allowlist::Any) => Ok(Allowlist::Any),
        (Allowlist::Any, Allowlist::Only(req)) => Ok(Allowlist::Only(dedup_vec(req))),
        (Allowlist::Only(_), Allowlist::Any) => Err(PolicyError::CeilingEscalation(
            "cannot widen restricted allowed_tools to Any".to_owned(),
        )),
        (Allowlist::Only(parent_tools), Allowlist::Only(req_tools)) => {
            let parent_set: BTreeSet<&str> = parent_tools.iter().map(String::as_str).collect();
            let mut out = Vec::with_capacity(req_tools.len());
            for tool in req_tools {
                if !parent_set.contains(tool.as_str()) {
                    return Err(PolicyError::CeilingEscalation(format!(
                        "tool {tool} is outside parent allowed_tools"
                    )));
                }
                if !out.contains(tool) {
                    out.push(tool.clone());
                }
            }
            Ok(Allowlist::Only(out))
        }
    }
}

fn normalize_root(root: &str) -> Result<String, PolicyError> {
    let trimmed = root.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(PolicyError::PathOutsideRoots(
            "root path must be non-empty without NUL bytes".to_owned(),
        ));
    }
    if trimmed.split('/').any(|seg| seg == "..") {
        return Err(PolicyError::PathOutsideRoots(format!(
            "root path must not contain '..': {trimmed}"
        )));
    }
    let normalized = trimmed.trim_end_matches('/');
    Ok(if normalized.is_empty() {
        "/".to_owned()
    } else {
        normalized.to_owned()
    })
}

fn normalize_root_allowlist(roots: &Allowlist<String>) -> Result<Allowlist<String>, PolicyError> {
    match roots {
        Allowlist::Any => Ok(Allowlist::Any),
        Allowlist::Only(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let norm = normalize_root(item)?;
                if !out.contains(&norm) {
                    out.push(norm);
                }
            }
            Ok(Allowlist::Only(out))
        }
    }
}

fn root_contains(parent: &str, child: &str) -> bool {
    if parent == "/" {
        return child.starts_with('/');
    }
    child == parent
        || child
            .strip_prefix(parent)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn narrow_roots(
    parent: &Allowlist<String>,
    requested: &Allowlist<String>,
) -> Result<Allowlist<String>, PolicyError> {
    match (parent, requested) {
        (Allowlist::Any, Allowlist::Any) => Ok(Allowlist::Any),
        (Allowlist::Any, Allowlist::Only(_)) => normalize_root_allowlist(requested),
        (Allowlist::Only(_), Allowlist::Any) => Err(PolicyError::CeilingEscalation(
            "cannot widen restricted roots to Any".to_owned(),
        )),
        (Allowlist::Only(parent_roots), Allowlist::Only(req_roots)) => {
            let norm_parent: Vec<String> = parent_roots
                .iter()
                .map(|r| normalize_root(r))
                .collect::<Result<_, _>>()?;
            let mut out = Vec::with_capacity(req_roots.len());
            for req in req_roots {
                let norm = normalize_root(req)?;
                if !norm_parent.iter().any(|p| root_contains(p, &norm)) {
                    return Err(PolicyError::PathOutsideRoots(format!(
                        "requested root {norm} escapes parent roots"
                    )));
                }
                if !out.contains(&norm) {
                    out.push(norm);
                }
            }
            Ok(Allowlist::Only(out))
        }
    }
}

/// Gate-issued execution permit bound to a specific policy revision, tool identity,
/// and action digest.
///
/// All fields remain private so callers cannot forge or mutate a permit that
/// passes [`StaticPolicyGate::verify_permit`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Permit {
    permit_id: String,
    policy_revision: u64,
    action_sha256: String,
    tool: ToolIdentity,
    /// Private authenticity tag stamped exclusively by [`StaticPolicyGate::authorize`].
    /// Permits constructed via [`Permit::issue`] leave this `None` and will never pass
    /// [`StaticPolicyGate::verify_permit`].
    gate_tag: Option<(NonZeroU64, u64)>,
}

impl Permit {
    /// Issues an untagged permit for custom external [`PolicyGate`] implementations.
    ///
    /// Permits created with this constructor carry no private gate tag, so
    /// [`StaticPolicyGate::verify_permit`] always rejects them with
    /// [`PolicyError::PermitMismatch`].
    #[must_use]
    pub fn issue(
        permit_id: impl Into<String>,
        policy_revision: u64,
        action_sha256: impl Into<String>,
        tool: ToolIdentity,
    ) -> Self {
        Self {
            permit_id: permit_id.into(),
            policy_revision,
            action_sha256: action_sha256.into(),
            tool,
            gate_tag: None,
        }
    }

    /// Borrows the unique permit identifier assigned by the issuing gate.
    #[must_use]
    pub fn permit_id(&self) -> &str {
        &self.permit_id
    }

    /// Returns the policy revision at which this permit was issued.
    #[must_use]
    pub const fn policy_revision(&self) -> u64 {
        self.policy_revision
    }

    /// Borrows the SHA-256 hex digest of the [`ActionDescriptor`] this permit authorizes.
    #[must_use]
    pub fn action_sha256(&self) -> &str {
        &self.action_sha256
    }

    /// Borrows the [`ToolIdentity`] bound into this permit.
    #[must_use]
    pub fn tool(&self) -> &ToolIdentity {
        &self.tool
    }
}

/// Error returned when policy validation, ceiling narrowing, permit verification, or gate checks fail.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyError {
    /// An [`ExecutionRole`] attempted an effect, delegation, write root, or gate verdict outside its capabilities.
    RoleViolation(String),
    /// The requested [`EffectClass`] is absent from [`PolicyCeiling::allowed_effects`].
    EffectDenied(EffectClass),
    /// A target or root path was empty, contained NUL or `..`, or escaped permitted filesystem roots.
    PathOutsideRoots(String),
    /// A child ceiling attempted to exceed parent spend, depth, tools, or root bounds.
    CeilingEscalation(String),
    /// A [`Permit`] was issued under a different policy revision than the verifying [`PolicyGate`].
    StalePermit {
        /// Current policy revision enforced by the gate.
        expected_revision: u64,
        /// Revision recorded on the presented permit.
        actual_revision: u64,
    },
    /// A [`Permit`] was forged, minted by another gate instance, or did not match the action digest or tool identity.
    PermitMismatch(String),
    /// An actor attempted to issue a [`FrozenQualification`] for its own work.
    SelfReviewRefused {
        /// Identifier of the actor that matched both `subject_actor_id` and `evaluator_id`.
        actor_id: String,
    },
    /// A [`FrozenQualification`] targeted a different snapshot digest than the current artifact under review.
    SnapshotDigestMismatch {
        /// Current snapshot digest passed to [`FrozenQualification::validate`].
        expected: String,
        /// Stale snapshot digest recorded inside the qualification.
        actual: String,
    },
    /// A qualification or handoff artifact omitted required fields, evidence paths, or a pinned digest.
    InvalidArtifact(String),
    /// An outbound network or probe target violated scope, origin, SSRF, or private-IP rules.
    NetworkTargetDenied(String),
    /// A rate-limit bucket refused dispatch; retry after `retry_after_ms`.
    RateLimited {
        /// Milliseconds the caller must wait before retrying dispatch.
        retry_after_ms: u64,
    },
}

fn format_redacted_network_reason(reason: &str, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let mut rest = reason;
    while let Some(scheme_sep) = rest.find("://") {
        let after_sep = scheme_sep + 3;
        f.write_str(&rest[..after_sep])?;
        let url_tail = &rest[after_sep..];
        let token_end = url_tail
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ')' | ']' | '>' | ','))
            .unwrap_or(url_tail.len());
        let token = &url_tail[..token_end];
        let authority_end = token.find(['/', '?', '#']).unwrap_or(token.len());
        let authority = &token[..authority_end];
        let path_and_more = &token[authority_end..];

        if let Some(at_pos) = authority.rfind('@') {
            f.write_str("[REDACTED]")?;
            f.write_str(&authority[at_pos..])?;
        } else {
            f.write_str(authority)?;
        }

        if let Some(q_pos) = path_and_more.find('?') {
            f.write_str(&path_and_more[..=q_pos])?;
            f.write_str("[REDACTED]")?;
            if let Some(hash_offset) = path_and_more[q_pos + 1..].find('#') {
                f.write_str(&path_and_more[q_pos + 1 + hash_offset..])?;
            }
        } else {
            f.write_str(path_and_more)?;
        }

        rest = &url_tail[token_end..];
    }
    f.write_str(rest)
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RoleViolation(msg)
            | Self::PathOutsideRoots(msg)
            | Self::CeilingEscalation(msg)
            | Self::PermitMismatch(msg)
            | Self::InvalidArtifact(msg) => f.write_str(msg),
            Self::EffectDenied(effect) => write!(f, "effect {effect:?} is denied by policy"),
            Self::StalePermit {
                expected_revision,
                actual_revision,
            } => write!(
                f,
                "stale permit: expected policy revision {expected_revision}, got {actual_revision}"
            ),
            Self::SelfReviewRefused { actor_id } => {
                write!(f, "self-review refused for actor {actor_id}")
            }
            Self::SnapshotDigestMismatch { expected, actual } => {
                write!(
                    f,
                    "snapshot digest mismatch: expected {expected}, got {actual}"
                )
            }
            Self::NetworkTargetDenied(reason) => {
                if reason.trim().is_empty() {
                    f.write_str("network target denied")
                } else {
                    f.write_str("network target denied: ")?;
                    format_redacted_network_reason(reason, f)
                }
            }
            Self::RateLimited { retry_after_ms } => {
                write!(f, "rate limited: retry after {retry_after_ms}ms")
            }
        }
    }
}

impl std::error::Error for PolicyError {}

/// Synchronous, pure in-memory policy gate for authorizing actions and verifying permits.
///
/// Hosted deployments reload policy snapshots at turn or command boundaries
/// rather than performing blocking I/O inside [`Self::authorize`].
pub trait PolicyGate: Send + Sync {
    /// Returns the monotonic revision of the policy snapshot enforced by this gate.
    fn revision(&self) -> u64;

    /// Checks `action` against policy and mints a revision-bound [`Permit`] if allowed.
    ///
    /// # Errors
    ///
    /// Returns a [`PolicyError`] when the role, effect class, tool allowlist,
    /// or target roots reject `action`.
    fn authorize(&self, action: &ActionDescriptor) -> Result<Permit, PolicyError>;

    /// Verifies that `permit` was validly issued by this gate at [`Self::revision`] for `action`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::StalePermit`] if revisions differ or
    /// [`PolicyError::PermitMismatch`] if the gate tag, action digest, or tool
    /// identity do not match.
    fn verify_permit(&self, permit: &Permit, action: &ActionDescriptor) -> Result<(), PolicyError>;
}

/// Concrete in-memory [`PolicyGate`] enforcing a [`PolicyCeiling`] at a pinned revision.
///
/// Each `StaticPolicyGate` instance allocates a private unforgeable tag at
/// construction, so permits minted by one gate instance are rejected by every
/// other instance even at the same revision.
///
/// # Examples
///
/// ```rust
/// use allen_policy::policy::{
///     ActionDescriptor, Allowlist, EffectClass, ExecutionRole, Permit, PolicyCeiling,
///     PolicyError, PolicyGate, StaticPolicyGate, ToolIdentity,
/// };
///
/// let ceiling = PolicyCeiling::try_new(
///     ExecutionRole::Auditor,
///     vec![EffectClass::ReadFs],
///     Allowlist::Only(vec!["read".to_owned()]),
///     Allowlist::Only(vec!["/repo".to_owned()]),
///     Allowlist::deny_all(),
///     None,
///     0,
/// )?;
/// let gate = StaticPolicyGate::new(ceiling, 1);
/// let tool = ToolIdentity {
///     name: "read".to_owned(),
///     implementation_id: "allen-sandbox::read".to_owned(),
///     schema_sha256: "deadbeef".to_owned(),
/// };
/// let action = ActionDescriptor::new(
///     tool.clone(),
///     EffectClass::ReadFs,
///     vec!["/repo/src/lib.rs".to_owned()],
///     &serde_json::json!({ "path": "/repo/src/lib.rs" }),
/// );
///
/// let permit = gate.authorize(&action)?;
/// gate.verify_permit(&permit, &action)?;
///
/// // Untagged permits created via Permit::issue are rejected by StaticPolicyGate.
/// let forged = Permit::issue("fake", 1, action.action_sha256(), tool);
/// assert!(matches!(gate.verify_permit(&forged, &action), Err(PolicyError::PermitMismatch(_))));
/// # Ok::<(), PolicyError>(())
/// ```
pub struct StaticPolicyGate {
    ceiling: PolicyCeiling,
    revision: u64,
    gate_tag: (NonZeroU64, u64),
    next_permit: AtomicU64,
}

impl StaticPolicyGate {
    /// Creates a new [`StaticPolicyGate`] enforcing `ceiling` at policy `revision`.
    #[must_use]
    pub fn new(ceiling: PolicyCeiling, revision: u64) -> Self {
        Self {
            ceiling,
            revision,
            gate_tag: allocate_gate_tag(),
            next_permit: AtomicU64::new(1),
        }
    }

    /// Borrows the [`PolicyCeiling`] enforced by this gate.
    #[must_use]
    pub fn ceiling(&self) -> &PolicyCeiling {
        &self.ceiling
    }
}

impl PolicyGate for StaticPolicyGate {
    fn revision(&self) -> u64 {
        self.revision
    }

    fn authorize(&self, action: &ActionDescriptor) -> Result<Permit, PolicyError> {
        let caps = self.ceiling.role.capabilities();
        if !role_permits_effect(caps, action.effect) {
            return Err(PolicyError::RoleViolation(format!(
                "role {} cannot execute {:?}",
                self.ceiling.role.as_str(),
                action.effect
            )));
        }
        if !self.ceiling.allowed_effects.contains(&action.effect) {
            return Err(PolicyError::EffectDenied(action.effect));
        }
        if !self
            .ceiling
            .allowed_tools
            .is_allowed(action.tool.name.as_str())
        {
            return Err(PolicyError::CeilingEscalation(format!(
                "tool {} is not in allowed_tools",
                action.tool.name
            )));
        }

        let roots_to_check = match action.effect {
            EffectClass::ReadFs => Some(&self.ceiling.read_roots),
            EffectClass::WriteFs => Some(&self.ceiling.write_roots),
            _ => None,
        };
        if let Some(roots) = roots_to_check {
            match roots {
                Allowlist::Any => {
                    for target in &action.targets {
                        let _ = normalize_root(target)?;
                    }
                }
                Allowlist::Only(allowed_roots) => {
                    if allowed_roots.is_empty() {
                        return Err(PolicyError::PathOutsideRoots(
                            "no filesystem roots are permitted by policy".to_owned(),
                        ));
                    }
                    let norm_roots: Vec<String> = allowed_roots
                        .iter()
                        .map(|r| normalize_root(r))
                        .collect::<Result<_, _>>()?;
                    for target in &action.targets {
                        let norm_target = normalize_root(target)?;
                        if !norm_roots.iter().any(|r| root_contains(r, &norm_target)) {
                            return Err(PolicyError::PathOutsideRoots(format!(
                                "target {target} is outside permitted roots"
                            )));
                        }
                    }
                }
            }
        }

        let seq = self.next_permit.fetch_add(1, Ordering::Relaxed);
        Ok(Permit {
            permit_id: format!("permit:{}:{seq}", self.revision),
            policy_revision: self.revision,
            action_sha256: action.action_sha256.clone(),
            tool: action.tool.clone(),
            gate_tag: Some(self.gate_tag),
        })
    }

    fn verify_permit(&self, permit: &Permit, action: &ActionDescriptor) -> Result<(), PolicyError> {
        if permit.policy_revision != self.revision {
            return Err(PolicyError::StalePermit {
                expected_revision: self.revision,
                actual_revision: permit.policy_revision,
            });
        }
        if permit.gate_tag != Some(self.gate_tag) {
            return Err(PolicyError::PermitMismatch(
                "permit was not issued by this policy gate".to_owned(),
            ));
        }
        if permit.action_sha256 != action.action_sha256 {
            return Err(PolicyError::PermitMismatch(
                "permit action_sha256 does not match action".to_owned(),
            ));
        }
        if permit.tool != action.tool {
            return Err(PolicyError::PermitMismatch(
                "permit tool identity does not match action".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Evaluation outcome recorded inside a [`FrozenQualification`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QualificationVerdict {
    /// Independent gate verified the frozen snapshot with supporting evidence.
    Pass,
    /// Independent gate found defects blocking merge or promotion.
    Fail,
    /// Independent gate escalated an open trade-off or ambiguity for a human or manager decision.
    NeedsDecision,
}

/// Independent gate verdict pinned to one immutable snapshot digest.
///
/// Enforces four invariants through [`Self::try_new`] and [`Self::validate`]:
/// non-empty identifiers and digest, an independent gate `evaluator_role`
/// (`Reviewer`, `Verifier`, or `Auditor`), `evaluator_id != subject_actor_id`
/// (no self-review), and non-empty `evidence_paths` on [`QualificationVerdict::Pass`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrozenQualification {
    /// Identifier of the subject artifact, pull request, or change under evaluation.
    pub subject_id: String,
    /// Actor identifier of the builder that produced the subject artifact.
    pub subject_actor_id: String,
    /// Actor identifier of the independent evaluator issuing this verdict.
    pub evaluator_id: String,
    /// Independent gate [`ExecutionRole`] held by the evaluator.
    pub evaluator_role: ExecutionRole,
    /// Immutable commit SHA or artifact digest evaluated by this gate.
    pub snapshot_digest: String,
    /// Paths to logs, test outputs, or inspection artifacts supporting [`Self::verdict`].
    pub evidence_paths: Vec<String>,
    /// Qualification outcome (`Pass`, `Fail`, or `NeedsDecision`).
    pub verdict: QualificationVerdict,
}

impl FrozenQualification {
    /// Constructs a validated [`FrozenQualification`].
    ///
    /// # Errors
    ///
    /// - [`PolicyError::InvalidArtifact`] if `subject_id`, `snapshot_digest`,
    ///   `subject_actor_id`, or `evaluator_id` is empty/whitespace, or if
    ///   `verdict == QualificationVerdict::Pass` with empty `evidence_paths`.
    /// - [`PolicyError::RoleViolation`] if `evaluator_role` is not an
    ///   independent gate role.
    /// - [`PolicyError::SelfReviewRefused`] if `evaluator_id == subject_actor_id`.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use allen_policy::policy::{ExecutionRole, FrozenQualification, QualificationVerdict};
    ///
    /// let qual = FrozenQualification::try_new(
    ///     "pr-42",
    ///     "worker-1",
    ///     "reviewer-1",
    ///     ExecutionRole::Reviewer,
    ///     "sha256:abc123",
    ///     vec!["artifacts/tests.log".to_owned()],
    ///     QualificationVerdict::Pass,
    /// )?;
    /// qual.validate("sha256:abc123")?;
    /// # Ok::<(), allen_policy::policy::PolicyError>(())
    /// ```
    pub fn try_new(
        subject_id: impl Into<String>,
        subject_actor_id: impl Into<String>,
        evaluator_id: impl Into<String>,
        evaluator_role: ExecutionRole,
        snapshot_digest: impl Into<String>,
        evidence_paths: Vec<String>,
        verdict: QualificationVerdict,
    ) -> Result<Self, PolicyError> {
        let qual = Self {
            subject_id: subject_id.into(),
            subject_actor_id: subject_actor_id.into(),
            evaluator_id: evaluator_id.into(),
            evaluator_role,
            snapshot_digest: snapshot_digest.into(),
            evidence_paths,
            verdict,
        };
        qual.validate_self()?;
        Ok(qual)
    }

    fn validate_self(&self) -> Result<(), PolicyError> {
        if self.subject_id.trim().is_empty() {
            return Err(PolicyError::InvalidArtifact(
                "subject_id must not be empty".to_owned(),
            ));
        }
        if self.snapshot_digest.trim().is_empty() {
            return Err(PolicyError::InvalidArtifact(
                "snapshot_digest must not be empty".to_owned(),
            ));
        }
        if self.subject_actor_id.trim().is_empty() || self.evaluator_id.trim().is_empty() {
            return Err(PolicyError::InvalidArtifact(
                "subject_actor_id and evaluator_id must not be empty".to_owned(),
            ));
        }
        if !self.evaluator_role.capabilities().is_independent_gate {
            return Err(PolicyError::RoleViolation(format!(
                "role {} cannot issue an independent qualification",
                self.evaluator_role.as_str()
            )));
        }
        if self.evaluator_id == self.subject_actor_id {
            return Err(PolicyError::SelfReviewRefused {
                actor_id: self.evaluator_id.clone(),
            });
        }
        if self.verdict == QualificationVerdict::Pass && self.evidence_paths.is_empty() {
            return Err(PolicyError::InvalidArtifact(
                "passing qualification requires at least one evidence_path".to_owned(),
            ));
        }
        Ok(())
    }

    /// Re-validates this qualification and checks that its `snapshot_digest` matches `current_snapshot_digest`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::SnapshotDigestMismatch`] if the stored digest
    /// differs from `current_snapshot_digest`, or any validation error checked
    /// by [`Self::try_new`].
    pub fn validate(&self, current_snapshot_digest: &str) -> Result<(), PolicyError> {
        if current_snapshot_digest.trim().is_empty() {
            return Err(PolicyError::InvalidArtifact(
                "snapshot_digest must not be empty".to_owned(),
            ));
        }
        self.validate_self()?;
        if self.snapshot_digest != current_snapshot_digest {
            return Err(PolicyError::SnapshotDigestMismatch {
                expected: current_snapshot_digest.to_owned(),
                actual: self.snapshot_digest.clone(),
            });
        }
        Ok(())
    }
}

/// Target of a structured handoff between roles.
///
/// Independent gates (`Reviewer`, `Verifier`, `Auditor`) must use
/// [`HandoffTarget::Gate`] with a pinned `frozen_digest`; operational roles
/// (`Sponsor`, `Manager`, `Worker`, `Support`) must use
/// [`HandoffTarget::Operational`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HandoffTarget {
    /// Handoff targeting an operational or orchestrating role without a frozen gate digest.
    Operational(ExecutionRole),
    /// Handoff targeting an independent gate role pinned to an immutable artifact digest.
    Gate {
        /// Independent gate [`ExecutionRole`] receiving the frozen artifact.
        role: ExecutionRole,
        /// Non-empty, NUL-free commit SHA or snapshot digest pinned for review.
        frozen_digest: String,
    },
}

impl HandoffTarget {
    /// Constructs and validates an [`HandoffTarget::Operational`] target for a non-gate `role`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidArtifact`] if `role` is an independent gate
    /// (which requires [`Self::try_gate`] with a pinned digest).
    pub fn try_operational(role: ExecutionRole) -> Result<Self, PolicyError> {
        let target = Self::Operational(role);
        target.validate()?;
        Ok(target)
    }

    /// Constructs and validates an [`HandoffTarget::Gate`] target for an independent gate `role`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::RoleViolation`] if `role` is not an independent
    /// gate, or [`PolicyError::InvalidArtifact`] if `frozen_digest` is empty,
    /// whitespace-only, or contains NUL bytes.
    pub fn try_gate(
        role: ExecutionRole,
        frozen_digest: impl Into<String>,
    ) -> Result<Self, PolicyError> {
        let target = Self::Gate {
            role,
            frozen_digest: frozen_digest.into(),
        };
        target.validate()?;
        Ok(target)
    }

    /// Returns the recipient [`ExecutionRole`] of this handoff target.
    #[must_use]
    pub const fn role(&self) -> ExecutionRole {
        match self {
            Self::Operational(role) | Self::Gate { role, .. } => *role,
        }
    }

    /// Returns the pinned `frozen_digest` when this target is [`Self::Gate`], or `None` for [`Self::Operational`].
    #[must_use]
    pub fn frozen_digest(&self) -> Option<&str> {
        match self {
            Self::Operational(_) => None,
            Self::Gate { frozen_digest, .. } => Some(frozen_digest.as_str()),
        }
    }

    /// Validates that the variant matches the recipient role's gate status and carries a valid digest when required.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidArtifact`] or [`PolicyError::RoleViolation`]
    /// if the target violates operational/gate separation or omits a valid digest.
    pub fn validate(&self) -> Result<(), PolicyError> {
        match self {
            Self::Operational(role) => {
                if role.capabilities().is_independent_gate {
                    return Err(PolicyError::InvalidArtifact(format!(
                        "handoff to gate role {} must use HandoffTarget::Gate with a pinned frozen_digest",
                        role.as_str()
                    )));
                }
                Ok(())
            }
            Self::Gate {
                role,
                frozen_digest,
            } => {
                if !role.capabilities().is_independent_gate {
                    return Err(PolicyError::RoleViolation(format!(
                        "role {} is not an independent gate role",
                        role.as_str()
                    )));
                }
                if frozen_digest.trim().is_empty() || frozen_digest.contains('\0') {
                    return Err(PolicyError::InvalidArtifact(format!(
                        "handoff to gate role {} requires a non-empty frozen_digest without NUL bytes",
                        role.as_str()
                    )));
                }
                Ok(())
            }
        }
    }
}

/// Structured transfer of work, artifacts, and open questions between execution roles.
///
/// Handoffs targeting an independent gate (`Reviewer`, `Verifier`, `Auditor`)
/// carry a pinned `frozen_digest` inside [`HandoffTarget::Gate`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoffArtifact {
    /// Execution role producing this handoff.
    pub from_role: ExecutionRole,
    /// Validated recipient role (and pinned digest for independent gates).
    pub target: HandoffTarget,
    /// Non-empty summary of completed work and requested next action.
    pub summary: String,
    /// Workspace-relative or artifact paths produced for the recipient.
    pub artifact_paths: Vec<String>,
    /// Unresolved decisions or risks surfaced for the recipient.
    pub open_questions: Vec<String>,
}

impl HandoffArtifact {
    /// Constructs and validates a [`HandoffArtifact`].
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidArtifact`] if `summary` is empty/whitespace
    /// or `target` fails [`HandoffTarget::validate`], or
    /// [`PolicyError::RoleViolation`] if `target` pairs a non-gate role with
    /// [`HandoffTarget::Gate`].
    pub fn try_new(
        from_role: ExecutionRole,
        target: HandoffTarget,
        summary: impl Into<String>,
        artifact_paths: Vec<String>,
        open_questions: Vec<String>,
    ) -> Result<Self, PolicyError> {
        let artifact = Self {
            from_role,
            target,
            summary: summary.into(),
            artifact_paths,
            open_questions,
        };
        artifact.validate()?;
        Ok(artifact)
    }

    /// Re-validates that `summary` is non-empty and `target` satisfies [`HandoffTarget::validate`].
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidArtifact`] or [`PolicyError::RoleViolation`]
    /// if validation fails.
    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.summary.trim().is_empty() {
            return Err(PolicyError::InvalidArtifact(
                "handoff summary must not be empty".to_owned(),
            ));
        }
        self.target.validate()
    }
}

/// Human-only approval policy governing high-risk mutations or merges.
///
/// Agents never satisfy an `ApprovalPolicy` on their own.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalPolicy {
    /// Requires explicit approval from one authenticated human actor.
    SinglePersonHuman,
    /// Requires explicit approval from two distinct authenticated human actors.
    TwoPartyHuman,
}

/// Sponsor-authorized campaign resource and role lease denominated in exact [`MicroUsd`].
///
/// Governs worker launches ([`Self::check_launch`]), role delegation
/// ([`Self::check_delegation`]), and merge approval gates
/// ([`Self::check_merge_gate`]).
///
/// # Examples
///
/// ```rust
/// use allen_policy::policy::{
///     CampaignGrant, ExecutionRole, FrozenQualification, GrantViolation, QualificationVerdict,
/// };
/// use allen_types::money::MicroUsd;
///
/// let grant = CampaignGrant {
///     campaign_id: "camp-1".to_owned(),
///     sponsor_id: "logan".to_owned(),
///     max_total_cost: MicroUsd::from_usd(10.0)?,
///     max_total_tokens: 1_000_000,
///     max_concurrent_workers: 3,
///     allowed_roles: vec![ExecutionRole::Worker, ExecutionRole::Reviewer],
///     require_independent_verification: true,
/// };
/// grant.check_launch(MicroUsd::from_usd(1.0)?, 100, 1, ExecutionRole::Worker)?;
/// assert!(matches!(
///     grant.check_merge_gate(ExecutionRole::Manager, None, "sha-1"),
///     Err(GrantViolation::IndependentVerificationRequired)
/// ));
///
/// let qual = FrozenQualification::try_new(
///     "pr-1",
///     "worker-1",
///     "reviewer-1",
///     ExecutionRole::Reviewer,
///     "sha-1",
///     vec!["ci.log".to_owned()],
///     QualificationVerdict::Pass,
/// )?;
/// grant.check_merge_gate(ExecutionRole::Manager, Some(&qual), "sha-1")?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CampaignGrant {
    /// Non-empty, NUL-free identifier for the campaign.
    pub campaign_id: String,
    /// Non-empty, NUL-free identifier of the sponsoring authority.
    pub sponsor_id: String,
    /// Hard total monetary cap across the campaign in [`MicroUsd`].
    pub max_total_cost: MicroUsd,
    /// Hard total token cap across the campaign.
    pub max_total_tokens: u64,
    /// Maximum number of concurrent active workers permitted under this grant.
    pub max_concurrent_workers: u32,
    /// Execution roles permitted to launch or be delegated under this grant.
    pub allowed_roles: Vec<ExecutionRole>,
    /// When `true`, [`Self::check_merge_gate`] requires a passing [`FrozenQualification`] and `allowed_roles` must include an independent gate.
    pub require_independent_verification: bool,
}

/// Violation returned by [`CampaignGrant`] validation, launch, delegation, or merge-gate checks.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum GrantViolation {
    /// Grant configuration failed structural validation (for example blank IDs or missing gate role).
    InvalidGrant {
        /// Plain-language description of the malformed grant field.
        reason: String,
    },
    /// Campaign spend reached or exceeded [`CampaignGrant::max_total_cost`].
    CostBudgetExceeded {
        /// Observed campaign spend in [`MicroUsd`].
        current_spend: MicroUsd,
        /// Configured campaign spend ceiling in [`MicroUsd`].
        max_total_cost: MicroUsd,
    },
    /// Campaign token usage reached or exceeded [`CampaignGrant::max_total_tokens`].
    TokenBudgetExceeded {
        /// Observed cumulative token count.
        current_tokens: u64,
        /// Configured campaign token ceiling.
        max_total_tokens: u64,
    },
    /// Active worker count reached or exceeded [`CampaignGrant::max_concurrent_workers`].
    ConcurrencyLimitExceeded {
        /// Number of currently running workers.
        active_workers: u32,
        /// Configured maximum concurrent workers.
        max_concurrent_workers: u32,
    },
    /// Requested [`ExecutionRole`] is not listed in [`CampaignGrant::allowed_roles`].
    RoleNotAllowed {
        /// Role requested for launch or delegation.
        requested_role: ExecutionRole,
    },
    /// Attempted to spawn or delegate a forbidden role such as [`ExecutionRole::Sponsor`].
    RoleEscalationDenied {
        /// Disallowed target role.
        requested_role: ExecutionRole,
    },
    /// Caller's [`ExecutionRole`] does not hold `can_spawn_children`.
    CallerCannotSpawn {
        /// Role of the caller that attempted delegation.
        caller_role: ExecutionRole,
    },
    /// Approver's [`ExecutionRole`] does not hold `can_approve_merge`.
    ApproverCannotMerge {
        /// Role of the actor that attempted merge approval.
        approver_role: ExecutionRole,
    },
    /// Campaign requires independent verification, but no [`FrozenQualification`] was provided.
    IndependentVerificationRequired,
    /// Provided [`FrozenQualification`] failed [`FrozenQualification::validate`].
    QualificationInvalid {
        /// Underlying [`PolicyError`] explaining why the qualification failed validation.
        error: PolicyError,
    },
    /// Provided [`FrozenQualification`] validated structurally, but its verdict was not [`QualificationVerdict::Pass`].
    QualificationNotPassed {
        /// Non-passing verdict recorded on the qualification.
        verdict: QualificationVerdict,
    },
}

impl fmt::Display for GrantViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidGrant { reason } => write!(f, "invalid campaign grant: {reason}"),
            Self::CostBudgetExceeded {
                current_spend,
                max_total_cost,
            } => write!(
                f,
                "campaign cost ceiling reached: {} >= {}",
                current_spend.as_micros(),
                max_total_cost.as_micros()
            ),
            Self::TokenBudgetExceeded {
                current_tokens,
                max_total_tokens,
            } => write!(
                f,
                "campaign token ceiling reached: {current_tokens} >= {max_total_tokens}"
            ),
            Self::ConcurrencyLimitExceeded {
                active_workers,
                max_concurrent_workers,
            } => write!(
                f,
                "campaign concurrency ceiling reached: {active_workers} >= {max_concurrent_workers}"
            ),
            Self::RoleNotAllowed { requested_role } => {
                write!(
                    f,
                    "role '{}' is not authorized by grant",
                    requested_role.as_str()
                )
            }
            Self::RoleEscalationDenied { requested_role } => {
                write!(
                    f,
                    "role escalation denied: cannot spawn '{}'",
                    requested_role.as_str()
                )
            }
            Self::CallerCannotSpawn { caller_role } => {
                write!(f, "role '{}' cannot spawn children", caller_role.as_str())
            }
            Self::ApproverCannotMerge { approver_role } => {
                write!(f, "role '{}' cannot approve merges", approver_role.as_str())
            }
            Self::IndependentVerificationRequired => {
                f.write_str("campaign grant requires independent verification before merge")
            }
            Self::QualificationInvalid { error } => write!(f, "qualification invalid: {error}"),
            Self::QualificationNotPassed { verdict } => {
                write!(f, "qualification verdict did not pass: {verdict:?}")
            }
        }
    }
}

impl std::error::Error for GrantViolation {}

impl CampaignGrant {
    /// Validates structural invariants of this grant.
    ///
    /// # Errors
    ///
    /// Returns [`GrantViolation::InvalidGrant`] if `campaign_id` or `sponsor_id`
    /// is empty, whitespace-only, or contains NUL bytes, or if
    /// `require_independent_verification` is `true` while `allowed_roles`
    /// contains no independent gate role.
    pub fn validate(&self) -> Result<(), GrantViolation> {
        if self.campaign_id.trim().is_empty() || self.campaign_id.contains('\0') {
            return Err(GrantViolation::InvalidGrant {
                reason: "campaign_id must be non-empty without NUL bytes".into(),
            });
        }
        if self.sponsor_id.trim().is_empty() || self.sponsor_id.contains('\0') {
            return Err(GrantViolation::InvalidGrant {
                reason: "sponsor_id must be non-empty without NUL bytes".into(),
            });
        }
        if self.require_independent_verification
            && !self
                .allowed_roles
                .iter()
                .any(|role| role.capabilities().is_independent_gate)
        {
            return Err(GrantViolation::InvalidGrant {
                reason: "require_independent_verification requires an independent gate role in allowed_roles".into(),
            });
        }
        Ok(())
    }

    /// Checks whether launching a worker in `requested_role` stays within grant limits.
    ///
    /// # Errors
    ///
    /// Returns [`GrantViolation::InvalidGrant`], [`GrantViolation::RoleEscalationDenied`]
    /// (for [`ExecutionRole::Sponsor`]), [`GrantViolation::RoleNotAllowed`],
    /// [`GrantViolation::CostBudgetExceeded`], [`GrantViolation::TokenBudgetExceeded`],
    /// or [`GrantViolation::ConcurrencyLimitExceeded`].
    pub fn check_launch(
        &self,
        current_spend: MicroUsd,
        current_tokens: u64,
        active_workers: u32,
        requested_role: ExecutionRole,
    ) -> Result<(), GrantViolation> {
        self.validate()?;
        if matches!(requested_role, ExecutionRole::Sponsor) {
            return Err(GrantViolation::RoleEscalationDenied { requested_role });
        }
        if !self.allowed_roles.contains(&requested_role) {
            return Err(GrantViolation::RoleNotAllowed { requested_role });
        }
        if current_spend >= self.max_total_cost {
            return Err(GrantViolation::CostBudgetExceeded {
                current_spend,
                max_total_cost: self.max_total_cost,
            });
        }
        if current_tokens >= self.max_total_tokens {
            return Err(GrantViolation::TokenBudgetExceeded {
                current_tokens,
                max_total_tokens: self.max_total_tokens,
            });
        }
        if active_workers >= self.max_concurrent_workers {
            return Err(GrantViolation::ConcurrencyLimitExceeded {
                active_workers,
                max_concurrent_workers: self.max_concurrent_workers,
            });
        }
        Ok(())
    }

    /// Checks whether `caller_role` may delegate to `requested_role` under this grant.
    ///
    /// # Errors
    ///
    /// Returns [`GrantViolation::InvalidGrant`], [`GrantViolation::CallerCannotSpawn`],
    /// [`GrantViolation::RoleEscalationDenied`], or [`GrantViolation::RoleNotAllowed`].
    pub fn check_delegation(
        &self,
        caller_role: ExecutionRole,
        requested_role: ExecutionRole,
    ) -> Result<(), GrantViolation> {
        self.validate()?;
        if !caller_role.capabilities().can_spawn_children {
            return Err(GrantViolation::CallerCannotSpawn { caller_role });
        }
        if !caller_role.can_delegate_to(requested_role) {
            return Err(GrantViolation::RoleEscalationDenied { requested_role });
        }
        if !self.allowed_roles.contains(&requested_role) {
            return Err(GrantViolation::RoleNotAllowed { requested_role });
        }
        Ok(())
    }

    /// Checks whether `approver_role` may approve merging `current_digest` given an optional `qualification`.
    ///
    /// # Errors
    ///
    /// Returns [`GrantViolation::InvalidGrant`], [`GrantViolation::ApproverCannotMerge`],
    /// [`GrantViolation::IndependentVerificationRequired`],
    /// [`GrantViolation::QualificationInvalid`], or
    /// [`GrantViolation::QualificationNotPassed`].
    pub fn check_merge_gate(
        &self,
        approver_role: ExecutionRole,
        qualification: Option<&FrozenQualification>,
        current_digest: &str,
    ) -> Result<(), GrantViolation> {
        self.validate()?;
        if !approver_role.capabilities().can_approve_merge {
            return Err(GrantViolation::ApproverCannotMerge { approver_role });
        }
        match qualification {
            Some(qual) => {
                qual.validate(current_digest)
                    .map_err(|error| GrantViolation::QualificationInvalid { error })?;
                if qual.verdict != QualificationVerdict::Pass {
                    return Err(GrantViolation::QualificationNotPassed {
                        verdict: qual.verdict,
                    });
                }
                Ok(())
            }
            None if self.require_independent_verification => {
                Err(GrantViolation::IndependentVerificationRequired)
            }
            None => Ok(()),
        }
    }
}

fn hex_digest(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn micros(v: u64) -> MicroUsd {
        MicroUsd::try_from_micros(v).unwrap()
    }

    fn manager_ceiling() -> PolicyCeiling {
        PolicyCeiling::try_new(
            ExecutionRole::Manager,
            vec![
                EffectClass::ReadFs,
                EffectClass::WriteFs,
                EffectClass::SpawnProcess,
                EffectClass::Delegate,
            ],
            Allowlist::Only(vec![
                "read".into(),
                "grep".into(),
                "edit".into(),
                "bash".into(),
            ]),
            Allowlist::Only(vec!["/repo".into()]),
            Allowlist::Only(vec!["/repo/src".into()]),
            Some(micros(5_000_000)),
            2,
        )
        .unwrap()
    }

    #[test]
    fn allowlist_empty_only_is_fail_closed_and_intersect_is_monotonic() {
        let deny: Allowlist<String> = Allowlist::deny_all();
        assert!(deny.is_deny_all());
        assert!(!deny.is_allowed("read"));

        let any: Allowlist<String> = Allowlist::default();
        assert!(any.is_any());
        assert!(any.is_allowed("read"));

        let subset = Allowlist::Only(vec!["read".to_owned(), "grep".to_owned()]);
        assert!(subset.is_allowed("read"));
        assert!(!subset.is_allowed("bash"));
        assert_eq!(
            subset.intersect(&Allowlist::Only(vec!["grep".to_owned(), "bash".to_owned()])),
            Allowlist::Only(vec!["grep".to_owned()])
        );
        assert_eq!(any.intersect(&subset), subset);
        assert_eq!(subset.intersect(&any), subset);
        assert_eq!(subset.intersect(&deny), Allowlist::deny_all());
    }

    #[test]
    fn policy_ceiling_try_new_validates_role_effects_and_roots() {
        assert!(matches!(
            PolicyCeiling::try_new(
                ExecutionRole::Auditor,
                vec![EffectClass::WriteFs],
                Allowlist::Only(vec!["read".into()]),
                Allowlist::Only(vec!["/repo".into()]),
                Allowlist::deny_all(),
                None,
                0,
            ),
            Err(PolicyError::RoleViolation(_))
        ));

        assert!(matches!(
            PolicyCeiling::try_new(
                ExecutionRole::Auditor,
                vec![EffectClass::ReadFs],
                Allowlist::Only(vec!["read".into()]),
                Allowlist::Only(vec!["/repo".into()]),
                Allowlist::Any,
                None,
                0,
            ),
            Err(PolicyError::RoleViolation(_))
        ));

        assert!(matches!(
            PolicyCeiling::try_new(
                ExecutionRole::Worker,
                vec![EffectClass::ReadFs],
                Allowlist::Only(vec!["read".into()]),
                Allowlist::Only(vec!["/repo/../etc".into()]),
                Allowlist::deny_all(),
                None,
                0,
            ),
            Err(PolicyError::PathOutsideRoots(_))
        ));
    }

    #[test]
    fn policy_ceiling_narrowing_is_strictly_monotonic() {
        let parent = manager_ceiling();
        // Valid child worker narrowing
        let valid_worker = PolicyCeiling::try_new(
            ExecutionRole::Worker,
            vec![EffectClass::ReadFs, EffectClass::WriteFs],
            Allowlist::Only(vec!["read".into(), "edit".into()]),
            Allowlist::Only(vec!["/repo/src".into()]),
            Allowlist::Only(vec!["/repo/src/lib".into()]),
            Some(micros(2_000_000)),
            5,
        )
        .unwrap();
        let narrowed = parent.narrow(&valid_worker).unwrap();
        assert_eq!(narrowed.max_depth, 1);
        assert_eq!(narrowed.max_spend, Some(micros(2_000_000)));

        // Cannot escalate to Sponsor
        let sponsor_req = PolicyCeiling {
            role: ExecutionRole::Sponsor,
            ..valid_worker.clone()
        };
        assert!(matches!(
            parent.narrow(&sponsor_req),
            Err(PolicyError::RoleViolation(_))
        ));

        // Cannot widen restricted tools or roots to Any
        let widen_tools = PolicyCeiling {
            allowed_tools: Allowlist::Any,
            ..valid_worker.clone()
        };
        assert!(matches!(
            parent.narrow(&widen_tools),
            Err(PolicyError::CeilingEscalation(_))
        ));

        let widen_roots = PolicyCeiling {
            read_roots: Allowlist::Any,
            ..valid_worker.clone()
        };
        assert!(matches!(
            parent.narrow(&widen_roots),
            Err(PolicyError::CeilingEscalation(_))
        ));

        // Cannot escape parent read_roots
        let escape_req = PolicyCeiling {
            read_roots: Allowlist::Only(vec!["/etc".into()]),
            ..valid_worker.clone()
        };
        assert!(matches!(
            parent.narrow(&escape_req),
            Err(PolicyError::PathOutsideRoots(_))
        ));

        // Cannot escalate spend above parent
        let spend_req = PolicyCeiling {
            max_spend: Some(micros(10_000_000)),
            ..valid_worker.clone()
        };
        assert!(matches!(
            parent.narrow(&spend_req),
            Err(PolicyError::CeilingEscalation(_))
        ));

        // Auditor cannot hold write_roots
        let auditor_write = PolicyCeiling {
            role: ExecutionRole::Auditor,
            allowed_effects: vec![EffectClass::ReadFs],
            allowed_tools: Allowlist::Only(vec!["read".into()]),
            read_roots: Allowlist::Only(vec!["/repo".into()]),
            write_roots: Allowlist::Only(vec!["/repo/src".into()]),
            max_spend: None,
            max_depth: 0,
        };
        assert!(matches!(
            parent.narrow(&auditor_write),
            Err(PolicyError::RoleViolation(_))
        ));
    }

    #[test]
    fn qualification_and_handoff_enforce_independent_gate_rules() {
        assert!(matches!(
            FrozenQualification::try_new(
                "rev-1",
                "worker-1",
                "worker-1",
                ExecutionRole::Reviewer,
                "abc123",
                vec!["test.log".into()],
                QualificationVerdict::Pass,
            ),
            Err(PolicyError::SelfReviewRefused { .. })
        ));

        assert!(matches!(
            FrozenQualification::try_new(
                "rev-1",
                "worker-1",
                "reviewer-1",
                ExecutionRole::Reviewer,
                "abc123",
                vec![],
                QualificationVerdict::Pass,
            ),
            Err(PolicyError::InvalidArtifact(_))
        ));

        // Operational target cannot point at an independent gate role
        assert!(matches!(
            HandoffTarget::try_operational(ExecutionRole::Auditor),
            Err(PolicyError::InvalidArtifact(_))
        ));
        // Gate target cannot omit digest or point at a non-gate role
        assert!(matches!(
            HandoffTarget::try_gate(ExecutionRole::Auditor, "   "),
            Err(PolicyError::InvalidArtifact(_))
        ));
        assert!(matches!(
            HandoffTarget::try_gate(ExecutionRole::Worker, "sha256:abc"),
            Err(PolicyError::RoleViolation(_))
        ));

        let unpinned_handoff = HandoffArtifact::try_new(
            ExecutionRole::Worker,
            HandoffTarget::Operational(ExecutionRole::Auditor),
            "ready for audit",
            vec!["src/lib.rs".into()],
            vec![],
        );
        assert!(matches!(
            unpinned_handoff,
            Err(PolicyError::InvalidArtifact(_))
        ));

        let pinned_handoff = HandoffArtifact::try_new(
            ExecutionRole::Worker,
            HandoffTarget::try_gate(ExecutionRole::Auditor, "sha256:abc123").unwrap(),
            "ready for audit",
            vec!["src/lib.rs".into()],
            vec![],
        )
        .unwrap();
        assert_eq!(pinned_handoff.target.role(), ExecutionRole::Auditor);
        assert_eq!(pinned_handoff.target.frozen_digest(), Some("sha256:abc123"));
    }

    #[test]
    fn static_policy_gate_mints_and_verifies_unforgeable_revision_bound_permits() {
        let ceiling = PolicyCeiling::try_new(
            ExecutionRole::Auditor,
            vec![EffectClass::ReadFs],
            Allowlist::Only(vec!["read".into()]),
            Allowlist::Only(vec!["/repo".into()]),
            Allowlist::deny_all(),
            None,
            0,
        )
        .unwrap();
        let gate_v1 = StaticPolicyGate::new(ceiling.clone(), 1);
        let gate_v1_other = StaticPolicyGate::new(ceiling.clone(), 1);
        let gate_v2 = StaticPolicyGate::new(ceiling, 2);

        let tool = ToolIdentity {
            name: "read".into(),
            implementation_id: "allen-sandbox::read".into(),
            schema_sha256: "deadbeef".into(),
        };
        let action = ActionDescriptor::new(
            tool.clone(),
            EffectClass::ReadFs,
            vec!["/repo/README.md".into()],
            &serde_json::json!({"path": "README.md"}),
        );

        let permit = gate_v1.authorize(&action).unwrap();
        assert_eq!(permit.policy_revision(), 1);
        assert_eq!(permit.action_sha256(), action.action_sha256());
        assert_eq!(permit.tool(), &tool);
        assert!(gate_v1.verify_permit(&permit, &action).is_ok());

        // Stale revision fails with StalePermit
        assert!(matches!(
            gate_v2.verify_permit(&permit, &action),
            Err(PolicyError::StalePermit {
                expected_revision: 2,
                actual_revision: 1
            })
        ));

        // Manually constructed / forged Permit with identical revision, digest, and tool is rejected!
        let forged = Permit::issue(
            permit.permit_id(),
            permit.policy_revision(),
            permit.action_sha256(),
            permit.tool().clone(),
        );
        assert!(matches!(
            gate_v1.verify_permit(&forged, &action),
            Err(PolicyError::PermitMismatch(_))
        ));

        // Permit minted by a different gate instance at the same revision is also rejected!
        assert!(matches!(
            gate_v1_other.verify_permit(&permit, &action),
            Err(PolicyError::PermitMismatch(_))
        ));

        // Empty Allowlist::Only(vec![]) denies all tools and all roots (fail-closed)
        let deny_all_ceiling = PolicyCeiling::try_new(
            ExecutionRole::Auditor,
            vec![EffectClass::ReadFs],
            Allowlist::deny_all(),
            Allowlist::deny_all(),
            Allowlist::deny_all(),
            None,
            0,
        )
        .unwrap();
        let deny_gate = StaticPolicyGate::new(deny_all_ceiling, 1);
        assert!(matches!(
            deny_gate.authorize(&action),
            Err(PolicyError::CeilingEscalation(_))
        ));

        let deny_roots_ceiling = PolicyCeiling::try_new(
            ExecutionRole::Auditor,
            vec![EffectClass::ReadFs],
            Allowlist::Any,
            Allowlist::deny_all(),
            Allowlist::deny_all(),
            None,
            0,
        )
        .unwrap();
        let deny_roots_gate = StaticPolicyGate::new(deny_roots_ceiling, 1);
        assert!(matches!(
            deny_roots_gate.authorize(&action),
            Err(PolicyError::PathOutsideRoots(_))
        ));
    }

    #[test]
    fn campaign_grant_enforces_launch_delegation_and_merge_gates() {
        let grant = CampaignGrant {
            campaign_id: "camp-1".into(),
            sponsor_id: "logan".into(),
            max_total_cost: micros(10_000_000),
            max_total_tokens: 1_000_000,
            max_concurrent_workers: 3,
            allowed_roles: vec![ExecutionRole::Worker, ExecutionRole::Reviewer],
            require_independent_verification: true,
        };
        assert!(
            grant
                .check_launch(micros(1_000_000), 100, 1, ExecutionRole::Worker)
                .is_ok()
        );
        assert!(matches!(
            grant.check_launch(micros(10_000_000), 100, 1, ExecutionRole::Worker),
            Err(GrantViolation::CostBudgetExceeded { .. })
        ));
        assert!(matches!(
            grant.check_launch(MicroUsd::ZERO, 100, 3, ExecutionRole::Worker),
            Err(GrantViolation::ConcurrencyLimitExceeded { .. })
        ));
        assert!(matches!(
            grant.check_delegation(ExecutionRole::Worker, ExecutionRole::Worker),
            Err(GrantViolation::CallerCannotSpawn { .. })
        ));
        assert!(matches!(
            grant.check_delegation(ExecutionRole::Manager, ExecutionRole::Sponsor),
            Err(GrantViolation::RoleEscalationDenied { .. })
        ));
        assert!(
            grant
                .check_delegation(ExecutionRole::Manager, ExecutionRole::Worker)
                .is_ok()
        );
        assert!(matches!(
            grant.check_merge_gate(ExecutionRole::Manager, None, "sha-1"),
            Err(GrantViolation::IndependentVerificationRequired)
        ));
        let qual = FrozenQualification::try_new(
            "pr-1",
            "worker-1",
            "reviewer-1",
            ExecutionRole::Reviewer,
            "sha-1",
            vec!["ci.log".into()],
            QualificationVerdict::Pass,
        )
        .unwrap();
        assert!(
            grant
                .check_merge_gate(ExecutionRole::Manager, Some(&qual), "sha-1")
                .is_ok()
        );
        assert!(matches!(
            grant.check_merge_gate(ExecutionRole::Worker, Some(&qual), "sha-1"),
            Err(GrantViolation::ApproverCannotMerge { .. })
        ));
    }

    #[test]
    fn exhaustive_role_delegation_and_policy_ceiling_monotonicity() {
        // 1. Exhaustive 7x7 role delegation matrix
        for from in ExecutionRole::ALL {
            assert_eq!(ExecutionRole::parse(from.as_str()), Some(from));
            let caps = from.capabilities();
            if caps.is_independent_gate {
                assert!(!caps.can_mutate_workspace);
                assert!(!caps.can_spawn_children);
                assert!(!caps.can_approve_merge);
            }
            for to in ExecutionRole::ALL {
                let expected = caps.can_spawn_children && to != ExecutionRole::Sponsor;
                assert_eq!(
                    from.can_delegate_to(to),
                    expected,
                    "delegation mismatch for {:?} -> {:?}",
                    from,
                    to
                );
            }
        }

        // 2. Transitive narrowing monotonicity: Sponsor -> Manager -> Worker
        let sponsor = PolicyCeiling::try_new(
            ExecutionRole::Sponsor,
            vec![
                EffectClass::ReadFs,
                EffectClass::WriteFs,
                EffectClass::SpawnProcess,
                EffectClass::Delegate,
                EffectClass::NetworkRead,
            ],
            Allowlist::Only(vec!["read".into(), "edit".into(), "bash".into()]),
            Allowlist::Only(vec!["/workspace".into()]),
            Allowlist::Only(vec!["/workspace".into()]),
            Some(micros(50_000_000)),
            3,
        )
        .unwrap();
        let mgr_req = PolicyCeiling::try_new(
            ExecutionRole::Manager,
            vec![EffectClass::ReadFs, EffectClass::Delegate],
            Allowlist::Only(vec!["read".into(), "edit".into()]),
            Allowlist::Only(vec!["/workspace/repo".into()]),
            Allowlist::deny_all(),
            Some(micros(20_000_000)),
            5, // clamped down to sponsor.max_depth - 1 = 2
        )
        .unwrap();
        let mgr = sponsor.narrow(&mgr_req).expect("sponsor -> manager");
        assert_eq!(mgr.max_depth, 2);
        assert_eq!(mgr.max_spend, Some(micros(20_000_000)));

        // Manager cannot re-expand spend or depth or roots when delegating to Worker
        let worker_req = PolicyCeiling::try_new(
            ExecutionRole::Worker,
            vec![EffectClass::ReadFs],
            Allowlist::Only(vec!["read".into()]),
            Allowlist::Only(vec!["/workspace/repo/src".into()]),
            Allowlist::deny_all(),
            Some(micros(10_000_000)),
            10,
        )
        .unwrap();
        let worker = mgr.narrow(&worker_req).expect("manager -> worker");
        assert_eq!(worker.max_depth, 1);
        assert!(worker.max_spend <= mgr.max_spend);
        assert!(mgr.max_spend <= sponsor.max_spend);

        // 3. Exhaustive independent-gate prohibition against mutation/delegation effects
        for gate_role in [
            ExecutionRole::Reviewer,
            ExecutionRole::Verifier,
            ExecutionRole::Auditor,
        ] {
            for forbidden in [
                EffectClass::WriteFs,
                EffectClass::SpawnProcess,
                EffectClass::Delegate,
            ] {
                let bad = PolicyCeiling {
                    role: gate_role,
                    allowed_effects: vec![forbidden],
                    allowed_tools: Allowlist::Only(vec!["read".into()]),
                    read_roots: Allowlist::Only(vec!["/workspace".into()]),
                    write_roots: Allowlist::deny_all(),
                    max_spend: Some(micros(1_000_000)),
                    max_depth: 0,
                };
                assert!(
                    matches!(sponsor.narrow(&bad), Err(PolicyError::RoleViolation(_))),
                    "gate role {:?} must reject {:?}",
                    gate_role,
                    forbidden
                );
            }
        }

        // 4. Exhausted depth (max_depth == 0) always blocks delegation
        let leaf_mgr = PolicyCeiling {
            max_depth: 0,
            ..mgr
        };
        assert!(matches!(
            leaf_mgr.narrow(&worker_req),
            Err(PolicyError::CeilingEscalation(_))
        ));
    }

    #[test]
    fn policy_error_network_target_denied_and_rate_limited_display_eq_and_serde() {
        let plain_denied =
            PolicyError::NetworkTargetDenied("private IP 169.254.169.254 is blocked".into());
        assert_eq!(
            plain_denied.to_string(),
            "network target denied: private IP 169.254.169.254 is blocked"
        );
        assert_eq!(
            plain_denied,
            PolicyError::NetworkTargetDenied("private IP 169.254.169.254 is blocked".into())
        );
        assert_ne!(
            plain_denied,
            PolicyError::NetworkTargetDenied("origin is outside scope".into())
        );

        let blank_denied = PolicyError::NetworkTargetDenied("   ".into());
        assert_eq!(blank_denied.to_string(), "network target denied");

        // Display redacts URL userinfo and query parameters so credentials do not leak into logs.
        let credentialed_denied = PolicyError::NetworkTargetDenied(
            "blocked target https://alice:s3cr@t_pw@10.0.0.1:8443/v1/hook?api_key=sk-live-999#frag"
                .into(),
        );
        let rendered = credentialed_denied.to_string();
        assert_eq!(
            rendered,
            "network target denied: blocked target https://[REDACTED]@10.0.0.1:8443/v1/hook?[REDACTED]#frag"
        );
        assert!(!rendered.contains("alice"));
        assert!(!rendered.contains("s3cr@t_pw"));
        assert!(!rendered.contains("sk-live-999"));

        let rate_limited = PolicyError::RateLimited {
            retry_after_ms: 1_500,
        };
        assert_eq!(rate_limited.to_string(), "rate limited: retry after 1500ms");
        assert_eq!(
            rate_limited,
            PolicyError::RateLimited {
                retry_after_ms: 1_500
            }
        );
        assert_ne!(
            rate_limited,
            PolicyError::RateLimited {
                retry_after_ms: 500
            }
        );
        assert_ne!(rate_limited, plain_denied);

        let zero_rate_limited = PolicyError::RateLimited { retry_after_ms: 0 };
        assert_eq!(
            zero_rate_limited.to_string(),
            "rate limited: retry after 0ms"
        );

        for err in [plain_denied, rate_limited] {
            let encoded = serde_json::to_string(&err).expect("serialize PolicyError");
            let decoded: PolicyError =
                serde_json::from_str(&encoded).expect("deserialize PolicyError");
            assert_eq!(decoded, err);
        }
    }
}
