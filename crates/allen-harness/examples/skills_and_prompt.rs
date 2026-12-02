//! Demonstrates guarded workspace skill discovery and tool-accurate system prompt
//! assembly combining `allen_harness::prompts` guidelines with active tool rules.

#![forbid(unsafe_code)]

use allen_harness::prompt::{SessionMode, build_stable_system_prompt_with_options};
use allen_harness::prompts::{self, TextId};
use allen_harness::skills::{
    ConfinedFsWorkspace, DiscoveredSkill, SkillRelPath, collect_workspace_skills_guarded,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

struct TempWorkspace {
    root: PathBuf,
}

impl TempWorkspace {
    fn new(prefix: &str) -> std::io::Result<Self> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&root)?;
        Ok(Self { root })
    }

    fn path(&self) -> &Path {
        &self.root
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let ws = TempWorkspace::new("allen-harness-example")?;
    let skill_dir = ws.path().join(".agents/skills/safe-rust");
    fs::create_dir_all(&skill_dir)?;
    fs::write(
        skill_dir.join("SKILL.md"),
        "---\nname: safe-rust\ndescription: Enforce safe Rust invariants and checked arithmetic.\n---\n\n# Safe Rust\n\nPrefer owned types and `#![forbid(unsafe_code)]`.\n",
    )?;

    // 1. Discover workspace skills strictly through a ConfinedFsWorkspace.
    let workspace = ConfinedFsWorkspace::open(ws.path())?;
    let skills_root = SkillRelPath::parse(".agents/skills")?;
    let mut skills: BTreeMap<String, DiscoveredSkill> = BTreeMap::new();
    collect_workspace_skills_guarded(&workspace, &skills_root, &mut skills);

    let skill = skills
        .get("safe-rust")
        .expect("temporary safe-rust skill must be discovered");
    assert_eq!(skill.source, "workspace");

    // 2. Build a cache-stable system prompt scoped strictly to active runtime tools.
    let active_tools = vec![
        "read".to_owned(),
        "edit".to_owned(),
        "read_skill".to_owned(),
    ];
    let identity = prompts::render_with(TextId::HarnessIdentity, &[])?;
    let system_prompt =
        build_stable_system_prompt_with_options(SessionMode::Code, false, &active_tools, false);

    assert!(system_prompt.contains("Available tools in this session: edit, read, read_skill."));
    assert!(!system_prompt.contains("`bash`"));
    assert!(!system_prompt.contains("`write`"));

    println!(
        "Catalog identity ({} engineering guidelines): {}",
        prompts::ENGINEERING_GUIDELINES.len(),
        identity.trim()
    );
    println!(
        "Discovered skill: name={} source={} desc={:?}",
        skill.name, skill.source, skill.description
    );
    println!("Assembled prompt length: {} bytes", system_prompt.len());

    Ok(())
}
