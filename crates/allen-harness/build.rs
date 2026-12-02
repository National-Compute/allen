//! Generates the text catalog's Rust form from `assets/text-catalog.json`.
//! The output, included by `src/prompts.rs`, is
//! `$OUT_DIR/text_catalog.rs` (one constant per extracted entry, a `&[&str]`
//! for a list; the `TextId` enum with `as_str()` and `FromStr`; `CATALOG`;
//! and `TextIdWithParams` covering every parameterized inline entry) and
//! `$OUT_DIR/text_catalog_tools.rs` (every `tool-` entry, for `tools`).
//! Two entries with the same id, or ids that name the same Rust variant, fail
//! the build.
use serde_json::Value;
use std::collections::HashSet;
use std::fmt::Write as _;
use std::path::PathBuf;

fn pascal(id: &str) -> String {
    id.split('-')
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(first) => first.to_ascii_uppercase().to_string() + chars.as_str(),
                None => String::new(),
            }
        })
        .collect()
}

fn field<'a>(entry: &'a Value, name: &str) -> &'a str {
    entry[name]
        .as_str()
        .unwrap_or_else(|| panic!("text catalog entry {} has no string {name}", entry["id"]))
}

fn main() {
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("cargo sets it"));
    let path = manifest.join("assets/text-catalog.json");
    println!("cargo:rerun-if-changed={}", path.display());
    let file =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let catalog: Value = serde_json::from_str(&file).expect("text-catalog.json is JSON");
    let entries = catalog["entries"].as_array().expect("entries");

    let mut consts = String::new();
    let mut tools = String::new();
    let mut seen = HashSet::new();
    let mut variants = String::new();
    let mut as_str_arms = String::new();
    let mut from_str_arms = String::new();
    let mut table = String::new();
    let mut param_variants = String::new();
    let mut param_id_arms = String::new();
    let mut param_render_arms = String::new();

    for entry in entries {
        let id = field(entry, "id");
        let variant = pascal(id);
        assert!(
            seen.insert(variant.clone()),
            "text catalog id {id:?} repeats an earlier entry's id or Rust variant {variant}"
        );
        let selected = entry["selectedWhen"].as_str().unwrap_or("");
        let doc_selected = selected.replace('<', "&lt;").replace('>', "&gt;");
        let entry_doc = if doc_selected.is_empty() {
            format!("Catalog entry `{id}`.")
        } else {
            format!("Catalog entry `{id}`: {doc_selected}.")
        };
        writeln!(
            variants,
            "    /// {entry_doc}\n    #[serde(rename = {id:?})]\n    {variant},"
        )
        .unwrap();
        writeln!(as_str_arms, "            Self::{variant} => {id:?},").unwrap();
        writeln!(from_str_arms, "            {id:?} => Ok(Self::{variant}),").unwrap();

        let placement = pascal(field(entry, "placement"));
        let lifetime = pascal(field(entry, "lifetime"));
        let mut is_inline = false;
        let template = if entry["extracted"] == Value::Bool(false) {
            format!(
                "Template::NotExtracted {{ source: {:?} }}",
                field(entry, "source")
            )
        } else {
            let name = field(entry, "rust");
            if let Some(module) = entry["module"].as_str() {
                assert!(
                    module == "tools",
                    "text catalog entry {id:?} specifies unsupported module {module:?}"
                );
            }
            let is_tool = id.starts_with("tool-") || entry["module"].as_str() == Some("tools");
            let out = if is_tool { &mut tools } else { &mut consts };
            writeln!(out, "/// {entry_doc}").unwrap();
            let path = if is_tool {
                format!("tools::{name}")
            } else {
                name.to_owned()
            };
            if let Some(list) = entry["templates"].as_array() {
                let items: Vec<String> = list
                    .iter()
                    .map(|t| format!("{:?}", t.as_str().expect("string template")))
                    .collect();
                writeln!(out, "pub const {name}: &[&str] = &[{}];", items.join(", ")).unwrap();
                format!("Template::List({path})")
            } else {
                is_inline = true;
                writeln!(
                    out,
                    "pub const {name}: &str = {:?};",
                    field(entry, "template")
                )
                .unwrap();
                format!("Template::Inline({path})")
            }
        };

        let raw_params: Vec<&str> = entry["params"]
            .as_array()
            .map(|ps| {
                ps.iter()
                    .map(|p| p.as_str().expect("string parameter"))
                    .collect()
            })
            .unwrap_or_default();
        let mut seen_params = HashSet::new();
        for &p in &raw_params {
            assert!(
                seen_params.insert(p),
                "text catalog id {id:?} repeats parameter {p:?}"
            );
        }
        let quoted_params: Vec<String> = raw_params.iter().map(|p| format!("{p:?}")).collect();
        writeln!(
            table,
            "    TextEntry {{ id: TextId::{variant}, template: {template}, params: &[{}], placement: TextPlacement::{placement}, lifetime: TextLifetime::{lifetime}, selected_when: {selected:?} }},",
            quoted_params.join(", ")
        )
        .unwrap();

        if is_inline && !raw_params.is_empty() {
            let fields: Vec<String> = raw_params
                .iter()
                .map(|p| {
                    format!(
                        "        /// Value substituted for `{{{p}}}` in catalog entry `{id}`.\n        {p}: String,"
                    )
                })
                .collect();
            let bindings = raw_params.join(", ");
            let pairs: Vec<String> = raw_params
                .iter()
                .map(|p| format!("({p:?}, {p}.as_str())"))
                .collect();
            writeln!(
                param_variants,
                "    /// Parameterized payload for catalog entry `{id}`.\n    {variant} {{\n{}\n    }},",
                fields.join("\n")
            )
            .unwrap();
            writeln!(
                param_id_arms,
                "            Self::{variant} {{ .. }} => TextId::{variant},"
            )
            .unwrap();
            writeln!(
                param_render_arms,
                "            Self::{variant} {{ {bindings} }} => render_with(TextId::{variant}, &[{}]).expect(\"catalog entry `{id}` is inline with matching parameters\"),",
                pairs.join(", ")
            )
            .unwrap();
        }
    }

    let header = "// Generated by crates/allen-harness/build.rs from crates/allen-harness/assets/text-catalog.json. Do not edit.\n";
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("cargo sets it"));
    let tools_out = out_dir.join("text_catalog_tools.rs");
    std::fs::write(&tools_out, format!("{header}{tools}"))
        .unwrap_or_else(|e| panic!("write {}: {e}", tools_out.display()));
    let generated = format!(
        "{header}{consts}\n\
         /// One variant per catalog entry, named by its id; it serializes as the id.\n\
         #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]\n\
         pub enum TextId {{\n{variants}}}\n\n\
         impl TextId {{\n\
             /// Returns the kebab-case catalog identifier for this entry.\n\
             #[must_use]\n\
             pub const fn as_str(self) -> &'static str {{\n\
                 match self {{\n{as_str_arms}        }}\n\
             }}\n\
         }}\n\n\
         impl std::fmt::Display for TextId {{\n\
             fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {{\n\
                 f.write_str(self.as_str())\n\
             }}\n\
         }}\n\n\
         impl std::str::FromStr for TextId {{\n\
             type Err = ParseTextIdError;\n\n\
             fn from_str(s: &str) -> Result<Self, Self::Err> {{\n\
                 match s {{\n{from_str_arms}            _ => Err(ParseTextIdError),\n\
                 }}\n\
             }}\n\
         }}\n\n\
         /// Typed parameter payloads for every parameterized inline catalog entry.\n\
         #[derive(Clone, Debug, PartialEq, Eq)]\n\
         pub enum TextIdWithParams {{\n{param_variants}}}\n\n\
         impl TextIdWithParams {{\n\
             /// Returns the [`TextId`] corresponding to this parameterized payload.\n\
             #[must_use]\n\
             pub const fn id(&self) -> TextId {{\n\
                 match self {{\n{param_id_arms}        }}\n\
             }}\n\n\
             /// Renders this parameterized entry in a single pass.\n\
             #[must_use]\n\
             pub fn render(&self) -> String {{\n\
                 match self {{\n{param_render_arms}        }}\n\
             }}\n\
         }}\n\n\
         /// Every catalog entry, in file order.\n\
         pub const CATALOG: &[TextEntry] = &[\n{table}];\n"
    );
    let out = out_dir.join("text_catalog.rs");
    std::fs::write(&out, generated).unwrap_or_else(|e| panic!("write {}: {e}", out.display()));
}
