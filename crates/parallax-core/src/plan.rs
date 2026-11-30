//! `plan`: generate everything and diff it against what is on disk.

use std::path::{Path, PathBuf};

use crate::generate::{Artifact, Bundle};
use crate::io::FileSystem;
use crate::model::Config;
use crate::Result;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    Unchanged,
    Created,
    /// A unified diff of old → new.
    Modified(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedArtifact {
    pub path: PathBuf,
    pub change: Change,
    pub secret: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub out_dir: PathBuf,
    pub items: Vec<PlannedArtifact>,
    pub warnings: Vec<String>,
}

impl Plan {
    pub fn has_changes(&self) -> bool {
        self.items.iter().any(|i| i.change != Change::Unchanged)
    }

    /// Human-readable summary with diffs. Secret files show only that they changed.
    pub fn render(&self) -> String {
        let mut s = String::new();
        for w in &self.warnings {
            s.push_str(&format!("warning: {w}\n"));
        }
        for item in &self.items {
            let path = self.out_dir.join(&item.path);
            match &item.change {
                Change::Unchanged => s.push_str(&format!("  unchanged {}\n", path.display())),
                Change::Created => s.push_str(&format!("+ create    {}\n", path.display())),
                Change::Modified(diff) => {
                    s.push_str(&format!("~ modify    {}\n", path.display()));
                    if item.secret {
                        s.push_str("    (contents redacted: file holds secrets)\n");
                    } else {
                        for line in diff.lines() {
                            s.push_str("    ");
                            s.push_str(line);
                            s.push('\n');
                        }
                    }
                }
            }
        }
        if !self.has_changes() {
            s.push_str("No changes.\n");
        }
        s
    }
}

pub fn unified_diff(old: &str, new: &str) -> String {
    similar::TextDiff::from_lines(old, new)
        .unified_diff()
        .context_radius(3)
        .header("current", "generated")
        .to_string()
}

/// Hide inline private and preshared keys in a unified TOML configuration diff,
/// covering both standalone `key = "..."` lines and inline-table entries.
pub fn redact_toml_diff(diff: &str) -> String {
    diff.lines()
        .map(|line| {
            let body = line.trim_start_matches(['+', '-', ' ']);
            if body.starts_with("private_key =") || body.starts_with("preshared_key =") {
                let key = body.split('=').next().unwrap_or_default().trim_end();
                format!("{}{key} = (redacted)\n", &line[..line.len() - body.len()])
            } else {
                let redacted = redact_inline_field(line, "private_key");
                let redacted = redact_inline_field(&redacted, "preshared_key");
                format!("{redacted}\n")
            }
        })
        .collect()
}

fn redact_inline_field(line: &str, field: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(pos) = rest.find(field) {
        let before = &rest[..pos];
        let boundary_ok = before
            .chars()
            .next_back()
            .is_none_or(|c| !c.is_ascii_alphanumeric() && c != '_');
        let after_field = &rest[pos + field.len()..];
        if !boundary_ok {
            out.push_str(&rest[..pos + field.len()]);
            rest = after_field;
            continue;
        }
        let ws = after_field.trim_start_matches([' ', '\t']);
        let Some(after_eq) = ws.strip_prefix('=') else {
            out.push_str(&rest[..pos + field.len()]);
            rest = after_field;
            continue;
        };
        let val_start = after_eq.trim_start_matches([' ', '\t']);
        if let Some(after_quote) = val_start.strip_prefix('"') {
            out.push_str(before);
            out.push_str(field);
            out.push_str(" = (redacted)");
            let mut escaped = false;
            let mut end = after_quote.len();
            for (idx, ch) in after_quote.char_indices() {
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    end = idx + 1;
                    break;
                }
            }
            rest = &after_quote[end..];
        } else {
            out.push_str(&rest[..pos + field.len()]);
            rest = after_field;
        }
    }
    out.push_str(rest);
    out
}

/// Unified diff between two serialized configurations, with inline keys redacted.
/// Returns an empty string when the canonical TOML output is identical.
pub fn diff_configs_redacted(current: &Config, candidate: &Config) -> Result<String> {
    let old = current.to_toml()?;
    let new = candidate.to_toml()?;
    if old == new {
        return Ok(String::new());
    }
    Ok(redact_toml_diff(&unified_diff(&old, &new)))
}

fn classify(fs: &dyn FileSystem, out_dir: &Path, a: &Artifact) -> Result<Change> {
    match fs.read(&out_dir.join(&a.path))? {
        None => Ok(Change::Created),
        Some(existing) if existing == a.contents => Ok(Change::Unchanged),
        Some(existing) => Ok(Change::Modified(unified_diff(&existing, &a.contents))),
    }
}

/// Compare a generated bundle with the files under `out_dir`.
pub fn plan(bundle: &Bundle, out_dir: &Path, fs: &dyn FileSystem) -> Result<Plan> {
    let mut items = Vec::new();
    for a in &bundle.artifacts {
        items.push(PlannedArtifact {
            path: a.path.clone(),
            change: classify(fs, out_dir, a)?,
            secret: a.secret,
        });
    }
    Ok(Plan {
        out_dir: out_dir.to_path_buf(),
        items,
        warnings: bundle.warnings.clone(),
    })
}

/// Write every artifact under `out_dir` (secret ones with mode 0600).
pub fn write_bundle(bundle: &Bundle, out_dir: &Path, fs: &dyn FileSystem) -> Result<()> {
    for a in &bundle.artifacts {
        fs.write(&out_dir.join(&a.path), &a.contents, a.secret)?;
    }
    Ok(())
}
