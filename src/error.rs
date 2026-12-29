//! Typed errors and non-fatal scan warnings. Everything user-visible goes
//! through one of these — nothing fails silently.

use std::fmt;

#[derive(Debug, thiserror::Error)]
pub enum ToolError {
    #[error("not a git repository: {0}")]
    NotARepository(String),
    #[error("git not found on PATH: {0}")]
    GitMissing(String),
    #[error("no dependency manifests found (looked for requirements*.txt, pyproject.toml, poetry.lock, uv.lock, pom.xml, *.gradle*, gradle.lockfile, Cargo.toml, Cargo.lock, go.mod, go.sum)")]
    NoManifests,
    #[error("git command failed: {0}")]
    GitCommand(String),
    #[error("git output malformed: {0}")]
    GitOutput(String),
    #[error("database error: {0}")]
    Relate(#[from] relate::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Other(String),
}

/// A non-fatal degradation discovered during a scan. Collected, printed to
/// stderr, surfaced in `/api/meta` and the UI — never dropped silently.
#[derive(Debug, Clone, serde::Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ScanWarning {
    UnparseableManifest {
        path: String,
        commit: String,
        reason: String,
    },
    FlatResolution {
        path: String,
        note: String,
    },
    ShallowClone,
    CapHit {
        what: String,
        limit: u64,
    },
    EmptyAuthor {
        commit: String,
    },
}

impl fmt::Display for ScanWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ScanWarning::UnparseableManifest {
                path,
                commit,
                reason,
            } => {
                write!(
                    f,
                    "unparseable manifest {} at {}: {reason}",
                    scrub(path),
                    scrub(commit)
                )
            }
            ScanWarning::FlatResolution { path, note } => {
                write!(f, "flat resolution for {}: {note}", scrub(path))
            }
            ScanWarning::ShallowClone => write!(
                f,
                "shallow clone: history may be truncated (run `git fetch --unshallow`)"
            ),
            ScanWarning::CapHit { what, limit } => {
                write!(f, "cap hit: {} limited to {limit}", scrub(what))
            }
            ScanWarning::EmptyAuthor { commit } => write!(
                f,
                "commit {} has no author email; synthesized an identity",
                scrub(commit)
            ),
        }
    }
}

pub type ToolResult<T> = Result<T, ToolError>;

/// Repo-controlled strings (manifest paths, ids) reach the terminal through
/// warnings and progress lines. Strip control characters (C0, DEL, C1) so a
/// hostile repo cannot inject escape sequences — output spoofing, cursor or
/// title rewriting, OSC link tricks (CWE-117). Visible text is untouched.
pub fn scrub(v: &str) -> String {
    v.chars().filter(|c| !c.is_control()).collect()
}

#[cfg(test)]
mod scrub_tests {
    use super::*;

    /// Regression (CWE-117): repo-controlled paths (a git tree entry may
    /// carry ESC/CSI/OSC bytes, and `git log -z` hands them through raw)
    /// must reach the terminal scrubbed — no control characters survive.
    #[test]
    fn warning_display_scrubs_control_bytes() {
        let warning = ScanWarning::CapHit {
            what: "manifest \u{1b}]0;pwned\u{7}/Cargo.toml over cap".into(),
            limit: 64,
        };
        let text = warning.to_string();
        assert!(!text.chars().any(|c| c.is_control()), "got {text:?}");
        assert!(text.contains("]0;pwned/Cargo.toml"), "text kept: {text:?}");

        let warning = ScanWarning::UnparseableManifest {
            path: "dir/\u{1b}[2J/pkg-lock.json".into(),
            commit: "abc123".into(),
            reason: "bad".into(),
        };
        let text = warning.to_string();
        assert!(!text.chars().any(|c| c.is_control()), "got {text:?}");

        let warning = ScanWarning::FlatResolution {
            path: "\u{1b}]8;;http://evil\u{7}uv.lock\u{1b}]8;;\u{7}".into(),
            note: "n".into(),
        };
        let text = warning.to_string();
        assert!(!text.chars().any(|c| c.is_control()), "got {text:?}");
        assert!(text.contains("uv.lock"), "filename kept: {text:?}");

        // scrub is public: the same helper guards other terminal sinks.
        assert_eq!(scrub("plain/Cargo.toml"), "plain/Cargo.toml");
        assert_eq!(scrub("a\u{0}b\u{7f}c\u{9f}"), "abc");
    }
}
