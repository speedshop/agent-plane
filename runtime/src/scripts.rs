use anyhow::{Result, bail, ensure};
use std::path::{Component, Path};

pub const DEFAULT_SETUP_PATH: &str = ".agents/setup";
pub const DEFAULT_RESUME_PATH: &str = ".agents/resume";
pub const DEFAULT_SERVICES_PATH: &str = ".agents/services.yaml";
pub const DEFAULT_GIT_HOOKS_DIR: &str = "/etc/agent-plane/git-hooks";

/// Returns `true` when setup must run (either there is no warm snapshot commit,
/// no target commit was resolved, or the checked-out commit differs from the
/// snapshot's recorded commit). Returns `false` on an exact commit match.
pub fn should_rerun_setup(snapshot_commit: Option<&str>, target_commit: Option<&str>) -> bool {
    !matches!((snapshot_commit, target_commit), (Some(snap), Some(target)) if !snap.is_empty() && snap == target)
}

/// POSIX shell snippet executed inside the guest sandbox with cwd `/workspace/repo`,
/// positional `$1` set to the repo-relative hook path (e.g. `.agents/setup` or `.agents/resume`),
/// and the catalog fallback script body piped on stdin.
///
/// Repo-first simple override:
/// - If `$1` exists as a regular file in the repo, drains stdin and runs ONLY `$1`.
/// - Otherwise writes stdin to a temporary file under `/tmp` (never touching `/workspace/repo`),
///   executes it with cwd `/workspace/repo`, removes the temp file on exit, and runs `sync`.
pub fn guest_hook_with_catalog_fallback() -> &'static str {
    r#"if test -f "$1"; then
  cat >/dev/null
  "$1" </dev/null
else
  tmp=$(mktemp /tmp/ap-catalog-script.XXXXXX)
  trap 'rm -f "$tmp"' EXIT
  cat >"$tmp"
  chmod 0700 "$tmp"
  IFS= read -r first_line <"$tmp" || true
  case "$first_line" in
    '#!'*) "$tmp" </dev/null ;;
    *) /bin/sh "$tmp" </dev/null ;;
  esac
fi
sync"#
}

pub fn validate_relative_script_path(candidate: &str) -> Result<&str> {
    let trimmed = candidate.trim();
    ensure!(!trimmed.is_empty(), "script path must not be empty");
    ensure!(
        trimmed == candidate,
        "script path must not have leading or trailing whitespace"
    );
    ensure!(
        !candidate.contains('\0') && !candidate.contains('\n') && !candidate.contains('\r'),
        "script path contains control characters"
    );
    let rel = Path::new(candidate);
    ensure!(!rel.is_absolute(), "script path must be relative: {candidate}");
    for component in rel.components() {
        match component {
            Component::Normal(_) | Component::CurDir => (),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                bail!("script path escapes workspace: {candidate}");
            }
        }
    }
    Ok(candidate)
}

pub fn snapshot_setup_command(setup_override: Option<&str>) -> Result<String> {
    match setup_override {
        None => Ok(r#"if test -f .agents/setup; then .agents/setup </dev/null; fi; sync"#.to_owned()),
        Some(path) => {
            let valid = validate_relative_script_path(path)?;
            let quoted = shell_single_quote(valid);
            Ok(format!(
                "test -f {quoted} && test -x {quoted} && {quoted} </dev/null; sync"
            ))
        }
    }
}

pub fn workspace_services_bootstrap() -> &'static str {
    r#"if test -f "$1" && command -v supervisord >/dev/null 2>&1; then
  if test -f /tmp/ap-supervisord.conf; then
    supervisord -c /tmp/ap-supervisord.conf
  fi
fi"#
}

/// POSIX shell script that atomically replaces any local `url.*.insteadOf = https://github.com/`
/// entries in a workspace repository with the current ephemeral stand-in egress proxy URL.
///
/// Positional arguments:
///   $1: repository directory (e.g. `/workspace/repo`)
///   $2: new `auth_base` (e.g. `http://x-access-token:<token>@<ip>:<port>`), or empty to clear
pub fn git_egress_instead_of_bootstrap() -> &'static str {
    r#"set -eu
repo="$1"
auth_base="${2:-}"

if [ ! -d "$repo/.git" ] && ! git -C "$repo" rev-parse --git-dir >/dev/null 2>&1; then
  exit 0
fi

existing=$(git -C "$repo" config --local --get-regexp '^url\..*\.insteadof$' 2>/dev/null || true)
if [ -n "$existing" ]; then
  printf '%s\n' "$existing" | while IFS= read -r line; do
    key=${line%% *}
    val=${line#* }
    if [ "$val" = "https://github.com/" ]; then
      git -C "$repo" config --local --unset-all "$key" 2>/dev/null || true
      section=${key%.insteadof}
      case "$section" in
        url.http://x-access-token:*|url.https://x-access-token:*)
          git -C "$repo" config --local --remove-section "$section" 2>/dev/null || true
          ;;
      esac
    fi
  done
fi

if [ -n "$auth_base" ]; then
  git -C "$repo" config --local "url.${auth_base}/.insteadOf" "https://github.com/"
fi
"#
}

fn shell_single_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

/// POSIX shell script that configures Git author/committer identity and optional
/// `Co-authored-by:` `prepare-commit-msg` hook inside a sandbox guest.
///
/// Positional arguments:
///   $1: `--system` or path to a git config file
///   $2: hooks directory path (e.g. `/etc/agent-plane/git-hooks`)
///   $3: author name (or empty)
///   $4: author email (or empty)
///   $5: committer name (or empty)
///   $6: committer email (or empty)
///   $7: co-author name (or empty)
///   $8: co-author email (or empty)
pub fn git_identity_bootstrap() -> &'static str {
    r#"set -eu
cfg_target="$1"
hooks_dir="$2"
author_name="$3"
author_email="$4"
committer_name="$5"
committer_email="$6"
co_author_name="$7"
co_author_email="$8"

git_cfg() {
  if [ "$cfg_target" = "--system" ]; then
    git config --system "$@"
  else
    git config --file "$cfg_target" "$@"
  fi
}

if [ -n "$author_name" ] && [ -n "$author_email" ]; then
  if [ -n "$committer_name" ] && [ -n "$committer_email" ]; then
    git_cfg --unset-all user.name 2>/dev/null || true
    git_cfg --unset-all user.email 2>/dev/null || true
    git_cfg author.name "$author_name"
    git_cfg author.email "$author_email"
    git_cfg committer.name "$committer_name"
    git_cfg committer.email "$committer_email"
  else
    git_cfg --unset-all author.name 2>/dev/null || true
    git_cfg --unset-all author.email 2>/dev/null || true
    git_cfg --unset-all committer.name 2>/dev/null || true
    git_cfg --unset-all committer.email 2>/dev/null || true
    git_cfg user.name "$author_name"
    git_cfg user.email "$author_email"
  fi
fi

if [ -n "$co_author_name" ] && [ -n "$co_author_email" ]; then
  mkdir -p "$hooks_dir"
  cat > "$hooks_dir/prepare-commit-msg" <<'AP_HOOK'
#!/bin/sh
set -eu
msg_file="$1"
source="${2:-}"
sha="${3:-}"

git_dir=$(git rev-parse --git-dir 2>/dev/null || true)
if [ -n "$git_dir" ] && [ -x "$git_dir/hooks/prepare-commit-msg" ]; then
  "$git_dir/hooks/prepare-commit-msg" "$msg_file" "$source" "$sha"
fi

case "$source" in
  merge) exit 0 ;;
esac

co_name=$(git config --get agentplane.coAuthorName 2>/dev/null || true)
co_email=$(git config --get agentplane.coAuthorEmail 2>/dev/null || true)
if [ -z "$co_name" ] || [ -z "$co_email" ]; then
  exit 0
fi

if grep -i "^Co-authored-by:" "$msg_file" | grep -qiF "<${co_email}>"; then
  exit 0
fi

git interpret-trailers --in-place --trailer "Co-authored-by: ${co_name} <${co_email}>" "$msg_file"
AP_HOOK
  chmod 0755 "$hooks_dir/prepare-commit-msg"
  git_cfg agentplane.coAuthorName "$co_author_name"
  git_cfg agentplane.coAuthorEmail "$co_author_email"
  git_cfg core.hooksPath "$hooks_dir"
fi
"#
}
