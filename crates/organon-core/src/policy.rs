//! Policy: what an agent may do without asking, what it must ask about, and what it must not
//! do, plus the effort budgets and the model routes. One JSON file a person can read.
//!
//! This is a guard rail for an agent that means well, not a sandbox: it reads the command an
//! agent is about to run and can be fooled by indirection (`bash -c`, scripts). The agent's own
//! permission system stays the security boundary.

use std::borrow::Cow;
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::budget::{Budget, Effort};
use crate::route::Route;

/// The policy shipped with organon.
pub const DEFAULT: &str = include_str!("../../../policy/default.json");

/// The territory policy: inside a person's own folders only their lines ask (see
/// [`Policy::territory`]). Written by `organon init --territory`; never the default.
pub const TERRITORY: &str = include_str!("../../../policy/territory.json");

/// The kinds of action a person approves before an agent may take them. A rule tagged with
/// one of these is part of the policy's floor: see [`Policy::with_floor`] and
/// [`Policy::approval_class`].
pub const APPROVAL_CLASSES: &[&str] = &[
    "push-main",
    "deploy",
    "send",
    "merge",
    "delete",
    "secrets",
    "paid",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Decision {
    Allow,
    Ask,
    Deny,
}

/// One rule. `command` matches shell commands, `path` matches files a tool would write,
/// `tool` matches the name of any other tool (an MCP tool such as `mcp__mail__send_message`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Rule {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    /// Matches files a tool would read (`Read`, `Grep`), as `path` does for writes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read: Option<String>,
    /// With `command`: the rule matches only a `git push` that rewrites or deletes one of
    /// these branches (a force flag, a `+` or empty source, `--delete`, `--mirror`,
    /// `--prune`). See [`rewrites_branch`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rewrites: Vec<String>,
    pub decision: Decision,
    pub reason: String,
    /// The approval class this rule guards (one of [`APPROVAL_CLASSES`]), if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class: Option<String>,
    /// [`glob`]s of words (or paths) that do not count as a match of a pattern word: a
    /// `.env.example` is not a secret.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unless: Vec<String>,
    /// With `command`: the rule counts only where the part runs in the territory, so it adds
    /// nothing elsewhere (a plain `rm`, which a territory lifts only inside its folders).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub owned_only: bool,
    /// With `command`: the rule matches only a part that sends data (see [`sends_data`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub sends: bool,
    /// With `command`: the rule matches only a part that names a repository that is not one
    /// of [`Policy::own_repos`] (see [`names_foreign`]), or a `gh` steered by `GH_REPO`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub foreign: bool,
    /// Variable names (ignoring case): the rule matches a command that sets one of them in any
    /// form (`NAME=x cmd`, `export NAME=x`, `env NAME=x`, `$env:NAME = x`, `setx NAME`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assigns: Vec<String>,
    /// With `command`: the pattern's words name files. A word is then also tried as the path
    /// it names from the folder the part runs in, with `.` and `..` resolved (`bin` in
    /// `~/.ergon` is `~/.ergon/bin`), and a word with a wildcard or braces (`.e*`,
    /// `{.env,x}`) as what it could expand to. A word that holds a space, the value of
    /// `--env-file`, and the target of a copy whose sources all match `unless` do not count.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub paths: bool,
    /// With `command`: programs ([`glob`]s) that name a file without showing what is in it
    /// (`test`, `ls`): the rule does not count for them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub quiet: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Policy {
    pub efforts: BTreeMap<Effort, Budget>,
    pub routes: BTreeMap<String, Route>,
    pub rules: Vec<Rule>,
    /// Commands still allowed once a task's budget is exhausted, so it can be wrapped up.
    #[serde(default)]
    pub after_budget: Vec<String>,
    /// Repositories where a person lifted one approval class (see [`Exception`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exceptions: Vec<Exception>,
    /// Names of variables a shell env file may set without making a `merge` exception ask:
    /// glob patterns of letters, digits and `_` with `*` (for example `VERCEL_PLUGIN_*`),
    /// matched ignoring case. Empty by default, so any assignment in such a file asks; blank
    /// lines and comments never do. Checked when the policy is read: see [`env_name_allowed`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub merge_env_names: Vec<String>,
    /// A person's own folders ([`glob`]s, forward slashes, ignoring case; a folder inside one
    /// counts too). There an `ask` rule is lifted unless its class is one of [`Policy::lines`],
    /// with the same certainty an [`Exception`] needs. Elsewhere nothing changes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub territory: Vec<String>,
    /// The approval classes that keep asking everywhere, territory included. No exception
    /// lifts them either: turning one off means removing it from this list.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lines: Vec<String>,
    /// Exceptions to a line that the person agreed one at a time (a channel or a target):
    /// an `ask` rule of that class does not count for a part of a command, or a tool, that the
    /// entry matches. Adding one is a change to the lines, so it is theirs to make.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub agreed: Vec<Agreed>,
    /// A file every ask and deny is appended to as one JSON line (`~/` is the user's home).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refusal_log: Option<String>,
    /// Folders for throwaway files ([`glob`]s, read like the territory): a delete inside one is
    /// lifted like a delete inside the territory, from a folder of the territory.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scratch: Vec<String>,
    /// The person's own GitHub repositories (`owner/name` [`glob`]s, ignoring case), for the
    /// rules marked `foreign`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub own_repos: Vec<String>,
    /// The person's home folder as an absolute path (`C:/Users/name`). Only this folder is
    /// read as `~`: another user's home, or the same name on another drive, is not. Without
    /// it any user's home folder is (the hook fills it in from the environment).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub home: Option<String>,
}

/// Name prefixes (lower case) of variables a shell env file may never set to lift a `merge`:
/// they steer `gh`, git, the dynamic loader, the shell itself or credentials. A second guard
/// behind the policy's allow-list; it is not claimed to be complete, the allow-list is the
/// control.
const BARRED_PREFIXES: &[&str] = &[
    "gh_", "git_", "xdg_", "ld_", "dyld_", "bash", "github_", "ssl_", "curl_", "node_",
];

/// Exact names (lower case) barred the same way: where programs are found, what the shell
/// evaluates or runs by itself, and the special variables that take arithmetic or have side
/// effects when assigned (`OPTIND=PATH=0` sets `PATH`).
const BARRED_NAMES: &[&str] = &[
    "path",
    "pathext",
    "home",
    "userprofile",
    "appdata",
    "localappdata",
    "env",
    "prompt_command",
    "shellopts",
    "ifs",
    "ps0",
    "ps1",
    "ps2",
    "ps3",
    "ps4",
    "cdpath",
    "execignore",
    "globignore",
    "fignore",
    "gconv_path",
    "optind",
    "optarg",
    "random",
    "srandom",
    "seconds",
    "lineno",
    "histcmd",
    "epochseconds",
    "epochrealtime",
    "funcname",
    "histfile",
    "histcontrol",
    "histsize",
    "histfilesize",
    "histtimeformat",
    "histignore",
    "mail",
    "mailpath",
    "mailcheck",
    "timeformat",
    "tmout",
    "inputrc",
    "shell",
    "comspec",
    "systemroot",
    "windir",
    "tmpdir",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "ftp_proxy",
    "no_proxy",
    "proxy",
];

/// Whether a variable name is one a shell env file may never set (see [`BARRED_PREFIXES`]),
/// ignoring case: also any name ending in `_proxy`.
#[must_use]
pub fn env_name_barred(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    BARRED_PREFIXES.iter().any(|p| n.starts_with(p))
        || BARRED_NAMES.contains(&n.as_str())
        || n.ends_with("_proxy")
}

/// Whether `merge_env_names` lets a file set the variable `name`: it matches one pattern
/// (ignoring case) and is not barred.
#[must_use]
pub fn env_name_allowed(patterns: &[String], name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    !env_name_barred(&n) && patterns.iter().any(|p| glob(&p.to_ascii_lowercase(), &n))
}

/// Why `pattern` is not a fit entry for `merge_env_names`, if it is not: it holds a character
/// other than a letter, a digit, `_` or `*`, it is empty or a bare `*`, or it could match a
/// barred name or a name starting with a barred prefix.
fn bad_env_pattern(pattern: &str) -> Option<&'static str> {
    if pattern.is_empty() || pattern.chars().all(|c| c == '*') {
        return Some("is empty or only `*`");
    }
    if !pattern
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '*')
    {
        return Some("has a character other than letters, digits, `_` and `*`");
    }
    let p = pattern.to_ascii_lowercase();
    let literal_start = p.split('*').next().unwrap_or_default();
    let starts_like_a_barred_prefix = BARRED_PREFIXES.iter().any(|b| {
        if p.contains('*') {
            literal_start.starts_with(b) || b.starts_with(literal_start)
        } else {
            p.starts_with(b)
        }
    });
    let matches_a_barred_name = if p.contains('*') {
        BARRED_NAMES.iter().any(|n| glob(&p, n))
    } else {
        env_name_barred(&p)
    };
    (starts_like_a_barred_prefix || matches_a_barred_name)
        .then_some("could match a variable a shell env file may never set")
}

/// A person's standing yes for one approval class in some repositories: an `ask` rule of
/// that class does not count for a command that works in a repository whose folder matches
/// `repo` (a [`glob`], compared with forward slashes and ignoring case). An exception never
/// lowers a `deny`, never applies when the folder is unknown, and does not change
/// [`Policy::approval_class`], so the fail-safe stays strict.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Exception {
    pub class: String,
    pub repo: String,
    pub reason: String,
}

/// One exception to a line, agreed by the person: `command` is a command pattern as in
/// [`Rule`], `tool` a tool name [`glob`]. Keep it narrow: it matches like a rule does.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Agreed {
    pub class: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    pub reason: String,
}

/// What an agent is about to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action<'a> {
    Command(&'a str),
    Write {
        path: &'a str,
    },
    /// A tool that reads a file into the agent's context (`Read`, `Grep`).
    Read {
        path: &'a str,
    },
    /// Any other tool, by name.
    Tool(&'a str),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub decision: Decision,
    pub reason: Option<String>,
    /// The approval class of the rule that decided, if it has one.
    pub class: Option<String>,
}

/// Finds the branch checked out in a folder: `None` for the folder the agent runs in, or the
/// folder a command moved to (`cd x && git push`, `git -C x push`). Pure code passes
/// [`no_branch`]; the CLI reads `.git/HEAD`.
pub type BranchOf<'a> = &'a dyn Fn(Option<&str>) -> Option<String>;

/// A [`BranchOf`] that knows no branch.
#[must_use]
pub fn no_branch(_: Option<&str>) -> Option<String> {
    None
}

/// Finds the root folder of the repository a command works in, with the same hint as
/// [`BranchOf`]. Used only to apply [`Exception`]s.
pub type RepoOf<'a> = &'a dyn Fn(Option<&str>) -> Option<String>;

/// A [`RepoOf`] that knows no repository: no exception applies.
#[must_use]
pub fn no_repo(_: Option<&str>) -> Option<String> {
    None
}

/// Finds the URL of the `origin` remote of the repository whose root folder is given (as
/// [`RepoOf`] returned it). Used only to accept a `--repo` flag on a plain merge that names
/// the folder's own repository.
pub type OriginOf<'a> = &'a dyn Fn(&str) -> Option<String>;

/// An [`OriginOf`] that reads no remote: a merge that names a repository by flag asks.
#[must_use]
pub fn no_origin(_: &str) -> Option<String> {
    None
}

/// Finds the remotes of the repository whose root folder is given (as [`RepoOf`] returned it):
/// each name with the URL it pushes to. `None` when they cannot be read. Used by the rules
/// marked `foreign`, to tell where a `git push <name>` goes.
pub type RemotesOf<'a> = &'a dyn Fn(&str) -> Option<Vec<(String, String)>>;

/// A [`RemotesOf`] that reads no remote: a push to a remote by name is then a push to a
/// repository that cannot be known.
#[must_use]
pub fn no_remotes(_: &str) -> Option<Vec<(String, String)>> {
    None
}

/// What a decision may look up beyond the text of the action. This crate reads no file and no
/// environment, so the caller does.
#[derive(Clone, Copy)]
pub struct Lookups<'a> {
    /// The folder the agent runs in, as an absolute path, if known: relative words of a
    /// command are read from it for the rules marked `paths`.
    pub cwd: Option<&'a str>,
    pub branch_of: BranchOf<'a>,
    pub repo_of: RepoOf<'a>,
    pub origin_of: OriginOf<'a>,
    pub remotes_of: RemotesOf<'a>,
}

/// The built-in `send` rules that ask because a merge names its repository by flag. A plain
/// merge whose flag names the folder's own `origin` is not what they guard against.
const REPO_FLAG_RULES: &[&str] = &[
    "gh pr merge *--repo*",
    "gh pr merge -R*",
    "gh pr merge -r*",
    "gh pr *--repo* merge",
    "gh pr -R* merge",
];

/// One GitHub name part: letters, digits, `. _ -`, not empty, not starting with `-`, not `.`
/// or `..`.
fn slug_part(p: &str) -> bool {
    !p.is_empty()
        && !p.starts_with('-')
        && p != "."
        && p != ".."
        && p.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
}

/// `owner/name` in lower case from the value of a `--repo` flag: `OWNER/REPO`, or
/// `github.com/OWNER/REPO` (another host asks). `None` for anything else.
fn flag_slug(v: &str) -> Option<String> {
    let v = v
        .split_once('/')
        .filter(|(h, _)| h.eq_ignore_ascii_case("github.com"))
        .map_or(v, |(_, rest)| rest);
    let (owner, name) = v.split_once('/')?;
    (slug_part(owner) && slug_part(name)).then(|| format!("{owner}/{name}").to_lowercase())
}

/// `owner/name` in lower case from the URL of a git remote on github.com: `https://`,
/// `http://`, `ssh://` or `git://` URLs (with or without `user@`), and the `git@github.com:o/r`
/// form, with or without `.git` or a trailing slash. `None` for another host or shape.
#[must_use]
pub fn github_slug(url: &str) -> Option<String> {
    let url = url.trim();
    // Only the part before the first `/` (or, in the `git@host:path` form, before the `:`) is
    // the authority that may hold `user@`; an `@` in the path is not one.
    let (authority, path) = match ["https://", "http://", "ssh://", "git://"]
        .iter()
        .find_map(|s| url.strip_prefix(s))
    {
        Some(rest) => rest.split_once('/')?,
        None => url.split_once(':').filter(|(a, _)| !a.contains('/'))?,
    };
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    if !host.eq_ignore_ascii_case("github.com") {
        return None;
    }
    let path = path.trim_matches('/');
    let path = path.strip_suffix(".git").unwrap_or(path);
    let (owner, name) = path.split_once('/')?;
    (slug_part(owner) && slug_part(name)).then(|| format!("{owner}/{name}").to_lowercase())
}

/// A plain merge as [`lone_merge`] reads it: where it runs and the repository it names by
/// flag, if any.
#[derive(Debug, Clone, Copy)]
struct Lone<'a> {
    /// `cd <dir> &&` before the merge, or `None` for the agent's folder.
    dir: Option<&'a str>,
    /// The value of `--repo`, `--repo=` or `-R`, already shaped like `OWNER/REPO`.
    repo: Option<&'a str>,
}

/// The class of the rule that guards `gh pr merge`. An exception for it lifts a command only
/// when the whole command is one of two fixed forms: see [`lone_merge`].
const MERGE_CLASS: &str = "merge";

/// The class of the rules that guard deletes. Where it is lifted, what is deleted must stay
/// inside the person's own folders: see [`Policy::deletes_inside`].
const DELETE_CLASS: &str = "delete";

/// `gh pr merge ...` naming no other repository and no `--admin`: the merge a territory lifts
/// even inside a longer command whose folders are certain.
fn plain_merge(seg: &[String]) -> bool {
    seg.len() >= 3
        && seg[..3] == ["gh", "pr", "merge"]
        && !seg[3..].iter().any(|w| {
            w.starts_with("--repo")
                || w.starts_with("-R")
                || w.starts_with("--admin")
                || w.contains("://")
                || w.to_lowercase().contains("github.com")
        })
}

/// Whether a `git push` part rewrites or deletes one of `branches` on the remote: a force
/// flag (`-f`, `--force*`, a short-flag group with `f`) or a `+refspec` pushing to it, a
/// delete (`--delete`, `-d`, a group with `d`, an empty source `:main`) of it, or `--mirror`
/// or `--prune`, which can rewrite or delete any branch. A bare push is read after
/// [`resolve_pushes`] added the current branch.
#[must_use]
pub fn rewrites_branch(seg: &[String], branches: &[String]) -> bool {
    let Some(at) = seg.iter().position(|w| w == "push") else {
        return false;
    };
    let words = &seg[at + 1..];
    let args = push_arguments(words);
    let group = |f: &str, c: char| {
        f.len() > 1
            && !f.starts_with("--")
            && f[1..].chars().all(|x| x.is_ascii_alphanumeric())
            && f[1..].contains(c)
    };
    let any_flag = |test: &dyn Fn(&str) -> bool| args.flags.iter().any(|f| test(f));
    if any_flag(&|f| f == "--mirror" || f == "--prune") {
        return true;
    }
    let force = any_flag(&|f| f.starts_with("--force") || group(f, 'f'));
    let delete = any_flag(&|f| f == "--delete" || group(f, 'd'));
    if force && any_flag(&|f| f == "--all" || f == "--branches") {
        return true;
    }
    args.positional.iter().any(|&k| {
        let w = words[k].as_str();
        let plus = w.starts_with('+');
        let w = w.trim_start_matches('+');
        let (src, dst) = match w.split_once(':') {
            Some((s, d)) => (Some(s), d),
            None => (None, w),
        };
        let dst = dst.strip_prefix("refs/heads/").unwrap_or(dst);
        // `:` alone pushes every matching branch; `refs/heads/*:refs/heads/*` every branch.
        if dst.is_empty() && src.is_some_and(str::is_empty) {
            return force || plus;
        }
        branches.iter().any(|b| glob(dst, b))
            && (force || plus || delete || src.is_some_and(str::is_empty))
    })
}

/// Why `--admin` on a merge is denied where a `merge` exception applies.
const MERGE_ADMIN_DENIED: &str =
    "--admin bypasses branch protection; never needed. Merge normally once CI is green.";

/// Why a merge that names another repository is denied where a `merge` exception applies.
const MERGE_ELSEWHERE_DENIED: &str =
    "Merge from that repo's own folder; outside Philip's own repos, tell him in the chat.";

/// What the process a command will run in inherited, read by the caller: this crate reads no
/// environment and no file.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Inherited {
    /// `GH_REPO` or `GH_HOST` is set in the environment, or a file the shell sources before
    /// each command is not provably harmless (it may set them, or anything else that points
    /// `gh` at another repository or host than its folder's).
    pub gh_target: bool,
    /// A file the shell sources before each command cannot be read, or is not provably
    /// harmless: not only blank lines, comments and plain `NAME=value` assignments.
    pub init_unsafe: bool,
}

/// The command in lower case, with the characters a shell or PowerShell removes (quotes,
/// backslash, backtick, caret) taken out, so `GH_RE""PO` and `GH_RE\PO` read as `gh_repo`.
fn squashed(text: &str) -> String {
    text.chars()
        .filter(|c| !matches!(c, '\'' | '"' | '\\' | '`' | '^'))
        .flat_map(char::to_lowercase)
        .collect()
}

/// Whether the command text names `GH_REPO` or `GH_HOST` anywhere (assignment, `export`,
/// `$env:`, `set`...), however it is quoted or cased (Windows variable names ignore case).
fn names_a_gh_target(cmd: &str, raw: &[Vec<String>]) -> bool {
    let named = |t: &str| t.contains("gh_repo") || t.contains("gh_host");
    named(&squashed(cmd)) || raw.iter().any(|ws| named(&squashed(&ws.join(" "))))
}

/// The two forms of command a `merge` exception reads, and the words of the merge: `None` when
/// the command is anything else. `Some((None, words))`: `gh pr merge ...` alone, in the agent's
/// folder. `Some((Some(dir), words))`: `cd <dir> && gh pr merge ...`, in `dir`.
///
/// This is an allow-list over the whole command, not a search for bad words:
/// - every character is a letter, a digit, a space or one of `- _ . / : = + @ ,`, and `&` only
///   as the `&&` between the two parts. So no `$`, quote, backslash, backtick, `%`, glob or
///   history character, redirection, subshell, `;`, `|`, `||`, lone `&` or newline: nothing a
///   shell expands, rewrites or chains;
/// - the first part, if there is a second, is `cd`, `Set-Location` or `sl` and one absolute
///   path with forward slashes (`C:/...` on Windows, `/...` elsewhere; letters, digits and
///   `. _ / - +` only, no `..` component);
/// - the merge starts `gh pr merge`.
fn merge_shape(cmd: &str) -> Option<(Option<&str>, Vec<&str>)> {
    if !cmd
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || " -_./:=+@,&".contains(c))
    {
        return None;
    }
    let parts: Vec<&str> = cmd.split("&&").collect();
    if parts.iter().any(|p| p.contains('&')) {
        return None;
    }
    fn words(p: &str) -> Vec<&str> {
        p.split(' ').filter(|w| !w.is_empty()).collect()
    }
    let (dir, merge) = match parts.as_slice() {
        [merge] => (None, words(merge)),
        [cd, merge] => match words(cd).as_slice() {
            [prog, path]
                if ["cd", "set-location", "sl"]
                    .iter()
                    .any(|p| prog.eq_ignore_ascii_case(p))
                    && is_plain_absolute_path(path) =>
            {
                (Some(*path), words(merge))
            }
            _ => return None,
        },
        _ => return None,
    };
    (merge.len() >= 3 && merge[..3] == ["gh", "pr", "merge"]).then_some((dir, merge))
}

/// Whether `cmd` is a merge a `merge` exception lifts, and where it runs: see [`merge_shape`]
/// and [`read_merge`]. `None`: anything else asks.
fn lone_merge(cmd: &str) -> Option<Lone<'_>> {
    let (dir, words) = merge_shape(cmd)?;
    match read_merge(&words) {
        MergeFlags::Plain(repo) => Some(Lone { dir, repo }),
        _ => None,
    }
}

/// One absolute path with forward slashes, made of letters, digits and `. _ / - +` with no `..`
/// component. On Windows it must start with a drive letter (`C:/a/b`): a `/a/b` or Git Bash
/// `/c/a/b` means one folder to Git Bash and another to PowerShell (`C:/c/a/b`), so it is not
/// accepted there. Elsewhere only `/a/b` is.
fn is_plain_absolute_path(p: &str) -> bool {
    let rest = match p.as_bytes() {
        [d, b':', b'/', ..] if cfg!(windows) && d.is_ascii_alphabetic() => &p[2..],
        [b'/', ..] if !cfg!(windows) => p,
        _ => return false,
    };
    rest.chars()
        .all(|c| c.is_ascii_alphanumeric() || "._/-+".contains(c))
        && !rest.split('/').any(|c| c == "..")
}

/// What the words of a `gh pr merge` say about where it merges and how.
#[derive(Debug, PartialEq, Eq)]
enum MergeFlags<'a> {
    /// Any flags but those below, and at most one `--repo <o/n>`, `--repo=<o/n>` or `-R <o/n>`
    /// ([`flag_slug`] shape): the repository the flag names, if any. Whether it is the folder's
    /// own repository is checked later.
    Plain(Option<&'a str>),
    /// `--admin`: it bypasses branch protection.
    Admin,
    /// A repository named in a way that is not read: a URL, a second `--repo`, a value that is
    /// not `OWNER/REPO`, or `-R` inside a bundle (`-sR`, `-RO/R`).
    Elsewhere,
}

/// Reads the words of a `gh pr merge` (see [`merge_shape`]) for the flags that decide where it
/// merges. The other flags (`--squash`, `--auto`, `--body`, `--delete-branch`,
/// `--match-head-commit`...) change how it merges, not where, and do not matter.
fn read_merge<'a>(w: &[&'a str]) -> MergeFlags<'a> {
    let mut repo: Option<&str> = None;
    let mut elsewhere = false;
    let mut i = 3;
    while i < w.len() {
        let a = w[i];
        if a.starts_with("--admin") {
            return MergeFlags::Admin;
        }
        if a.contains("://") {
            elsewhere = true;
        } else if a == "--repo" || a == "-R" {
            i += 1;
            match w.get(i).copied().filter(|v| flag_slug(v).is_some()) {
                Some(v) if repo.replace(v).is_none() => {}
                _ => elsewhere = true,
            }
        } else if let Some(v) = a.strip_prefix("--repo=") {
            if flag_slug(v).is_some() && repo.replace(v).is_none() {
            } else {
                elsewhere = true;
            }
        } else if a.starts_with('-') && !a.starts_with("--") && a[1..].contains('R') {
            elsewhere = true;
        }
        i += 1;
    }
    if elsewhere {
        MergeFlags::Elsewhere
    } else {
        MergeFlags::Plain(repo)
    }
}

/// Whether a simple command runs `gh` (also through `npx`).
fn runs_gh(seg: &[String]) -> bool {
    seg.first().is_some_and(|p| p == "gh")
        || unwrap_runner(seg).is_some_and(|s| s.first().is_some_and(|p| p == "gh"))
}

impl Policy {
    /// # Errors
    /// When the JSON does not describe a policy, or `merge_env_names` has a pattern that is
    /// empty, a bare `*`, uses a character other than letters, digits, `_` and `*`, or could
    /// match a variable a shell env file may never set (`LD_*`, `*_*`, `G*`, `PATH`...).
    pub fn from_json(s: &str) -> Result<Self, serde_json::Error> {
        use serde::de::Error;
        let p: Self = serde_json::from_str(s)?;
        if !p.territory.is_empty() && p.lines.is_empty() {
            return Err(serde_json::Error::custom(
                "territory: a territory needs its lines (the classes that still ask there)",
            ));
        }
        for n in &p.merge_env_names {
            if let Some(why) = bad_env_pattern(n) {
                return Err(serde_json::Error::custom(format!(
                    "merge_env_names: \"{n}\" {why}"
                )));
            }
        }
        Ok(p)
    }

    /// The policy shipped with organon.
    ///
    /// # Panics
    /// Never: the default policy is part of the binary and parsed by the tests.
    #[must_use]
    pub fn builtin() -> Self {
        Self::from_json(DEFAULT).expect("the built-in policy parses")
    }

    /// This policy plus every approval-class rule of `floor` it does not already have.
    /// The rules are combined, strictest wins, so a policy file can add to the floor but can
    /// neither drop nor weaken it: an old or edited `policy.json` still asks before a push to
    /// `main`. The floor's wrap-up commands (`after_budget`) are added the same way, so an
    /// older policy file still lets a task whose budget is spent open its pull request and
    /// close itself.
    #[must_use]
    pub fn with_floor(mut self, floor: &Policy) -> Self {
        for r in floor.rules.iter().filter(|r| r.class.is_some()) {
            if !self.rules.contains(r) {
                self.rules.push(r.clone());
            }
        }
        for c in &floor.after_budget {
            if !self.after_budget.contains(c) {
                self.after_budget.push(c.clone());
            }
        }
        self
    }

    /// The strictest decision any rule makes about any part of the action. No rule: allow.
    #[must_use]
    pub fn decide(&self, action: Action<'_>) -> Verdict {
        self.decide_in(action, &no_branch)
    }

    /// [`Policy::decide`], knowing which branch a bare `git push` would push.
    #[must_use]
    pub fn decide_in(&self, action: Action<'_>, branch_of: BranchOf<'_>) -> Verdict {
        self.decide_at(action, branch_of, &no_repo)
    }

    /// [`Policy::decide_in`], also knowing which repository each part of a command works in,
    /// so the policy's [`Exception`]s can apply. It assumes the process inherited nothing that
    /// steers `gh`; a caller that reads the environment uses [`Policy::decide_with_env`].
    #[must_use]
    pub fn decide_at(
        &self,
        action: Action<'_>,
        branch_of: BranchOf<'_>,
        repo_of: RepoOf<'_>,
    ) -> Verdict {
        self.decide_with_env(action, branch_of, repo_of, Inherited::default())
    }

    /// [`Policy::decide_at`] told what the process the command will run in inherited
    /// (`env`). This crate reads no environment and no file, so the caller does.
    /// `GH_REPO` and `GH_HOST` point `gh` at another repository or host than its folder's:
    /// while either is set (`env.gh_target`), or the command names either, no [`Exception`]
    /// lifts a `gh` command. An exception for the `merge` class lifts only a command that is
    /// nothing but a plain merge ([`lone_merge`]), and only while `env` is clean.
    #[must_use]
    pub fn decide_with_env(
        &self,
        action: Action<'_>,
        branch_of: BranchOf<'_>,
        repo_of: RepoOf<'_>,
        env: Inherited,
    ) -> Verdict {
        self.decide_with_origin(action, branch_of, repo_of, &no_origin, env)
    }

    /// [`Policy::decide_with_env`] that can also read the `origin` remote of the folder's
    /// repository (`origin_of`), so a plain merge that names that same repository by flag
    /// (`--repo OWNER/REPO`, `--repo=OWNER/REPO`, `-R OWNER/REPO`) is lifted by a `merge`
    /// exception like one without the flag. Another repository, an unreadable remote or no
    /// `origin` keeps asking.
    #[must_use]
    pub fn decide_with_origin(
        &self,
        action: Action<'_>,
        branch_of: BranchOf<'_>,
        repo_of: RepoOf<'_>,
        origin_of: OriginOf<'_>,
        env: Inherited,
    ) -> Verdict {
        let look = Lookups {
            cwd: None,
            branch_of,
            repo_of,
            origin_of,
            remotes_of: &no_remotes,
        };
        self.decide_where(action, &look, env)
    }

    /// [`Policy::decide_with_origin`] with everything a caller can look up ([`Lookups`]): also
    /// the agent's folder, so the rules marked `paths` read a relative word as the file it
    /// names, and the remotes of a repository, so a `git push <name>` is judged by where that
    /// remote leads.
    #[must_use]
    pub fn decide_where(&self, action: Action<'_>, look: &Lookups<'_>, env: Inherited) -> Verdict {
        // Over the cap only the first reading is made (see `matching`), and the answer is at
        // least an ask: what it cannot check, it does not allow.
        let mut best = if matches!(action, Action::Command(c) if c.len() > MAX_COMMAND_BYTES) {
            Verdict {
                decision: Decision::Ask,
                reason: Some("The command is too long for organon to check fully.".into()),
                class: None,
            }
        } else {
            Verdict {
                decision: Decision::Allow,
                reason: None,
                class: None,
            }
        };
        if let Action::Command(cmd) = action {
            let denied = self
                .merge_denial(cmd, look.repo_of, look.origin_of, env)
                .or_else(|| {
                    self.admin_merge(cmd, look.repo_of, env)
                        .then_some(MERGE_ADMIN_DENIED)
                });
            if let Some(reason) = denied {
                best = Verdict {
                    decision: Decision::Deny,
                    reason: Some(reason.into()),
                    class: Some(MERGE_CLASS.into()),
                };
            }
        }
        for (r, bash) in self.matching(action, look, env) {
            // Text that only cmd or PowerShell reads as a command (a bash quote that they do
            // not know) may be a commit message: a deny there is an ask.
            let decision = if r.decision == Decision::Deny && !bash {
                Decision::Ask
            } else {
                r.decision
            };
            if decision > best.decision {
                best = Verdict {
                    decision,
                    reason: Some(r.reason.clone()),
                    class: r.class.clone(),
                };
            }
        }
        best
    }

    /// The approval class of an action and the rule that puts it there, if any rule with a
    /// class matches. Used when the hook cannot decide normally: those actions are denied
    /// rather than let through unchecked.
    #[must_use]
    pub fn approval_class(&self, action: Action<'_>, branch_of: BranchOf<'_>) -> Option<&Rule> {
        let look = Lookups {
            cwd: None,
            branch_of,
            repo_of: &no_repo,
            origin_of: &no_origin,
            remotes_of: &no_remotes,
        };
        self.matching(action, &look, Inherited::default())
            .into_iter()
            .map(|(r, _)| r)
            .find(|r| r.class.is_some())
    }

    fn matching(
        &self,
        action: Action<'_>,
        look: &Lookups<'_>,
        env: Inherited,
    ) -> Vec<(&Rule, bool)> {
        let (branch_of, repo_of, origin_of) = (look.branch_of, look.repo_of, look.origin_of);
        let home = self.home_key();
        let home = home.as_deref();
        // Each rule with whether a bash reading of the command matched it.
        let mut out: Vec<(&Rule, bool)> = Vec::new();
        match action {
            Action::Command(cmd) => {
                // Every reading of the command is judged and a rule that matches under any of
                // them counts. An exception lifts a rule only when every reading is certain of
                // the folders and they all find the same programs in the same folders.
                // Over the cap, only the first reading is made: it is cheap, and it still finds
                // what the policy found before the other readings existed. No exception
                // lifts anything there.
                let oversize = cmd.len() > MAX_COMMAND_BYTES;
                let (parsed, raw) = if oversize {
                    let first = vec![Parsed {
                        segs: split(cmd, OLD),
                        bash: true,
                        other: false,
                        bang: true,
                        wild: Vec::new(),
                    }];
                    (first, Vec::new())
                } else {
                    parse_with_raw(cmd)
                };
                // Computed once per command, and only when an exception could apply: `GH_REPO`
                // or `GH_HOST` set in the environment or named anywhere in the command, and
                // the one form of command a `merge` exception may lift. Over the cap neither
                // exists: nothing is lifted there.
                let exceptions = self.lifts_any() && !oversize;
                let gh_target = env.gh_target || (exceptions && names_a_gh_target(cmd, &raw));
                let lone = if exceptions { lone_merge(cmd) } else { None };
                // A command that moves the home folder (`export HOME=...`) changes what `~` and
                // every path under it mean: nothing is lifted there.
                let home_names = ["HOME".to_owned(), "USERPROFILE".to_owned()];
                let home_set = raw.iter().any(|ws| assigns_any(ws, &home_names));
                let reads: Vec<Reading> = parsed
                    .into_iter()
                    .map(|p| {
                        let mut segs = p.segs;
                        let moves = folder_moves(cmd, &segs);
                        let dirs = segment_dirs(&segs);
                        let written = segs.clone();
                        resolve_pushes(&mut segs, branch_of);
                        // In the spelling of [`norm_seg_at`], also without a leading `<`.
                        let wild = p
                            .wild
                            .iter()
                            .flat_map(|w| [w.as_str(), w.trim_start_matches('<')])
                            .flat_map(|w| [true, false].map(|l| norm_text_at(w, l, home)))
                            .collect();
                        Reading {
                            segs,
                            written,
                            wild,
                            certain: !p.bang && !home_set && moves == Folders::Certain,
                            chained: !p.bang && !home_set && moves != Folders::Unknown,
                            dirs,
                            bash: p.bash,
                            other: p.other,
                        }
                    })
                    .collect();
                let same = reads.windows(2).all(|w| w[0].shape() == w[1].shape());
                let agree = same && reads.iter().all(|r| r.certain);
                // Not certain only because a `cd` is chained with `;`, `|` or `||`: each later
                // part then runs in one of a few folders that can be read (see `part_folders`).
                let chained = same && !agree && reads.iter().all(|r| r.chained);
                // Rules and words are compared in one spelling: see [`norm_seg`].
                let patterns: Vec<Option<String>> = self
                    .rules
                    .iter()
                    .map(|r| r.command.as_deref().map(|c| norm_pattern(c, home)))
                    .collect();
                let steered = env.gh_target || names_a_gh_target(cmd, &raw);
                let job_dir = !sets_job_dir(cmd);
                // Looked up at most once per command: the agent's own folder, and the remotes
                // of each repository a push is judged by.
                let own_folder: std::cell::OnceCell<Option<String>> = std::cell::OnceCell::new();
                let own_folder = || own_folder.get_or_init(|| repo_of(None)).as_deref();
                let remotes = RemoteCache::default();
                // A command that sets one of the guarded variables, in any reading.
                for r in self.rules.iter().filter(|r| !r.assigns.is_empty()) {
                    if raw.iter().any(|ws| assigns_any(ws, &r.assigns)) {
                        out.push((r, true));
                    }
                }
                for read in &reads {
                    for (k, (seg, dir)) in read.segs.iter().zip(&read.dirs).enumerate() {
                        // Some(None): looked up, no repository; looked up at most once per part.
                        let mut repo: Option<Option<String>> = None;
                        let nseg = norm_seg_at(seg, home);
                        // The folders the part may run in: the one the `cd`s lead to when that
                        // is certain, else every one a `cd` that worked or failed leaves it in.
                        let folders: Option<Vec<Option<String>>> = if agree {
                            Some(vec![dir.clone()])
                        } else if oversize {
                            None
                        } else {
                            part_folders(&read.segs, k)
                        };
                        // The words as the paths they name from each of those folders, for the
                        // rules marked `paths`.
                        let mut hints: Vec<Option<&str>> = match &folders {
                            Some(fs) => fs.iter().map(Option::as_deref).collect(),
                            None => vec![None],
                        };
                        if !hints.contains(&dir.as_deref()) {
                            hints.push(dir.as_deref());
                        }
                        // Over the cap the words are only matched as written: reading
                        // them as paths costs time, and such a command asks anyway.
                        let named: Vec<Vec<String>> = hints
                            .iter()
                            .filter(|_| !oversize)
                            .map(|h| {
                                let base = look.cwd.map(|cwd| lexical_folder(cwd, *h, home));
                                resolved_seg(&nseg, base.as_deref())
                            })
                            .collect();
                        // A word the shell may expand stays one when read as a path.
                        let mut wild = read.wild.clone();
                        for s in &named {
                            for (w, path) in nseg.iter().zip(s) {
                                if read.wild.contains(w) {
                                    wild.insert(path.clone());
                                }
                            }
                        }
                        for (r, pattern) in self.rules.iter().zip(&patterns) {
                            let Some(p) = pattern.as_deref() else {
                                continue;
                            };
                            let hit = if r.paths && !oversize {
                                names_file(p, &nseg, r, &wild)
                                    || named.iter().any(|s| names_file(p, s, r, &wild))
                            } else {
                                matches_with(p, &nseg, &r.unless)
                            };
                            if !hit
                                || !(r.rewrites.is_empty() || rewrites_branch(&nseg, &r.rewrites))
                                || (r.sends && !sends_data(&nseg))
                                || (r.foreign
                                    && !(names_foreign(&nseg, &self.own_repos)
                                        || (steered && runs_gh(&nseg))
                                        || self.pushes_elsewhere(
                                            &read.written[k],
                                            &read.written,
                                            folders.as_deref(),
                                            look,
                                            &remotes,
                                        )))
                                || self.agreed_command(r, &nseg, home)
                            {
                                continue;
                            }
                            if r.owned_only {
                                // Skipped only where both the agent's folder and the part's
                                // are known to be outside the territory.
                                let outside = |f: Option<&str>| {
                                    f.is_some_and(|f| !self.in_territory(f, false))
                                };
                                let part = if agree { dir.as_deref() } else { None };
                                if outside(own_folder())
                                    && (part.is_none() || outside(repo_of(part).as_deref()))
                                {
                                    continue;
                                }
                            }
                            if let Some(seen) = out.iter_mut().find(|(o, _)| *o == r) {
                                seen.1 |= read.bash;
                                continue;
                            }
                            if !agree
                                && same
                                && !home_set
                                && r.decision == Decision::Ask
                                && !self.territory.is_empty()
                            {
                                if let Some(class) = r.class.as_deref() {
                                    let bash_only = read.bash && !read.other;
                                    // Every folder the part may run in is theirs, and a delete
                                    // stays inside from each of them.
                                    let everywhere = chained
                                        && class != MERGE_CLASS
                                        && !(gh_target && runs_gh(seg))
                                        && folders.as_ref().is_some_and(|fs| {
                                            fs.iter().all(|f| {
                                                // A folder the command itself makes is not
                                                // there yet: it is read as written.
                                                let here =
                                                    repo_of(f.as_deref()).or_else(|| f.clone());
                                                here.is_some_and(|h| {
                                                    self.owned(class, &h)
                                                        && (class != DELETE_CLASS
                                                            || self.deletes_inside(
                                                                &nseg,
                                                                Some(&h),
                                                                bash_only,
                                                                job_dir,
                                                                false,
                                                            ))
                                                })
                                            })
                                        });
                                    // Whatever the folder: a delete of absolute paths that are
                                    // all inside, run from one of their folders.
                                    let absolute = class == DELETE_CLASS
                                        && own_folder().is_some_and(|h| self.owned(class, h))
                                        && self
                                            .deletes_inside(&nseg, None, bash_only, job_dir, true);
                                    if everywhere || absolute {
                                        continue;
                                    }
                                }
                            }
                            if agree && r.decision == Decision::Ask && self.lifts_any() {
                                if let Some(mut class) = r.class.as_deref() {
                                    // A rule that asks because the merge names its repository
                                    // by flag is lifted like the merge rule, when the flag names
                                    // the folder's own repository (checked below).
                                    let by_flag = lone.is_some_and(|l| l.repo.is_some())
                                        && class == "send"
                                        && r.command
                                            .as_deref()
                                            .is_some_and(|c| REPO_FLAG_RULES.contains(&c));
                                    if by_flag {
                                        class = MERGE_CLASS;
                                    }
                                    // Where to look for the repository, if an exception may
                                    // apply: a merge only as `lone_merge` reads it and with a
                                    // clean environment, any other class where the part runs
                                    // unless `GH_REPO` or `GH_HOST` steers a `gh` command.
                                    // In a territory a merge may also be part of a longer
                                    // certain chain, if it names no other repository and
                                    // nothing steers `gh` (lifted by the territory only).
                                    let chained = class == MERGE_CLASS
                                        && lone.is_none()
                                        && !self.territory.is_empty()
                                        && !gh_target
                                        && !env.init_unsafe
                                        && plain_merge(seg);
                                    let hint: Option<Option<&str>> = if chained {
                                        Some(dir.as_deref())
                                    } else if class == MERGE_CLASS {
                                        lone.filter(|_| !env.gh_target && !env.init_unsafe)
                                            .map(|l| l.dir)
                                    } else if !(gh_target && runs_gh(seg)) {
                                        Some(dir.as_deref())
                                    } else {
                                        None
                                    };
                                    let Some(hint) = hint else {
                                        out.push((r, read.bash));
                                        continue;
                                    };
                                    let here = repo.get_or_insert_with(|| repo_of(hint));
                                    // A repository named by flag must be the folder's own.
                                    let named_ok = || {
                                        let Some(flag) = lone.and_then(|l| l.repo) else {
                                            return true;
                                        };
                                        here.as_deref()
                                            .and_then(origin_of)
                                            .and_then(|u| github_slug(&u))
                                            .is_some_and(|o| Some(o) == flag_slug(flag))
                                    };
                                    let lifted = if chained {
                                        here.as_deref().is_some_and(|f| self.owned(class, f))
                                    } else {
                                        here.as_deref().is_some_and(|f| self.excepted(class, f))
                                            && (class != MERGE_CLASS || named_ok())
                                    };
                                    // A delete is lifted only while what it deletes stays
                                    // inside the person's own folders.
                                    if lifted
                                        && (class != DELETE_CLASS
                                            || self.deletes_inside(
                                                &nseg,
                                                here.as_deref(),
                                                read.bash && !read.other,
                                                job_dir,
                                                false,
                                            ))
                                    {
                                        continue;
                                    }
                                }
                            }
                            out.push((r, read.bash));
                        }
                    }
                }
            }
            Action::Write { path } => {
                let path = norm_path_at(path, home);
                out.extend(
                    self.rules
                        .iter()
                        .filter(|r| {
                            r.path
                                .as_deref()
                                .is_some_and(|p| path_matches(p, &path, &r.unless, home))
                        })
                        .map(|r| (r, true)),
                );
            }
            Action::Read { path } => {
                let path = norm_path_at(path, home);
                out.extend(
                    self.rules
                        .iter()
                        .filter(|r| {
                            r.read
                                .as_deref()
                                .is_some_and(|p| path_matches(p, &path, &r.unless, home))
                        })
                        .map(|r| (r, true)),
                );
            }
            Action::Tool(name) => {
                let name = name.to_lowercase();
                out.extend(
                    self.rules
                        .iter()
                        .filter(|r| {
                            r.tool
                                .as_deref()
                                .is_some_and(|p| pat(&p.to_lowercase(), &name))
                        })
                        .filter(|r| !self.agreed_tool(r, &name))
                        .map(|r| (r, true)),
                );
            }
        }
        out
    }

    /// Why a merge is denied (not asked) in a folder with a `merge` exception, if it is:
    /// `--admin` bypasses branch protection, and a repository named by flag or URL other than
    /// the folder's own `origin` is a merge somewhere else. Only the command forms of
    /// [`merge_shape`], under the cap and with a clean environment: anything else, and every
    /// folder without the exception, keeps what the rules say.
    fn merge_denial(
        &self,
        cmd: &str,
        repo_of: RepoOf<'_>,
        origin_of: OriginOf<'_>,
        env: Inherited,
    ) -> Option<&'static str> {
        if !self.lifts_any() || cmd.len() > MAX_COMMAND_BYTES || env.gh_target || env.init_unsafe {
            return None;
        }
        let (dir, words) = merge_shape(cmd)?;
        let reason = match read_merge(&words) {
            MergeFlags::Admin => MERGE_ADMIN_DENIED,
            MergeFlags::Elsewhere => MERGE_ELSEWHERE_DENIED,
            MergeFlags::Plain(None) => return None,
            MergeFlags::Plain(Some(flag)) => {
                let folder = repo_of(dir)?;
                let own = origin_of(&folder).and_then(|u| github_slug(&u));
                if own.is_some() && own == flag_slug(flag) {
                    return None;
                }
                MERGE_ELSEWHERE_DENIED
            }
        };
        let folder = repo_of(dir)?;
        self.excepted(MERGE_CLASS, &folder).then_some(reason)
    }

    /// Whether a person lifted `class` for the repository in `folder`: an exception for it,
    /// or the folder is in the territory. Never for one of the [`Policy::lines`].
    fn excepted(&self, class: &str, folder: &str) -> bool {
        if self.lines.iter().any(|l| l == class) {
            return false;
        }
        let lower = folder.replace('\\', "/").to_lowercase();
        self.owned(class, folder)
            || self.exceptions.iter().any(|e| {
                e.class == class && glob(&e.repo.replace('\\', "/").to_lowercase(), &lower)
            })
    }

    /// Whether a bash reading of `cmd` has a `gh pr merge` with `--admin`, behind any prefix
    /// or inside any chain ([`merge_denial`](Self::merge_denial) reads only the two plain
    /// forms), in a folder where a merge is lifted: the agent's own, or the one the part
    /// moved to. Denied there like the plain form; elsewhere the rules keep asking.
    fn admin_merge(&self, cmd: &str, repo_of: RepoOf<'_>, env: Inherited) -> bool {
        if !self.lifts_any() || cmd.len() > MAX_COMMAND_BYTES || env.gh_target || env.init_unsafe {
            return false;
        }
        parse_all(cmd).iter().filter(|p| p.bash).any(|p| {
            let dirs = segment_dirs(&p.segs);
            p.segs.iter().zip(&dirs).any(|(seg, dir)| {
                seg.len() > 3
                    && seg[..3] == ["gh", "pr", "merge"]
                    && seg[3..].iter().any(|w| w.starts_with("--admin"))
                    && [None, dir.as_deref()]
                        .iter()
                        .any(|h| repo_of(*h).is_some_and(|f| self.excepted(MERGE_CLASS, &f)))
            })
        })
    }

    /// [`Policy::home`] in the spelling paths are compared in: `/`, lower case, a drive
    /// letter (`/c/Users/x` is `c:/users/x`), no trailing `/`.
    fn home_key(&self) -> Option<String> {
        let h = self.home.as_deref()?.replace('\\', "/").to_lowercase();
        let h = match h.as_bytes() {
            [b'/', d, b'/', ..] if d.is_ascii_alphabetic() => {
                format!("{}:{}", *d as char, &h[2..])
            }
            _ => h,
        };
        let h = h.trim_end_matches('/');
        (!h.is_empty()).then(|| h.to_owned())
    }

    /// Whether a `git push` part (as written, not normalised: a remote's name keeps its case)
    /// pushes to a remote that is not one of [`Policy::own_repos`], or to one whose URL cannot
    /// be known. A remote given as a URL is judged by [`names_foreign`], a local path is not
    /// a send. A name is looked up, first among the remotes the command itself sets
    /// (`git remote add`, `git remote set-url`; a `git config` of a remote or a URL rewrite
    /// is not followed and asks), then among the remotes of the repository in every folder
    /// the part may run in (`folders`; `None`: they cannot be read). A bare `git push` goes
    /// to a remote the text does not name: every remote must then be the person's own.
    fn pushes_elsewhere(
        &self,
        seg: &[String],
        segs: &[Vec<String>],
        folders: Option<&[Option<String>]>,
        look: &Lookups<'_>,
        cache: &RemoteCache,
    ) -> bool {
        let Some(words) = git_words(seg).filter(|w| w.first().is_some_and(|s| s == "push")) else {
            return false;
        };
        let words = &words[1..];
        let args = push_arguments(words);
        if args.flags.iter().any(|f| f.starts_with("--repo")) {
            return true;
        }
        let name = match args.positional.first().map(|&k| words[k].as_str()) {
            Some(r)
                if r.contains("://")
                    || r.contains(['/', '\\'])
                    || r.starts_with(['.', '~'])
                    || r.split_once(':').is_some_and(|(a, _)| a.contains('@')) =>
            {
                return false;
            }
            other => other,
        };
        let foreign = |url: &str| {
            github_slug(url)
                .is_none_or(|s| !self.own_repos.iter().any(|o| glob(&o.to_lowercase(), &s)))
        };
        // What the command itself does to the remotes.
        let mut set_here = false;
        for other in segs {
            let Some(w) = git_words(other) else {
                continue;
            };
            match w.first().map(String::as_str) {
                Some("config")
                    if w.iter().any(|x| {
                        let x = x.to_lowercase();
                        x.starts_with("remote.") || x.starts_with("url.") || x.contains("insteadof")
                    }) =>
                {
                    return true;
                }
                Some("remote") => {
                    let rest: Vec<&String> =
                        w[1..].iter().filter(|x| !x.starts_with('-')).collect();
                    if let [verb, remote, url, ..] = rest.as_slice() {
                        let sets = matches!(verb.as_str(), "add" | "set-url");
                        if sets && name.is_none_or(|n| n == remote.as_str()) {
                            if foreign(url) {
                                return true;
                            }
                            set_here = true;
                        }
                    } else if rest.first().is_some_and(|v| *v == "rename") {
                        return true;
                    }
                }
                _ => {}
            }
        }
        if set_here && name.is_some() {
            return false;
        }
        let Some(folders) = folders else {
            return true;
        };
        folders.iter().any(|f| {
            let Some(root) = (look.repo_of)(f.as_deref()) else {
                return true;
            };
            let Some(remotes) = cache.get(&root, look.remotes_of) else {
                return true;
            };
            match name {
                Some(n) => remotes
                    .iter()
                    .find(|(r, _)| r == n)
                    .is_none_or(|(_, url)| foreign(url)),
                None => remotes.iter().any(|(_, url)| foreign(url)),
            }
        })
    }

    /// Whether an agreed exception lifts `r` (an `ask` with a class) for this part of a command.
    fn agreed_command(&self, r: &Rule, seg: &[String], home: Option<&str>) -> bool {
        r.decision == Decision::Ask
            && self.agreed.iter().any(|a| {
                r.class.as_deref() == Some(a.class.as_str())
                    && a.command
                        .as_deref()
                        .is_some_and(|p| matches(&norm_pattern(p, home), seg))
            })
    }

    /// Whether an agreed exception lifts `r` (an `ask` with a class) for the tool `name`.
    fn agreed_tool(&self, r: &Rule, name: &str) -> bool {
        r.decision == Decision::Ask
            && self.agreed.iter().any(|a| {
                r.class.as_deref() == Some(a.class.as_str())
                    && a.tool
                        .as_deref()
                        .is_some_and(|p| pat(&p.to_lowercase(), name))
            })
    }

    /// Whether anything can lift an `ask` here: an exception or a territory.
    fn lifts_any(&self) -> bool {
        !self.exceptions.is_empty() || !self.territory.is_empty()
    }

    /// Whether `folder` is in the territory and `class` is not one of the lines.
    fn owned(&self, class: &str, folder: &str) -> bool {
        !self.lines.iter().any(|l| l == class) && self.in_territory(folder, false)
    }

    /// Whether `path` is one of the territory's folders or inside one; with `strictly`, only
    /// inside one (the folder itself does not count). Both are read in one spelling
    /// ([`norm_path`]): `\` or `/`, any case, `~`, `$HOME` or `C:/Users/<name>`.
    #[must_use]
    pub fn in_territory(&self, path: &str, strictly: bool) -> bool {
        within(&self.territory, path, strictly, self.home_key().as_deref())
    }

    /// Whether every file a delete command names stays inside the person's own folders: a
    /// plain relative path (no `..`, variable or `.git`, not the folder itself) inside the
    /// folder it runs in (`here`, already known to be theirs), or an absolute path strictly
    /// inside the territory or a [`Policy::scratch`] folder, with no glob. `seg` is
    /// normalised ([`norm_seg`]). `bash_only`: only a bash reading gives these words, so a
    /// PowerShell or cmd program in them would not run (and its `\` paths were eaten by
    /// bash's escapes): the other readings judge it. `job_dir`: `$CLAUDE_JOB_DIR` is the one
    /// the session inherited (the command does not set it). Other commands of the class
    /// (`git ...`) delete inside their repository. With `absolute_only` the folder is not
    /// known (`here` is not read): only a delete program whose targets are all absolute paths
    /// inside counts. A program run through a package runner (`npx rimraf x`) is read as the
    /// program; a target with braces (`{a,../b}`) is never inside.
    fn deletes_inside(
        &self,
        seg: &[String],
        here: Option<&str>,
        bash_only: bool,
        job_dir: bool,
        absolute_only: bool,
    ) -> bool {
        let unwrapped = unwrap_runner(seg).filter(|s| s.first().is_some_and(|p| p == "rimraf"));
        let seg = unwrapped.as_deref().unwrap_or(seg);
        let Some(prog) = seg.first() else {
            return !absolute_only;
        };
        if prog == "cmd" && seg.get(1).is_some_and(|w| w == "/c" || w == "/k") {
            return bash_only
                || self.deletes_inside(&seg[2..], here, false, job_dir, absolute_only);
        }
        let cmd_flags = matches!(prog.as_str(), "rmdir" | "rd" | "del" | "erase");
        let find = prog == "find";
        if !cmd_flags
            && !find
            && !matches!(
                prog.as_str(),
                "rm" | "unlink" | "remove-item" | "ri" | "rimraf"
            )
        {
            return !absolute_only;
        }
        // `rmdir /s /q C:\x` is cmd's: bash would have eaten its `\`, the cmd reading has it.
        let cmd_style = cmd_flags && seg[1..].iter().any(|w| w.len() == 2 && w.starts_with('/'));
        if bash_only
            && (cmd_style || matches!(prog.as_str(), "remove-item" | "ri" | "rd" | "del" | "erase"))
        {
            return true;
        }
        if here.is_none() && !absolute_only {
            return false;
        }
        let targets: Vec<&String> = if find {
            // `find <paths> <expression>`: the paths come before the first expression word.
            seg[1..]
                .iter()
                .take_while(|w| !w.starts_with(['-', '(', '!']))
                .collect()
        } else {
            seg[1..]
                .iter()
                .filter(|w| {
                    !w.starts_with('-') && !(cmd_flags && w.starts_with('/') && w.len() == 2)
                })
                .collect()
        };
        // A delete that names nothing is fed its files (`... | Remove-Item`, `xargs rm`).
        !targets.is_empty()
            && targets.iter().all(|t| {
                let t = t.as_str();
                let (t, scratch_var) = match t.strip_prefix("$claude_job_dir/tmp/") {
                    Some(rest) if job_dir => (rest, true),
                    _ => (t, false),
                };
                let glob_chars = t.contains(['*', '?', '[']);
                if t.contains(['$', '%', '`', '{'])
                    || (t.contains('~') && !t.starts_with("~/"))
                    || t.split('/').any(|part| {
                        part == ".."
                        // Bash's `*` skips dot files; PowerShell's `-Force` does not.
                        || ((part.starts_with('.') || is_powershell(prog)) && glob(part, ".git"))
                        || (glob_chars && part.starts_with('.') && part.contains(['?', '[']))
                    })
                {
                    return false;
                }
                if scratch_var {
                    return !glob_chars && !t.is_empty();
                }
                let b = t.as_bytes();
                let absolute =
                    t.starts_with('/') || t.starts_with('~') || (b.len() >= 2 && b[1] == b':');
                if !absolute {
                    // Not the folder itself (`.`, `./`), except as where `find` looks.
                    return !absolute_only
                        && (find || !t.split('/').all(|part| part.is_empty() || part == "."));
                }
                !glob_chars
                    && (self.in_territory(t, true)
                        || within(&self.scratch, t, true, self.home_key().as_deref()))
            })
    }

    /// Whether every part of `cmd` is something allowed after the budget ran out. A wrap-up
    /// entry must be the command's leading words exactly (`gh pr create` is `gh`, `pr`,
    /// `create` in that order at the start), never words found later among its arguments.
    #[must_use]
    pub fn allowed_after_budget(&self, cmd: &str) -> bool {
        // Allowed only if every reading of the command agrees.
        if cmd.len() > MAX_COMMAND_BYTES {
            return false;
        }
        readings(cmd).iter().all(|segs| {
            !segs.is_empty()
                && segs
                    .iter()
                    .all(|s| self.after_budget.iter().any(|p| leads_with(p, s)))
        })
    }

    /// The budget for an effort.
    #[must_use]
    pub fn budget(&self, effort: Effort) -> Option<Budget> {
        self.efforts.get(&effort).copied()
    }
}

/// The longest command the policy reads. A longer one is not parsed: it asks. The hook has
/// ten seconds, and the readings and the rules are matched part by part.
pub const MAX_COMMAND_BYTES: usize = 64 * 1024;

/// One reading of a command: its parts, and where each works (see [`readings`]).
struct Reading {
    segs: Vec<Vec<String>>,
    /// The parts before [`resolve_pushes`] added a branch to a bare `git push`.
    written: Vec<Vec<String>>,
    /// The words the shell may expand into file names ([`Split::wild`]), normalised.
    wild: std::collections::HashSet<String>,
    certain: bool,
    /// Whether the folders are certain, or uncertain only because a `cd` is chained with
    /// something other than `&&` ([`Folders::Chained`]).
    chained: bool,
    dirs: Vec<Option<String>>,
    /// Whether a bash reading gives these parts.
    bash: bool,
    /// Whether a PowerShell or cmd reading gives them too.
    other: bool,
}

impl Reading {
    /// The programs and folders of the parts, which readings must agree on.
    fn shape(&self) -> Vec<(&str, Option<&str>)> {
        self.segs
            .iter()
            .zip(&self.dirs)
            .map(|(s, d)| (s[0].as_str(), d.as_deref()))
            .collect()
    }
}

/// How a shell treats a lone `&`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Amp {
    /// It stays inside the command (how the splitter first worked).
    Keep,
    /// It ends a command, unless it is part of a redirection: after `>` or `<` (`2>&1`,
    /// `>&2`, `<&0`), and, when `amp_gt`, before `>` (`&>f`, `&>>f`).
    Split { amp_gt: bool },
}

/// What a backslash-like escape does inside double quotes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum DqEscape {
    /// Nothing: a `\` is a literal character and a `"` ends the string (how the splitter
    /// first worked).
    None,
    /// Bash: `\` before `"`, `\`, `$` or a backtick.
    Bash,
    /// PowerShell: the backtick escapes any character.
    PowerShell,
}

/// The quoting and separator rules of one reading of a command. [`readings`] judges a
/// command under several of them because the same text splits differently in bash,
/// PowerShell and cmd.
#[derive(Clone, Copy)]
struct Syntax {
    /// The escape outside quotes: `\` in bash, a backtick in PowerShell, `^` in cmd.
    escape: Option<char>,
    dq_escape: DqEscape,
    /// Whether `'...'` quotes (it does not in cmd).
    single_quotes: bool,
    /// PowerShell also reads the typographic quotes as quotes.
    smart_quotes: bool,
    /// Bash `$'...'`, which has backslash escapes.
    ansi_c: bool,
    /// Bash `${...}`, inside which a `&` is text.
    braces: bool,
    /// PowerShell script blocks: a `{` that starts a word and the `}` that closes it end a
    /// command, so `try {vercel --prod} catch {}` is read as the commands inside.
    blocks: bool,
    amp: Amp,
    /// Whether this is a reading of bash (as opposed to PowerShell or cmd).
    bash: bool,
}

/// Bash as the splitter first read it: `\` escapes, a `"` always ends a double-quoted
/// string, and a lone `&` stays in the command. Keeping this reading means no command is
/// ever judged more leniently than it was before the others were added.
const OLD: Syntax = Syntax {
    escape: Some('\\'),
    dq_escape: DqEscape::None,
    single_quotes: true,
    smart_quotes: false,
    ansi_c: false,
    braces: false,
    blocks: false,
    amp: Amp::Keep,
    bash: true,
};
/// Bash with a lone `&` as a separator.
const BASH: Syntax = Syntax {
    braces: true,
    amp: Amp::Split { amp_gt: true },
    ..OLD
};
/// Bash with the quoting that [`BASH`] leaves out: `\"` in double quotes and `$'...'`.
const BASH_QUOTING: Syntax = Syntax {
    dq_escape: DqEscape::Bash,
    ansi_c: true,
    ..BASH
};
/// PowerShell: the backtick is the escape and `\` is a plain character. `&>` is not a
/// redirection there, so every `&` that is not `2>&1`-like ends a command.
const POWERSHELL: Syntax = Syntax {
    escape: Some('`'),
    dq_escape: DqEscape::PowerShell,
    single_quotes: true,
    smart_quotes: true,
    ansi_c: false,
    braces: false,
    blocks: true,
    amp: Amp::Split { amp_gt: false },
    bash: false,
};
/// cmd: `^` is the escape, `'` is not a quote, and `&` always separates (`&>f` included).
const CMD: Syntax = Syntax {
    escape: Some('^'),
    dq_escape: DqEscape::None,
    single_quotes: false,
    smart_quotes: false,
    ansi_c: false,
    braces: false,
    blocks: false,
    amp: Amp::Split { amp_gt: false },
    bash: false,
};

impl Syntax {
    fn is_single(&self, c: char) -> bool {
        (c == '\'' && self.single_quotes)
            || (self.smart_quotes && matches!(c, '\u{2018}' | '\u{2019}' | '\u{201a}' | '\u{201b}'))
    }

    fn is_double(&self, c: char) -> bool {
        c == '"' || (self.smart_quotes && matches!(c, '\u{201c}' | '\u{201d}' | '\u{201e}'))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Quote {
    Single,
    Double,
    /// Bash `$'...'`.
    AnsiC,
}

/// Split a shell command into simple commands (at `&&`, `||`, `;`, `|`, a lone `&`, newlines
/// and parentheses, outside quotes) and each into words, reading it as bash does. A lone `&`
/// ends a command; the redirections `2>&1`, `>&2`, `<&0`, `&>f` and `&>>f` do not, and
/// neither does a `&` inside `${...}`. A leading call operator (`& "C:/x/tool.exe"`) leaves an
/// empty part, which is dropped. Leading `VAR=value` words and redirections (`>f`, `2>&1`,
/// `<f`) are dropped and the program is reduced to its file name (`/usr/bin/git`, `git.exe`
/// → `git`).
///
/// The hook does not rely on this reading alone: see [`readings`].
#[must_use]
pub fn segments(cmd: &str) -> Vec<Vec<String>> {
    split(&without_heredoc_bodies(cmd), BASH)
}

/// The command split under every reading that a shell could give it: bash as the splitter
/// first read it, bash with a lone `&` as a separator, bash with `\"` and `$'...'`
/// understood, PowerShell and cmd. Identical results are listed once. A policy decision
/// takes the strictest over all of them, so a command a shell reads differently from the
/// others cannot hide a part from the policy.
#[must_use]
pub fn readings(cmd: &str) -> Vec<Vec<Vec<String>>> {
    parse_all(cmd).into_iter().map(|p| p.segs).collect()
}

/// One distinct reading of a command, and what is known about how it was read.
struct Parsed {
    segs: Vec<Vec<String>>,
    /// Whether a bash reading gives these parts (and not only PowerShell or cmd).
    bash: bool,
    /// Whether a PowerShell or cmd reading gives them.
    other: bool,
    /// Whether a part started with `!`, which inverts its status: a failed `cd` then lets
    /// the next part run in the folder before it.
    bang: bool,
    /// The words with a wildcard outside quotes (see [`Split::wild`]).
    wild: Vec<String>,
}

fn parse_all(cmd: &str) -> Vec<Parsed> {
    parse_with_raw(cmd).0
}

/// [`parse_all`], also giving the unquoted words of every part under every reading (see
/// [`Split::raw`]), which the check for `GH_REPO` and `GH_HOST` reads.
fn parse_with_raw(cmd: &str) -> (Vec<Parsed>, Vec<Vec<String>>) {
    let mut out: Vec<Parsed> = Vec::new();
    let mut raw: Vec<Vec<String>> = Vec::new();
    // The body of a quoted heredoc is data, not commands: every reading leaves it out.
    let text = without_heredoc_bodies(cmd);
    for syntax in [OLD, BASH, BASH_QUOTING, POWERSHELL, CMD] {
        let s = split_full(&text, syntax);
        raw.extend(s.raw);
        match out.iter_mut().find(|p| p.segs == s.segs) {
            Some(p) => {
                p.bash |= syntax.bash;
                p.other |= !syntax.bash;
                p.bang |= s.bang;
                p.wild.extend(s.wild);
            }
            None => out.push(Parsed {
                segs: s.segs,
                bash: syntax.bash,
                other: !syntax.bash,
                bang: s.bang,
                wild: s.wild,
            }),
        }
    }
    (out, raw)
}

/// The most heredocs one command may have for their bodies to be left out.
const MAX_HEREDOCS: usize = 32;

/// `cmd` without the bodies of its quoted heredocs (`<<'EOF'`, `<<"EOF"`, `<<\EOF`, `<<-'EOF'`,
/// `<<E"O"F`), up to and including their terminator line.
///
/// A shell never runs that text: it goes to the command's standard input as it stands, so a
/// line in it that looks like `git branch -D foo` is data. The body of an unquoted heredoc
/// (`<<EOF`) is expanded, so a `$(...)` or backtick in it does run: those bodies are left
/// as they are and read as commands, as before.
///
/// Only a body that feeds a command that reads data (`cat`, `tee`, `git`, `gh`, `sed`, `grep`...)
/// and is not piped on (`cat <<'EOF' | bash`) is left out: `bash <<'EOF'` runs its body.
///
/// The text is judged by a small scanner of bash's quoting, and it leaves the command as it
/// is (so the body stays read as commands) whenever it cannot be sure: no terminator line
/// for a heredoc, quoted or not, a `((`, a `$'...'`, an odd `${...}`, a `#` it cannot place,
/// an unfinished quote, a heredoc whose line ends inside a nested `$(...)` or quote, or more
/// than [`MAX_HEREDOCS`] of them. The commands before and after the heredoc, on its line and
/// after its terminator, are read as before.
///
/// PowerShell and cmd have no heredoc (PowerShell refuses `<<` before running anything, and
/// cmd runs one line of a command), so for them these bodies are not commands either.
fn without_heredoc_bodies(cmd: &str) -> Cow<'_, str> {
    if !cmd.contains("<<") {
        return Cow::Borrowed(cmd);
    }
    match heredoc_body_ranges(cmd) {
        Some(ranges) if !ranges.is_empty() => {
            let mut out = String::with_capacity(cmd.len());
            let mut at = 0;
            for (from, to) in ranges {
                out.push_str(&cmd[at..from]);
                at = to;
            }
            out.push_str(&cmd[at..]);
            Cow::Owned(out)
        }
        _ => Cow::Borrowed(cmd),
    }
}

/// One heredoc operator waiting for the end of its line.
struct PendingHeredoc {
    delimiter: Vec<u8>,
    /// `<<-`: leading tabs are dropped before a line is compared with the delimiter.
    strip_tabs: bool,
    /// Whether any part of the delimiter was quoted: the body is then not expanded.
    quoted: bool,
    /// How deep in quotes and `$(...)` the operator was (the number of open scopes).
    level: usize,
    /// Whether the body may be left out: it is quoted and the command it feeds only reads
    /// data (see [`feeds_only_data`]).
    drop: bool,
}

/// Programs whose standard input is data, never commands. A heredoc that feeds anything else
/// (`bash`, `sh`, `python`, `ssh`, `xargs`, `eval`...) has a body that may be run, so it stays
/// read as commands.
const DATA_READERS: &[&str] = &[
    "cat", "tee", "git", "gh", "grep", "head", "tail", "wc", "jq", "tr", "cut",
];

/// The text of the simple command that ends at `at`: from the last separator before it.
/// Where the logical line that holds `at` starts: after the last newline that is not
/// continued with a `\`.
fn line_start(b: &[u8], at: usize) -> usize {
    let mut end = at;
    loop {
        let Some(k) = b[..end].iter().rposition(|&x| x == b'\n') else {
            return 0;
        };
        if k > 0 && b[k - 1] == b'\\' {
            end = k - 1;
        } else {
            return k + 1;
        }
    }
}

fn command_before(b: &[u8], at: usize) -> String {
    let line = line_start(b, at);
    let mut start = line;
    // The quotes and `$(...)` open at `i`: a separator inside a quote does not end a command.
    let mut stack = vec![b'c'];
    let mut i = line;
    while i < at {
        let c = b[i];
        match stack.last().copied().unwrap_or(b'c') {
            b'\'' => {
                if c == b'\'' {
                    stack.pop();
                }
            }
            b'"' => match c {
                b'\\' => i += 1,
                b'"' => {
                    stack.pop();
                }
                b'$' if b.get(i + 1) == Some(&b'(') => {
                    stack.push(b'$');
                    i += 1;
                    start = i + 1;
                }
                _ => {}
            },
            mode => match c {
                b'\\' => i += 1,
                b'\'' | b'"' => stack.push(c),
                b'$' if b.get(i + 1) == Some(&b'(') => {
                    stack.push(b'$');
                    i += 1;
                    start = i + 1;
                }
                b')' if mode == b'$' => {
                    stack.pop();
                    start = i + 1;
                }
                b';' | b'&' | b'|' | b'(' | b'`' | b')' => start = i + 1,
                _ => {}
            },
        }
        i += 1;
    }
    String::from_utf8_lossy(&b[start.min(at)..at]).into_owned()
}

/// The first word of a simple command that is not a `NAME=value` assignment.
fn command_word(prefix: &str) -> Option<&str> {
    prefix
        .split_ascii_whitespace()
        .find(|w| !(w.contains('=') && !w.starts_with('=')))
}

/// Whether the simple command `prefix` is one of [`DATA_READERS`]. A `git` or `gh` that is
/// given a configuration (`-c alias.x=!sh`) or has a `!` in it may run what it reads, so it is
/// not.
fn reads_data(prefix: &str) -> bool {
    let Some(word) = command_word(prefix) else {
        return false;
    };
    let name = word.rsplit('/').next().unwrap_or(word).to_ascii_lowercase();
    let name = name.strip_suffix(".exe").unwrap_or(&name);
    DATA_READERS.contains(&name)
        && !prefix.contains('!')
        && !prefix.split_ascii_whitespace().any(|w| {
            w == "-c" || w.starts_with("--config") || (w.starts_with("-c") && w.contains('='))
        })
}

/// Whether the heredoc operator at `b[at]` feeds a command that only reads data: the first
/// word of its simple command (after `NAME=value` assignments) is in [`DATA_READERS`], nothing
/// on the rest of its line (from `rest`, a line continued with `\` included) pipes the input
/// on (`cat <<'EOF' | sh`), and when it is inside `$(...)` (opened at `opens`) what the
/// substitution is given to is a data reader too or only an assignment: `eval "$(cat <<'EOF'`
/// runs the body.
fn feeds_only_data(b: &[u8], at: usize, rest: usize, opens: &[usize]) -> bool {
    let mut line_end = rest;
    while let Some(k) = b[line_end..].iter().position(|&x| x == b'\n') {
        line_end += k;
        if b[line_end - 1] != b'\\' {
            break;
        }
        line_end += 1;
    }
    let line_end = line_end.min(b.len());
    if b[rest..line_end].contains(&b'|') {
        return false;
    }
    // A process substitution on the line (`bash <(cat <<'EOF'`, `cat <<'EOF' > >(bash)`) hands
    // the body to whatever reads the substitution: it may be run.
    if b[line_start(b, at)..line_end]
        .windows(2)
        .any(|w| w == b"<(" || w == b">(")
    {
        return false;
    }
    // What follows the operator on its line is read with the command: `git <<'EOF' -c alias.x=!sh`.
    let whole = format!(
        "{} {}",
        command_before(b, at),
        String::from_utf8_lossy(&b[rest..line_end])
    );
    // A heredoc inside `$(...)` that is only assigned (`x=$(cat <<'EOF'`) may be run later
    // through the variable, so no `$` may follow it.
    let assigned = opens
        .iter()
        .any(|&open| command_word(&command_before(b, open)).is_none());
    if assigned && b[rest..].contains(&b'$') {
        return false;
    }
    reads_data(&whole)
        && opens.iter().all(|&open| {
            let outer = command_before(b, open);
            command_word(&outer).is_none() || reads_data(&outer)
        })
}

/// What the scanner is inside.
enum Scope {
    /// Commands: the top level, or a `$(...)`. `parens` has one entry per `(` opened inside it
    /// (`true` for a process substitution); `sub` says whether a `)` with none open ends it.
    Commands {
        parens: Vec<bool>,
        sub: bool,
        open: usize,
    },
    /// A double-quoted string.
    Quoted,
}

/// The byte ranges `[from, to)` of the quoted heredoc bodies of `cmd` (each from the start of
/// its first line to the end of its terminator line, newline included), or `None` when the
/// text is not one the scanner is sure of (see [`without_heredoc_bodies`]).
fn heredoc_body_ranges(cmd: &str) -> Option<Vec<(usize, usize)>> {
    let b = cmd.as_bytes();
    let n = b.len();
    let at = |k: usize| b.get(k).copied();
    let mut scopes = vec![Scope::Commands {
        parens: Vec::new(),
        sub: false,
        open: 0,
    }];
    let mut pending: Vec<PendingHeredoc> = Vec::new();
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    let mut seen = 0_usize;
    let mut i = 0;
    while i < n {
        let c = b[i];
        let depth = scopes.len();
        match scopes.last_mut()? {
            Scope::Quoted => match c {
                b'\\' => i += 2,
                b'"' => {
                    scopes.pop();
                    i += 1;
                }
                b'$' if at(i + 1) == Some(b'(') => {
                    if at(i + 2) == Some(b'(') {
                        return None;
                    }
                    scopes.push(Scope::Commands {
                        parens: Vec::new(),
                        sub: true,
                        open: i,
                    });
                    i += 2;
                }
                b'$' if at(i + 1) == Some(b'{') => i = skip_braces(b, i)?,
                b'`' => i = skip_backticks(b, i)?,
                _ => i += 1,
            },
            Scope::Commands { parens, sub, .. } => match c {
                b'\\' => i += 2,
                b'\'' => i = i + 2 + b[i + 1..].iter().position(|&x| x == b'\'')?,
                b'"' => {
                    scopes.push(Scope::Quoted);
                    i += 1;
                }
                b'`' => i = skip_backticks(b, i)?,
                b'$' => match at(i + 1) {
                    Some(b'\'') => return None,
                    Some(b'(') => {
                        if at(i + 2) == Some(b'(') {
                            return None;
                        }
                        scopes.push(Scope::Commands {
                            parens: Vec::new(),
                            sub: true,
                            open: i,
                        });
                        i += 2;
                    }
                    Some(b'{') => i = skip_braces(b, i)?,
                    Some(b'$') => i += 2,
                    _ => i += 1,
                },
                b'(' => {
                    if at(i + 1) == Some(b'(') {
                        return None;
                    }
                    // A `(` right after `<` or `>` opens a process substitution.
                    parens.push(i > 0 && matches!(b[i - 1], b'<' | b'>'));
                    i += 1;
                }
                b')' => {
                    if parens.pop().is_none() && *sub {
                        // A heredoc must not outlive the `$(...)` it was opened in.
                        if pending.iter().any(|h| h.level == depth) {
                            return None;
                        }
                        scopes.pop();
                    }
                    i += 1;
                }
                b'#' => {
                    let prev = if i == 0 { b'\n' } else { b[i - 1] };
                    match prev {
                        b'<' | b'>' => return None,
                        b' ' | b'\t' if i >= 2 && b[i - 2] == b'\\' => return None,
                        b' ' | b'\t' | b'\n' | b';' | b'&' | b'|' | b'(' | b')' => {
                            // A comment: to the end of the line.
                            i += b[i..].iter().position(|&x| x == b'\n').unwrap_or(n - i);
                        }
                        _ => i += 1,
                    }
                }
                b'\n' if !pending.is_empty() => {
                    if pending.iter().any(|h| h.level != depth) {
                        return None;
                    }
                    let mut pos = i + 1;
                    for h in pending.drain(..) {
                        let start = pos;
                        loop {
                            if pos >= n {
                                return None; // no terminator: not a heredoc we can read
                            }
                            let end = b[pos..]
                                .iter()
                                .position(|&x| x == b'\n')
                                .map_or(n, |k| pos + k);
                            let mut line = &b[pos..end];
                            if h.strip_tabs {
                                while let [b'\t', rest @ ..] = line {
                                    line = rest;
                                }
                            }
                            pos = (end + 1).min(n);
                            // In an unquoted body bash joins a line ending in `\` with the
                            // next one before it looks for the terminator: not read here.
                            if !h.quoted && line.ends_with(b"\\") {
                                return None;
                            }
                            if line == h.delimiter.as_slice() {
                                break;
                            }
                        }
                        if h.drop {
                            ranges.push((start, pos));
                        }
                    }
                    i = pos;
                }
                b'<' if at(i + 1) == Some(b'<') => {
                    if at(i + 2) == Some(b'<') {
                        i += 3; // `<<<`, a here-string
                        continue;
                    }
                    seen += 1;
                    if seen > MAX_HEREDOCS {
                        return None;
                    }
                    let (mut heredoc, next) = heredoc_operator(b, i + 2, depth)?;
                    heredoc.drop = heredoc.quoted && {
                        let opens: Vec<usize> = scopes
                            .iter()
                            .filter_map(|s| match s {
                                Scope::Commands {
                                    sub: true, open, ..
                                } => Some(*open),
                                _ => None,
                            })
                            .collect();
                        // Inside a subshell or a process substitution (`(cat <<'EOF'`,
                        // `bash <(`, on this line or an earlier one) the body goes to whatever
                        // reads the group.
                        let groups = scopes.iter().flat_map(|s| match s {
                            Scope::Commands { parens, .. } => parens.as_slice(),
                            Scope::Quoted => &[],
                        });
                        let procsub = groups.clone().any(|&p| p);
                        // A plain subshell may be piped on after its `)`: any `|` later on
                        // keeps the body read as commands.
                        // A `{ ` group is treated the same way, wherever it was opened.
                        let braced = (0..i).any(|k| {
                            b[k] == b'{'
                                && matches!(b.get(k + 1), Some(b' ' | b'\t' | b'\n'))
                                && (k == 0 || b[k - 1] != b'$')
                        });
                        let piped = (braced || groups.count() > 0) && b[next..].contains(&b'|');
                        !procsub && !piped && feeds_only_data(b, i, next, &opens)
                    };
                    pending.push(heredoc);
                    i = next;
                }
                _ => i += 1,
            },
        }
    }
    Some(ranges)
}

/// The heredoc whose delimiter starts at `from` (after `<<`), and where the scan goes on.
fn heredoc_operator(b: &[u8], from: usize, level: usize) -> Option<(PendingHeredoc, usize)> {
    let mut j = from;
    let strip_tabs = b.get(j) == Some(&b'-');
    if strip_tabs {
        j += 1;
    }
    while matches!(b.get(j), Some(b' ' | b'\t')) {
        j += 1;
    }
    let mut delimiter = Vec::new();
    let mut quoted = false;
    while let Some(&c) = b.get(j) {
        match c {
            b' ' | b'\t' | b'\n' | b'\r' | b';' | b'&' | b'|' | b'<' | b'>' | b'(' | b')' => break,
            b'\'' | b'"' => {
                let close = j + 1 + b[j + 1..].iter().position(|&x| x == c)?;
                let inner = &b[j + 1..close];
                if c == b'"' && inner.iter().any(|x| matches!(x, b'\\' | b'$' | b'`')) {
                    return None;
                }
                quoted = true;
                delimiter.extend_from_slice(inner);
                j = close + 1;
            }
            b'\\' => {
                let next = *b.get(j + 1).filter(|&&x| x != b'\n')?;
                quoted = true;
                delimiter.push(next);
                j += 2;
            }
            b'$' | b'`' => return None,
            _ => {
                delimiter.push(c);
                j += 1;
            }
        }
    }
    if delimiter.is_empty() {
        return None;
    }
    Some((
        PendingHeredoc {
            delimiter,
            strip_tabs,
            quoted,
            level,
            drop: false,
        },
        j,
    ))
}

/// After the `${` at `b[i]`: the index after its `}`; `None` for anything but plain text in it.
fn skip_braces(b: &[u8], i: usize) -> Option<usize> {
    let close = i + 2 + b[i + 2..].iter().position(|&x| x == b'}')?;
    let plain = !b[i + 2..close]
        .iter()
        .any(|x| matches!(x, b'\'' | b'"' | b'`' | b'\\' | b'{' | b'(' | b'\n'));
    plain.then_some(close + 1)
}

/// After the backtick at `b[i]`: the index after the one that closes it.
fn skip_backticks(b: &[u8], i: usize) -> Option<usize> {
    let mut j = i + 1;
    while j < b.len() {
        match b[j] {
            b'\\' => j += 2,
            b'`' => return Some(j + 1),
            _ => j += 1,
        }
    }
    None
}

fn split(cmd: &str, sh: Syntax) -> Vec<Vec<String>> {
    split_full(cmd, sh).segs
}

/// A command split into simple commands under one reading, with what [`split`] leaves out.
struct Split {
    /// The words of each simple command, as [`segments`] returns them.
    segs: Vec<Vec<String>>,
    /// Whether a part started with `!`.
    bang: bool,
    /// Every unquoted word of every simple command, assignments and commands made only of
    /// assignments included, with the program as written.
    raw: Vec<Vec<String>>,
    /// The words that have a `*`, `?`, `[` or `{` outside quotes: the shell may expand them
    /// into file names (`cat .e*`), which a quoted one (`--jq '.[].name'`) never is.
    wild: Vec<String>,
}

fn split_full(cmd: &str, sh: Syntax) -> Split {
    split_at(cmd, sh, 0)
}

/// How deep a command run by another (`bash -c "sh -c '...'"`) is still read.
const MAX_INNER: u8 = 3;

/// Programs that run the command that follows them, with their options that take a value and
/// how many words come before that command (the duration of `timeout`). PowerShell's block
/// words are here too: what follows them is a `{`, which is dropped like a shell keyword.
const PREFIXES: &[(&str, &[&str], usize)] = &[
    ("timeout", &["-k", "--kill-after", "-s", "--signal"], 1),
    ("nohup", &[], 0),
    ("winpty", &[], 0),
    ("builtin", &[], 0),
    ("command", &[], 0),
    ("setsid", &[], 0),
    ("chronic", &[], 0),
    ("stdbuf", &["-i", "-o", "-e"], 0),
    ("nice", &["-n", "--adjustment"], 0),
    ("ionice", &["-c", "-n", "-p"], 0),
    (
        "sudo",
        &[
            "-u", "-g", "-h", "-p", "-C", "-D", "-R", "-T", "-U", "-r", "-t",
        ],
        0,
    ),
    ("doas", &["-u", "-C"], 0),
    ("exec", &["-a"], 0),
    (
        "env",
        &["-u", "--unset", "-C", "--chdir", "-S", "--split-string"],
        0,
    ),
    (
        "xargs",
        &[
            "-I",
            "-n",
            "-P",
            "-d",
            "-L",
            "-s",
            "-a",
            "-E",
            "--max-args",
            "--max-procs",
            "--delimiter",
            "--arg-file",
            "--replace",
        ],
        0,
    ),
    ("try", &[], 0),
    ("catch", &[], 0),
    ("finally", &[], 0),
    ("foreach-object", &[], 0),
    ("%", &[], 0),
    ("foreach", &[], 0),
    ("where-object", &[], 0),
    ("?", &[], 0),
    ("start-job", &[], 0),
    ("start-threadjob", &[], 0),
    ("invoke-command", &[], 0),
    ("icm", &[], 0),
    ("measure-command", &[], 0),
];

/// What a simple command runs besides itself.
enum Inner {
    Nothing,
    /// The words of the command it runs (`timeout 60 git push` runs `git push`); `true` when
    /// it also moves to another folder first (`env -C dir`), which is not followed.
    Words(Vec<String>, bool),
    /// A command line it hands to a shell (`bash -c "..."`, `cmd /c ...`, `eval ...`), and
    /// how that shell reads it.
    Text(String, Syntax),
}

/// The command `ws` (program first, as written) runs, if it is a prefix program, a
/// PowerShell block word or assignment (`$x = command`), or a shell given a command line.
fn inner_of(prog: &str, ws: &[String], sh: Syntax) -> Inner {
    let rest = &ws[1..];
    if prog.starts_with('$') {
        if rest.first().is_some_and(|w| w == "=" || w == "+=") {
            return Inner::Words(rest[1..].to_vec(), false);
        }
        return match ws[0].split_once('=') {
            Some((_, v)) => {
                let mut inner = rest.to_vec();
                if !v.is_empty() {
                    inner.insert(0, v.to_owned());
                }
                Inner::Words(inner, false)
            }
            None => Inner::Nothing,
        };
    }
    if let Some((_, values, before)) = PREFIXES.iter().find(|(p, ..)| *p == prog) {
        // `command -v git` looks a program up; it runs nothing.
        if prog == "command" && rest.first().is_some_and(|w| w == "-v" || w == "-V") {
            return Inner::Nothing;
        }
        let mut i = 0;
        let mut moved = false;
        while i < rest.len() {
            let w = rest[i].as_str();
            if prog == "env" && is_assignment(w) {
                i += 1;
                continue;
            }
            if w == "--" {
                i += 1;
                break;
            }
            if !w.starts_with('-') || w == "-" {
                break;
            }
            moved |= matches!(prog, "env" | "sudo")
                && (w == "-C" || w == "-D" || w.starts_with("--chdir"));
            i += if values.contains(&w) { 2 } else { 1 };
        }
        i += before;
        return if i < rest.len() {
            Inner::Words(rest[i..].to_vec(), moved)
        } else {
            Inner::Nothing
        };
    }
    let flag = |test: &dyn Fn(&str) -> bool| rest.iter().position(|w| test(&w.to_lowercase()));
    let from = |i: Option<usize>, sh: Syntax| match i {
        Some(i) if i + 1 < rest.len() => Inner::Text(rest[i + 1..].join(" "), sh),
        _ => Inner::Nothing,
    };
    match prog {
        "cmd" => from(flag(&|w| w == "/c" || w == "/k"), CMD),
        "bash" | "sh" | "zsh" | "dash" | "ksh" => {
            match flag(&|w| w.starts_with('-') && !w.starts_with("--") && w.ends_with('c')) {
                Some(i) if i + 1 < rest.len() => Inner::Text(rest[i + 1].clone(), BASH_QUOTING),
                _ => Inner::Nothing,
            }
        }
        "powershell" | "pwsh" => from(
            flag(&|w| w.len() >= 2 && "-command".starts_with(w)),
            POWERSHELL,
        ),
        "eval" if !rest.is_empty() => Inner::Text(rest.join(" "), sh),
        "invoke-expression" | "iex" if !rest.is_empty() => {
            let words: Vec<&str> = rest
                .iter()
                .filter(|w| !w.starts_with('-'))
                .map(String::as_str)
                .collect();
            Inner::Text(words.join(" "), POWERSHELL)
        }
        "start-process" | "saps" | "start" => start_process(rest),
        _ => Inner::Nothing,
    }
}

/// `Start-Process vercel -ArgumentList '--prod'` runs `vercel --prod`: the program is the
/// first plain word or the value of `-FilePath`, its arguments the value of `-ArgumentList`
/// (or `-Args`, or the second plain word), split at spaces and commas.
fn start_process(rest: &[String]) -> Inner {
    const VALUES: &[&str] = &[
        "workingdirectory",
        "verb",
        "windowstyle",
        "redirectstandardoutput",
        "redirectstandarderror",
        "redirectstandardinput",
        "credential",
    ];
    let mut prog: Option<&String> = None;
    let mut args: Vec<String> = Vec::new();
    let split = |a: &String, args: &mut Vec<String>| {
        args.extend(
            a.split([' ', ','])
                .filter(|p| !p.is_empty())
                .map(str::to_owned),
        );
    };
    let mut i = 0;
    while i < rest.len() {
        let w = &rest[i];
        let lower = w.to_lowercase();
        if let Some(name) = lower.strip_prefix('-').filter(|n| !n.is_empty()) {
            if "filepath".starts_with(name) {
                prog = rest.get(i + 1);
                i += 2;
            } else if "argumentlist".starts_with(name) || name == "args" {
                if let Some(a) = rest.get(i + 1) {
                    split(a, &mut args);
                }
                i += 2;
            } else if VALUES.iter().any(|v| v.starts_with(name)) {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if prog.is_none() {
            prog = Some(w);
        } else {
            split(w, &mut args);
        }
        i += 1;
    }
    match prog {
        Some(p) => {
            args.insert(0, p.clone());
            Inner::Words(args, false)
        }
        None => Inner::Nothing,
    }
}

/// The name a simple command's program is matched by: its file name in lower case
/// ([`program_name`]). PowerShell's and cmd's `cd..`, `cd\` and `cd/x` are all `cd..`: a
/// change of folder that is not followed.
fn program_of(p: &str) -> String {
    let l = p.to_ascii_lowercase();
    if l.len() > 2 && l.starts_with("cd") && matches!(l.as_bytes()[2], b'.' | b'\\' | b'/') {
        return "cd..".to_owned();
    }
    program_name(p)
}

/// Add the simple command `ws` (leading assignments, keywords and redirections already
/// dropped) to `out`, and after it every command it runs ([`inner_of`]): `timeout 60 git
/// push` is judged as itself and as `git push`. The command itself always stays, so nothing
/// is judged more leniently than before the inner one was read.
fn push_command(mut ws: Vec<String>, sh: Syntax, depth: u8, out: &mut Split) {
    for _ in 0..8 {
        let Some(first) = ws.first() else {
            return;
        };
        let prog = program_of(first);
        let mut seg = ws.clone();
        seg[0].clone_from(&prog);
        out.segs.push(seg);
        if depth >= MAX_INNER {
            return;
        }
        match inner_of(&prog, &ws, sh) {
            Inner::Nothing => return,
            Inner::Words(inner, moved) => {
                if moved {
                    out.segs.push(vec!["chdir".to_owned()]);
                }
                ws = strip_leading(inner).0;
            }
            Inner::Text(text, inner_sh) => {
                let inner = split_at(&text, inner_sh, depth + 1);
                out.segs.extend(inner.segs);
                out.raw.extend(inner.raw);
                out.wild.extend(inner.wild);
                out.bang |= inner.bang;
                return;
            }
        }
    }
}

fn split_at(cmd: &str, sh: Syntax, depth: u8) -> Split {
    let mut out = Split {
        segs: Vec::new(),
        bang: false,
        raw: Vec::new(),
        wild: Vec::new(),
    };
    let mut words: Vec<String> = Vec::new();
    let mut word = String::new();
    let mut quote: Option<Quote> = None;
    let mut chars = cmd.chars().peekable();
    let mut prev = ' ';
    // How many PowerShell script blocks are open (see [`Syntax::blocks`]).
    let mut blocks = 0_u32;
    // Whether the word being read has a wildcard or brace outside quotes (see [`Split::wild`]).
    let mut wild = false;
    let push_word =
        |word: &mut String, words: &mut Vec<String>, wild: &mut bool, seen: &mut Vec<String>| {
            if std::mem::take(wild) && !seen.contains(word) {
                seen.push(word.clone());
            }
            if !word.is_empty() {
                words.push(std::mem::take(word));
            }
        };
    let end = |words: &mut Vec<String>, out: &mut Split| {
        let all = std::mem::take(words);
        if all.is_empty() {
            return;
        }
        out.raw.push(all.clone());
        let (ws, negated) = strip_leading(all);
        out.bang |= negated && !ws.is_empty();
        push_command(ws, sh, depth, out);
    };
    while let Some(c) = chars.next() {
        let before = std::mem::replace(&mut prev, c);
        match quote {
            Some(Quote::Single) => {
                if sh.is_single(c) {
                    quote = None;
                } else {
                    word.push(c);
                }
            }
            Some(Quote::AnsiC) => match c {
                '\\' => word.extend(chars.next()),
                '\'' => quote = None,
                _ => word.push(c),
            },
            Some(Quote::Double) => {
                if sh.is_double(c) {
                    quote = None;
                } else if sh.dq_escape != DqEscape::None && c == dq_escape_char(sh) {
                    match chars.peek() {
                        Some(&n)
                            if sh.dq_escape == DqEscape::PowerShell
                                || matches!(n, '"' | '\\' | '$' | '`') =>
                        {
                            word.push(n);
                            chars.next();
                        }
                        _ => word.push(c),
                    }
                } else {
                    word.push(c);
                }
            }
            None => match c {
                _ if sh.is_single(c) => quote = Some(Quote::Single),
                _ if sh.is_double(c) => quote = Some(Quote::Double),
                // `$$` is the process id: what follows it is not `${`, `$'` or `$(`.
                '$' if chars.peek() == Some(&'$') => {
                    chars.next();
                    word.push_str("$$");
                }
                '$' if sh.ansi_c && chars.peek() == Some(&'\'') => {
                    chars.next();
                    quote = Some(Quote::AnsiC);
                }
                '$' if sh.braces && chars.peek() == Some(&'{') => {
                    word.push(c);
                    take_braces(&mut chars, &mut word);
                }
                _ if Some(c) == sh.escape => {
                    if let Some(n) = chars.next() {
                        if n == '\r' && chars.peek() == Some(&'\n') {
                            chars.next();
                        } else if n != '\n' {
                            word.push(n);
                        }
                    }
                }
                '&' | '|' => {
                    if chars.peek() == Some(&c) {
                        chars.next();
                    } else if c == '|' && chars.peek() == Some(&'&') {
                        chars.next(); // `|&` is a pipe
                    } else if c == '&' && keeps_amp(sh, before, chars.peek().copied()) {
                        word.push(c);
                        continue;
                    }
                    push_word(&mut word, &mut words, &mut wild, &mut out.wild);
                    end(&mut words, &mut out);
                }
                // `(` and `)` also end a command, so a subshell's commands are still read.
                ';' | '\n' | '(' | ')' => {
                    push_word(&mut word, &mut words, &mut wild, &mut out.wild);
                    end(&mut words, &mut out);
                }
                '{' if sh.blocks && word.is_empty() => {
                    blocks += 1;
                    end(&mut words, &mut out);
                }
                '}' if sh.blocks && blocks > 0 => {
                    blocks -= 1;
                    push_word(&mut word, &mut words, &mut wild, &mut out.wild);
                    end(&mut words, &mut out);
                }
                _ if c.is_whitespace() => {
                    push_word(&mut word, &mut words, &mut wild, &mut out.wild);
                }
                '<' => {
                    // `a<f` → `a`, `<f`; a file descriptor stays with it (`0<&0`).
                    if !word.chars().all(|c| c.is_ascii_digit()) {
                        push_word(&mut word, &mut words, &mut wild, &mut out.wild);
                    }
                    word.push(c);
                }
                '>' => {
                    // Redirections are their own words: `a>>b` → `a`, `>>`, `b`.
                    push_word(&mut word, &mut words, &mut wild, &mut out.wild);
                    let mut op = String::from('>');
                    if chars.peek() == Some(&'>') {
                        chars.next();
                        op.push('>');
                    }
                    words.push(op);
                }
                _ => {
                    wild |= matches!(c, '*' | '?' | '[' | '{');
                    word.push(c);
                }
            },
        }
    }
    push_word(&mut word, &mut words, &mut wild, &mut out.wild);
    end(&mut words, &mut out);
    out
}

fn dq_escape_char(sh: Syntax) -> char {
    match sh.dq_escape {
        DqEscape::PowerShell => '`',
        _ => '\\',
    }
}

/// Whether a lone `&` stays in the word: `before` is the character before it and `next` the
/// one after.
fn keeps_amp(sh: Syntax, before: char, next: Option<char>) -> bool {
    match sh.amp {
        Amp::Keep => true,
        Amp::Split { amp_gt } => before == '>' || before == '<' || (amp_gt && next == Some('>')),
    }
}

/// After a `${` was read: copy it and everything up to the matching `}` into `word`
/// unchanged, so a `&` or `;` in it is text. Quotes and backslashes inside are honoured.
fn take_braces(chars: &mut std::iter::Peekable<std::str::Chars<'_>>, word: &mut String) {
    let mut depth = 0_u32;
    let mut quote: Option<char> = None;
    while let Some(c) = chars.next() {
        word.push(c);
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some('"'), '\\') | (None, '\\') => word.extend(chars.next()),
            (Some(_), _) => {}
            (None, '\'' | '"') => quote = Some(c),
            (None, '{') => depth += 1,
            (None, '}') => {
                depth -= 1;
                if depth == 0 {
                    return;
                }
            }
            _ => {}
        }
    }
}

/// Words that can come before a command without being it: `{ git push; }`, `then git push`.
/// (`!` too, but it is noted: it inverts the status, see [`Parsed::bang`].)
const SHELL_KEYWORDS: &[&str] = &[
    "{", "}", "if", "then", "elif", "else", "do", "while", "until", "time",
];

/// Drop what comes before a command's program: `VAR=value` assignments, shell keywords, `!`
/// (which is reported) and redirections (`>f`, `> f`, `>>f`, `2>f`, `&>f`, `N>&M`, `<f`, `0<&0`, `<<EOF`), which a
/// shell allows anywhere in a command.
fn strip_leading(words: Vec<String>) -> (Vec<String>, bool) {
    let mut i = 0;
    let mut bang = false;
    while i < words.len() {
        let w = words[i].as_str();
        if w == "!" {
            bang = true;
            i += 1;
        } else if is_assignment(w) || SHELL_KEYWORDS.contains(&w) {
            i += 1;
        } else if let n @ 1.. = redirection_len(&words, i) {
            i += n;
        } else {
            break;
        }
    }
    (words.into_iter().skip(i).collect(), bang)
}

/// How many words the redirection starting at `words[i]` takes, 0 if there is none:
/// `>f`, `> f`, `>>f`, `2>f`, `&>f`, `2>&1` (after the split into words) and `<f`, `0<&0`,
/// `<<EOF` (one word); `<`, `<<` and `<<<` take the next word as their target.
fn redirection_len(words: &[String], i: usize) -> usize {
    let w = words[i].as_str();
    let is_gt = |s: Option<&str>| matches!(s, Some(">" | ">>"));
    let digits = w.trim_start_matches(|c: char| c.is_ascii_digit());
    let all_digits = !w.is_empty() && digits.is_empty();
    let next = words.get(i + 1).map(String::as_str);
    if is_gt(Some(w)) {
        2 // `>` and its target
    } else if (w == "&" || all_digits) && is_gt(next) {
        3 // `&>f`, `2>f`, `2>&1`
    } else if digits.starts_with('<') {
        if digits.chars().all(|c| c == '<') {
            2
        } else {
            1
        }
    } else {
        0
    }
}

fn is_assignment(w: &str) -> bool {
    w.split_once('=').is_some_and(|(k, _)| {
        !k.is_empty() && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

fn program_name(p: &str) -> String {
    let base = p.rsplit(['/', '\\']).next().unwrap_or(p);
    base.strip_suffix(".exe")
        .unwrap_or(base)
        .to_ascii_lowercase()
}

/// A command pattern: the first word matches the program, the others must appear in that
/// order (not necessarily adjacent). `*` inside a word matches anything. A final `$` means
/// "and no more arguments, only flags" (`vercel $` is a bare deploy, `vercel env ls` is not).
/// A command run through a package runner (`npx vercel`, `pnpm dlx vercel`) is matched as
/// the command it runs.
fn matches(pattern: &str, seg: &[String]) -> bool {
    matches_with(pattern, seg, &[])
}

/// [`matches`], where a word that matches one of `unless` does not count for a pattern word
/// after the program. A pattern word may hold alternatives (`cp|mv`, see [`pat`]); a final
/// `$$` means "and no more words at all" (`set $$` is a bare `set`, not `set -e`).
fn matches_with(pattern: &str, seg: &[String], unless: &[String]) -> bool {
    matches_words(pattern, seg, unless)
        || unwrap_runner(seg).is_some_and(|s| matches_words(pattern, &s, unless))
}

/// Whether `seg` begins with exactly the words of `pattern` (the first may be a glob).
fn leads_with(pattern: &str, seg: &[String]) -> bool {
    let words: Vec<&str> = pattern.split_whitespace().collect();
    !words.is_empty()
        && seg.len() >= words.len()
        && glob(words[0], &seg[0])
        && words[1..].iter().zip(&seg[1..]).all(|(p, w)| p == w)
}

fn matches_words(pattern: &str, seg: &[String], unless: &[String]) -> bool {
    matches_words_as(pattern, seg, unless, None)
}

/// The words of a command that the shell may expand into file names: see [`Split::wild`].
type Wild = std::collections::HashSet<String>;

/// Whether a part names one of the files the rule `r` (marked `paths`) guards with `pattern`:
/// see [`Rule::paths`] and [`Rule::quiet`]. `seg` is normalised; the caller also tries it with
/// its words resolved from the part's folder ([`resolved_seg`]).
fn names_file(pattern: &str, seg: &[String], r: &Rule, wild: &Wild) -> bool {
    let names = |s: &[String]| {
        let Some(prog) = s.first() else {
            return false;
        };
        if r.quiet.iter().any(|q| glob(&q.to_lowercase(), prog)) {
            return false;
        }
        let copies = matches!(prog.as_str(), "cp" | "copy" | "copy-item" | "cpi");
        let plain: Vec<usize> = (1..s.len()).filter(|&i| !s[i].starts_with('-')).collect();
        // The target of a copy whose sources are all excused (`cp .env.example .env`).
        let target = match plain.split_last() {
            Some((last, sources)) if copies && !sources.is_empty() => sources
                .iter()
                .all(|&i| r.unless.iter().any(|u| glob(u, &s[i])))
                .then_some(*last),
            _ => None,
        };
        let words: Vec<String> = s
            .iter()
            .enumerate()
            .filter(|(i, w)| {
                // Text with spaces is a message, unless it starts like a path.
                let text = w.contains(char::is_whitespace)
                    && !(is_absolute(w) || w.starts_with("./") || w.starts_with("../"));
                *i == 0 || !(text || Some(*i) == target || s[i - 1] == "--env-file")
            })
            .map(|(_, w)| w.clone())
            .collect();
        matches_words_as(pattern, &words, &r.unless, Some(wild))
    };
    names(seg)
        || unwrap_runner(seg).is_some_and(|s| names(&s))
        || substituted(seg).iter().any(|s| names(s))
}

/// The commands inside the substitutions a part's words hold (`echo "$(cat .env)"` → `cat
/// .env`), split on blanks only; a lone file (`"$(<.env)"`) is read by the substitution
/// itself. So a quoted substitution is not passed over as a message, nor excused by the
/// program it is handed to. A heredoc in a substitution is a message (`git commit -m
/// "$(cat <<'EOF'`), and backticks are left alone: commit messages quote names with them.
fn substituted(seg: &[String]) -> Vec<Vec<String>> {
    seg.iter()
        .filter(|w| w.contains("$(") && !w.contains("<<"))
        .filter_map(|w| {
            let mut inner: Vec<String> = w
                .split(|c: char| c.is_whitespace() || "$()<`\"'".contains(c))
                .filter(|t| !t.is_empty())
                .map(str::to_owned)
                .collect();
            if inner.len() == 1 {
                inner.insert(0, "$(".to_owned());
            }
            (!inner.is_empty()).then_some(inner)
        })
        .collect()
}

/// [`matches_words`]; for a rule marked `paths` (`wild` is given), a word also counts by the
/// value of a flag it carries (`-Path:.env`, `if=.env`) and, when it is one of `wild`, by
/// each word its braces expand to and by what its wildcards could expand to
/// ([`globs_meet`]).
fn matches_words_as(pattern: &str, seg: &[String], unless: &[String], wild: Option<&Wild>) -> bool {
    let mut p = pattern.split_whitespace();
    let (Some(first), Some(prog)) = (p.next(), seg.first()) else {
        return false;
    };
    if !pat(first, prog) {
        return false;
    }
    let dots = is_powershell(prog);
    // An `unless` never excuses a word for `*`, which stands for "something more".
    let excused = |pw: &str, w: &str| pw != "*" && unless.iter().any(|u| glob(u, w));
    let hit = |pw: &str, w: &String| {
        if excused(pw, w) {
            return false;
        }
        let Some(wild) = wild else {
            return pat(pw, w);
        };
        let expands = wild.contains(w.as_str());
        let value = w.split_once([':', '=']).map(|(_, v)| v);
        [Some(w.as_str()), value.filter(|v| !v.is_empty())]
            .into_iter()
            .flatten()
            .flat_map(|c| {
                if expands {
                    expand_braces(c)
                } else {
                    vec![c.to_owned()]
                }
            })
            .any(|e| {
                (pat(pw, &e) && !excused(pw, &e))
                    || (expands
                        && pw != "*"
                        && e.contains(['*', '?', '['])
                        && pw.split('|').any(|a| globs_meet(a, &e, dots)))
            })
    };
    let mut i = 1;
    for pw in p {
        if pw == "$$" {
            return i == seg.len();
        }
        if pw == "$" {
            // Nothing but flags follows. A redirection is not an argument, wherever it is.
            let rest = &seg[i..];
            let mut j = 0;
            while j < rest.len() {
                match redirection_len(rest, j) {
                    0 if rest[j].starts_with('-') => j += 1,
                    0 => return false,
                    n => j += n,
                }
            }
            return true;
        }
        match seg[i..].iter().position(|w| hit(pw, w)) {
            Some(k) => i += k + 1,
            None => return false,
        }
    }
    true
}

/// The words a word with braces expands to in bash (`{.env,x}` → `.env`, `x`; `a{b,c}` →
/// `ab`, `ac`), at most 32; a word without a brace list is itself.
#[must_use]
pub fn expand_braces(w: &str) -> Vec<String> {
    let mut out = vec![w.to_owned()];
    let mut i = 0;
    while i < out.len() && out.len() <= 32 {
        let s = out[i].clone();
        let list = s.find('{').and_then(|a| {
            let b = a + s[a..].find('}')?;
            let inner = &s[a + 1..b];
            (inner.contains(',') && !inner.contains('{')).then_some((a, b))
        });
        match list {
            Some((a, b)) => {
                out.remove(i);
                for part in s[a + 1..b].split(',') {
                    out.push(format!("{}{part}{}", &s[..a], &s[b + 1..]));
                }
            }
            None => i += 1,
        }
    }
    out
}

/// Whether some file name is matched both by the rule pattern `pattern` ([`glob`]: `*` is any
/// run of characters) and by the shell wildcard `word`: `.e*` and `.env*` meet in `.env`, so
/// `cat .e*` may read it. The shell's `*`, `?` and `[...]` are all read as "some characters
/// of one path component", which can only make more words meet. As in bash, a wildcard does
/// not match a `/` or the dot that starts a component; with `dots` (PowerShell) it matches
/// that dot.
fn globs_meet(pattern: &str, word: &str, dots: bool) -> bool {
    let a: Vec<char> = pattern.chars().collect();
    let mut b: Vec<char> = Vec::new();
    let mut it = word.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '*' | '?' => b.push('*'),
            '[' if it.clone().any(|x| x == ']') => {
                it.by_ref().take_while(|x| *x != ']').for_each(drop);
                b.push('*');
            }
            _ => b.push(c),
        }
        if b.ends_with(&['*', '*']) {
            b.pop();
        }
    }
    // (i, j, fresh): `fresh` is a word wildcard that starts a component and has matched
    // nothing yet, so it may not take a dot.
    fn rec(
        a: &[char],
        b: &[char],
        dots: bool,
        at: (usize, usize, bool),
        seen: &mut std::collections::HashSet<(usize, usize, bool)>,
    ) -> bool {
        let (i, j, fresh) = at;
        if i == a.len() && j == b.len() {
            return true;
        }
        if !seen.insert(at) {
            return false;
        }
        let starts = |j: usize| !dots && j < b.len() && b[j] == '*' && (j == 0 || b[j - 1] == '/');
        if j < b.len() && b[j] == '*' {
            // The wildcard ends here, or takes one more character from the pattern's side.
            if rec(a, b, dots, (i, j + 1, false), seen) {
                return true;
            }
            return match a.get(i) {
                Some('*') => {
                    rec(a, b, dots, (i + 1, j, fresh), seen)
                        || (fresh && rec(a, b, dots, (i, j, false), seen))
                }
                Some(&c) => {
                    c != '/' && !(fresh && c == '.') && rec(a, b, dots, (i + 1, j, false), seen)
                }
                None => false,
            };
        }
        match (a.get(i), b.get(j)) {
            (Some('*'), _) => {
                rec(a, b, dots, (i + 1, j, fresh), seen)
                    || (j < b.len() && rec(a, b, dots, (i, j + 1, starts(j + 1)), seen))
            }
            (Some(x), Some(y)) if x == y => rec(a, b, dots, (i + 1, j + 1, starts(j + 1)), seen),
            _ => false,
        }
    }
    let fresh = !dots && b.first() == Some(&'*');
    rec(
        &a,
        &b,
        dots,
        (0, 0, fresh),
        &mut std::collections::HashSet::new(),
    )
}

/// `p` with its `.` and `..` components resolved by reading it (`a/b/../c` → `a/c`); a `..`
/// that would leave the root (`/`, `~`, `c:`) or a relative path's start stays.
fn collapse_dots(p: &str) -> String {
    let mut parts = p.split('/');
    let root = parts.next().unwrap_or_default();
    let rooted = root.is_empty() || root == "~" || root.ends_with(':');
    let mut stack: Vec<&str> = Vec::new();
    for part in (!rooted).then_some(root).into_iter().chain(parts) {
        match part {
            "" | "." => {}
            ".." if stack.last().is_some_and(|l| *l != "..") => {
                stack.pop();
            }
            _ => stack.push(part),
        }
    }
    let body = stack.join("/");
    match (rooted, body.is_empty()) {
        (true, false) => format!("{root}/{body}"),
        // The root itself, as written: `/`, `~`, `~/`, `c:/`.
        (true, true) if p.ends_with('/') => format!("{root}/"),
        (true, true) => root.to_owned(),
        (false, _) => body,
    }
}

/// The folder `hint` (a `cd` target or `git -C`, `None` for the agent's own) names from the
/// agent's folder `cwd`, by reading the two: one spelling ([`norm_text_at`]), no `..`.
fn lexical_folder(cwd: &str, hint: Option<&str>, home: Option<&str>) -> String {
    let c = norm_text_at(cwd, true, home);
    let c = c.trim_end_matches('/');
    match hint.map(|h| norm_text_at(h, true, home)) {
        Some(h) if is_absolute(&h) => collapse_dots(&h),
        Some(h) => collapse_dots(&format!("{c}/{h}")),
        None => collapse_dots(c),
    }
}

/// Whether a path (in one spelling) starts at a root: `/x`, `~/x`, `c:/x`.
fn is_absolute(p: &str) -> bool {
    let b = p.as_bytes();
    p.starts_with(['/', '~']) || (b.len() >= 2 && b[1] == b':')
}

/// A normalised part with each word that may be a path made absolute from `base` (the part's
/// folder, when known) and its `..` resolved, for the rules marked `paths`. Flags,
/// redirections, variables, URLs and words with spaces stay as they are.
fn resolved_seg(seg: &[String], base: Option<&str>) -> Vec<String> {
    seg.iter()
        .enumerate()
        .map(|(i, w)| {
            if i == 0
                || w.is_empty()
                || w.starts_with(['-', '<', '>', '&', '|', '$', '%'])
                || w.contains("://")
                || w.contains(char::is_whitespace)
            {
                return w.clone();
            }
            match base {
                _ if is_absolute(w) => collapse_dots(w),
                Some(base) => collapse_dots(&format!("{}/{w}", base.trim_end_matches('/'))),
                None => w.clone(),
            }
        })
        .collect()
}

/// The words of a `git` part from its subcommand on (`git -C x push origin` → `push`,
/// `origin`), skipping git's own options.
fn git_words(seg: &[String]) -> Option<&[String]> {
    if seg.first().is_none_or(|p| p != "git") {
        return None;
    }
    let mut i = 1;
    while i < seg.len() && seg[i].starts_with('-') {
        i += if GIT_VALUE_FLAGS.contains(&seg[i].as_str()) {
            2
        } else {
            1
        };
    }
    seg.get(i..).filter(|w| !w.is_empty())
}

/// The remotes of each repository a command's pushes were judged by, read at most once.
#[derive(Default)]
struct RemoteCache(std::cell::RefCell<Vec<(String, Remotes)>>);

type Remotes = Option<Vec<(String, String)>>;

impl RemoteCache {
    fn get(&self, root: &str, remotes_of: RemotesOf<'_>) -> Remotes {
        let mut seen = self.0.borrow_mut();
        if let Some((_, r)) = seen.iter().find(|(k, _)| k == root) {
            return r.clone();
        }
        let r = remotes_of(root);
        seen.push((root.to_owned(), r.clone()));
        r
    }
}

/// The folders part `k` of a command may run in when a `cd` before it is chained with `;`,
/// `|` or `||`: the agent's own (`None`: every `cd` failed, or ran in a subshell) and the
/// target of each `cd` before it (all absolute: see [`folder_moves`]). A `git -C <absolute>`
/// works in that folder whatever the `cd`s did; a relative `-C`, or more than one, is not
/// read (`None`).
fn part_folders(segs: &[Vec<String>], k: usize) -> Option<Vec<Option<String>>> {
    let seg = &segs[k];
    if seg.first().is_some_and(|p| p == "git") {
        let mut dash_c: Vec<&String> = Vec::new();
        let mut i = 1;
        while i < seg.len() && seg[i].starts_with('-') {
            if seg[i] == "-C" {
                dash_c.extend(seg.get(i + 1));
            }
            i += if GIT_VALUE_FLAGS.contains(&seg[i].as_str()) {
                2
            } else {
                1
            };
        }
        match dash_c.as_slice() {
            [] => {}
            [c] if is_absolute(&c.replace('\\', "/")) => return Some(vec![Some((*c).clone())]),
            _ => return None,
        }
    }
    let mut out: Vec<Option<String>> = vec![None];
    for s in &segs[..k] {
        if matches!(
            s.first().map(String::as_str),
            Some("cd" | "set-location" | "sl" | "chdir" | "pushd" | "push-location")
        ) {
            if let Some(t) = s[1..].iter().find(|w| !w.starts_with('-')) {
                if !out.contains(&Some(t.clone())) {
                    out.push(Some(t.clone()));
                }
            }
        }
    }
    Some(out)
}

/// `npx -y vercel@latest --prod` → `vercel --prod`.
fn unwrap_runner(seg: &[String]) -> Option<Vec<String>> {
    let skip = match seg.first()?.as_str() {
        "npx" | "pnpx" | "bunx" => 1,
        "pnpm" | "yarn" if seg.get(1).is_some_and(|w| w == "dlx" || w == "exec") => 2,
        "bun" if seg.get(1).is_some_and(|w| w == "x") => 2,
        "npm" if seg.get(1).is_some_and(|w| w == "exec") => 2,
        // `pnpm vercel --prod`, `yarn npm publish`: a word that is not a flag may be a program.
        "pnpm" | "yarn" | "bun" if seg.get(1).is_some_and(|w| !w.starts_with('-')) => 1,
        _ => return None,
    };
    let mut rest: Vec<String> = seg[skip..]
        .iter()
        .skip_while(|w| w.starts_with('-'))
        .cloned()
        .collect();
    let prog = rest.first_mut()?;
    // A version or tag after the package name: `vercel@latest`, `@scope/pkg@1`.
    if let Some((at, _)) = prog.char_indices().skip(1).find(|(_, c)| *c == '@') {
        prog.truncate(at);
    }
    *prog = program_name(prog);
    Some(rest)
}

/// Words of `git push` that take a value.
const PUSH_VALUE_FLAGS: &[&str] = &["-o", "--push-option", "--repo", "--receive-pack", "--exec"];
/// Words of `git` before its subcommand that take a value.
const GIT_VALUE_FLAGS: &[&str] = &["-C", "-c", "--git-dir", "--work-tree", "--namespace"];

/// Make every `git push` name the branches it really pushes, so a rule about `main` sees a
/// push of the current branch when that branch is `main`:
/// - a push that names no refspec pushes the current branch (git's default,
///   `push.default=simple`): the branch is added as a word;
/// - `HEAD` and `@` are the current branch, also as the source of a refspec: `HEAD` →
///   `main`, `+@` → `+main`, `HEAD:x` → `main:x` (the destination `x` is unchanged).
///
/// The branch is found in the folder the command runs in: the agent's, a `cd` earlier in the
/// command, or `git -C <dir>`. If it cannot be read, the words stay as written.
/// The folder hint of each simple command: where the `cd`s before it lead, or its own
/// `git -C`, relative paths composed onto the folder before them. `None` means the agent's
/// own folder. Only meaningful when [`folders_are_certain`] holds.
#[must_use]
pub fn segment_dirs(segs: &[Vec<String>]) -> Vec<Option<String>> {
    let mut dir: Option<String> = None;
    let mut out = Vec::with_capacity(segs.len());
    for seg in segs {
        match seg.first().map(String::as_str) {
            Some("cd" | "set-location" | "sl") => {
                if let Some(t) = seg[1..].iter().find(|w| !w.starts_with('-')) {
                    dir = Some(join_dir(dir.as_deref(), t));
                }
                out.push(dir.clone());
            }
            Some("git") => {
                let mut here = dir.clone();
                let mut i = 1;
                while i < seg.len() && seg[i].starts_with('-') {
                    if seg[i] == "-C" {
                        if let Some(t) = seg.get(i + 1) {
                            here = Some(join_dir(here.as_deref(), t));
                        }
                    }
                    i += if GIT_VALUE_FLAGS.contains(&seg[i].as_str()) {
                        2
                    } else {
                        1
                    };
                }
                out.push(here);
            }
            _ => out.push(dir.clone()),
        }
    }
    out
}

/// `p` taken from the folder `base` (the agent's own folder when `None`).
fn join_dir(base: Option<&str>, p: &str) -> String {
    let absolute = p.starts_with('/')
        || p.starts_with('\\')
        || p.starts_with('~')
        || (p.len() >= 2 && p.as_bytes()[1] == b':')
        || under_job_dir(p).is_some();
    match base {
        Some(b) if !absolute => format!("{}/{p}", b.trim_end_matches(['/', '\\'])),
        _ => p.to_owned(),
    }
}

/// Whether the folder each part of `cmd` works in can be known by reading it, which
/// [`Exception`]s require. Not when parts may run elsewhere or not at all after a `cd`
/// (pipes, `;`, `||`, background `&`, subshells, substitutions, a directory stack, `cd -`
/// or a bare `cd`), nor when git is pointed at another repository (`--git-dir`,
/// `--work-tree`, `GIT_DIR`, `GIT_WORK_TREE`). Only `&&` chains of plain commands qualify.
#[must_use]
pub fn folders_are_certain(cmd: &str, segs: &[Vec<String>]) -> bool {
    folder_moves(cmd, segs) == Folders::Certain
}

/// What reading a command tells about the folder each part works in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Folders {
    /// Each part's folder is known ([`folders_are_certain`]).
    Certain,
    /// Every `cd` is plain and absolute, but one is chained with something other than `&&`
    /// (`;`, `|`, `||`, a subshell, a new line): a later part runs in the agent's folder or
    /// in the target of a `cd` before it ([`part_folders`]).
    Chained,
    /// Nothing can be said.
    Unknown,
}

/// Programs that change the folder, or may, in a way that is not followed: a directory
/// stack, PowerShell's `cd..` and `cd\` ([`program_of`]), `chdir`, and commands that run text
/// or a script in the shell itself (`eval`, `.`, `source`, `Invoke-Expression`), which can
/// `cd` anywhere.
const MOVES_UNSEEN: &[&str] = &[
    "pushd",
    "popd",
    "push-location",
    "pop-location",
    "chdir",
    "cd..",
    "eval",
    ".",
    "source",
    "invoke-expression",
    "iex",
];

/// The rest of a path under the session's scratch folder, written with the variable
/// (`$CLAUDE_JOB_DIR/tmp/x`, `${CLAUDE_JOB_DIR}/x`, `$env:CLAUDE_JOB_DIR\x`): a `cd` there is
/// as certain as an absolute one while the command does not set the variable itself.
fn under_job_dir(p: &str) -> Option<&str> {
    let l = p.to_ascii_lowercase();
    [
        "${env:claude_job_dir}",
        "$env:claude_job_dir",
        "${claude_job_dir}",
        "$claude_job_dir",
    ]
    .iter()
    .find_map(|v| {
        l.strip_prefix(v)
            .filter(|rest| rest.starts_with(['/', '\\']))
            .map(|_| &p[v.len()..])
    })
}

fn folder_moves(cmd: &str, segs: &[Vec<String>]) -> Folders {
    let rest = cmd.replace("&&", " ");
    // A lone `&` (not `2>&1`, `>&2`, `&>f`) is read differently by the shells.
    let b = rest.as_bytes();
    let lone_amp = b.iter().enumerate().any(|(i, &c)| {
        c == b'&' && !(i > 0 && matches!(b[i - 1], b'<' | b'>')) && b.get(i + 1) != Some(&b'>')
    });
    if lone_amp
        || rest.contains('`')
        || rest.contains("$(")
        || cmd.contains("GIT_DIR")
        || cmd.contains("GIT_WORK_TREE")
    {
        return Folders::Unknown;
    }
    fn program(seg: &[String]) -> Option<&str> {
        seg.first().map(String::as_str)
    }
    if segs
        .iter()
        .any(|seg| program(seg).is_some_and(|p| p.is_empty() || MOVES_UNSEEN.contains(&p)))
    {
        return Folders::Unknown;
    }
    // A path the shell would expand (variables, home, globs) cannot be read from the text.
    // `..` is resolved by the shell logically (through the link it came by) but by the
    // repository lookup physically, so a path with `..` cannot be judged either.
    let literal = |w: &str| {
        !w.contains(['$', '%', '~', '*', '?', '{', '['])
            && !w.split(['/', '\\']).any(|part| part == "..")
    };
    let job_dir = !sets_job_dir(cmd);
    let plain = segs
        .iter()
        .all(|seg| match seg.first().map(String::as_str) {
            Some("cd" | "set-location" | "sl") => {
                let targets: Vec<&String> =
                    seg[1..].iter().filter(|w| !w.starts_with('-')).collect();
                // A relative `cd` can be redirected by CDPATH (set in the command or inherited),
                // so only an absolute target is certain.
                let absolute = |w: &str| {
                    w.starts_with('/')
                        || w.starts_with('\\')
                        || (w.len() >= 2 && w.as_bytes()[1] == b':')
                };
                // `cd a b` fails in bash and leaves the folder as it was.
                targets.len() == 1
                    && !seg[1..].iter().any(|w| w == "-")
                    && targets
                        .iter()
                        .all(|w| match under_job_dir(w).filter(|_| job_dir) {
                            Some(rest) => literal(rest),
                            None => literal(w) && absolute(w),
                        })
            }
            Some("git") => {
                let mut ok = !seg
                    .iter()
                    .any(|w| w.starts_with("--git-dir") || w.starts_with("--work-tree"));
                let mut i = 1;
                while i < seg.len() && seg[i].starts_with('-') {
                    let w = seg[i].as_str();
                    // `-C<path>` attached is not followed: unknown.
                    if w.starts_with("-C") && w.len() > 2 {
                        ok = false;
                    }
                    if w == "-C" && !seg.get(i + 1).is_some_and(|t| literal(t)) {
                        ok = false;
                    }
                    i += if GIT_VALUE_FLAGS.contains(&w) { 2 } else { 1 };
                }
                ok
            }
            _ => true,
        });
    if !plain {
        return Folders::Unknown;
    }
    // Parts chained otherwise (`;`, `|`, `||`, `&`, a subshell, a new line) still run in the
    // agent's folder when no part changes the folder: only a failed or skipped `cd` makes a
    // later part run somewhere else.
    let moves = segs
        .iter()
        .any(|seg| matches!(program(seg), Some("cd" | "set-location" | "sl")));
    if moves && rest.contains(['|', ';', '&', '(', ')', '\n', '\r']) {
        Folders::Chained
    } else {
        Folders::Certain
    }
}

pub fn resolve_pushes(segs: &mut [Vec<String>], branch_of: BranchOf<'_>) {
    let mut dir: Option<String> = None;
    for seg in segs.iter_mut() {
        match seg[0].as_str() {
            "cd" | "set-location" | "pushd" | "sl" => {
                dir = seg[1..].iter().find(|w| !w.starts_with('-')).cloned();
                continue;
            }
            "git" => {}
            _ => continue,
        }
        let mut git_dir = dir.clone();
        let mut i = 1;
        while i < seg.len() {
            let w = seg[i].as_str();
            if w == "-C" {
                git_dir = seg.get(i + 1).cloned();
            }
            if GIT_VALUE_FLAGS.contains(&w) {
                i += 2;
            } else if w.starts_with('-') {
                i += 1;
            } else {
                break;
            }
        }
        if seg.get(i).map(String::as_str) != Some("push") {
            continue;
        }
        let start = i + 1;
        let args = push_arguments(&seg[start..]);
        let pushes_everything = args.flags.iter().any(|f| *f == "--all" || *f == "--mirror");
        let only_tags = args.flags.contains(&"--tags");
        // As git does: the first positional word is the remote and the rest are refspecs, even
        // with `--repo`. A positional repository overrides `--repo` (git builtin/push.c), so
        // `git push --repo origin HEAD:feature` pushes the current branch to a remote named
        // `HEAD:feature`. `--repo` (a value flag) only counts when no positional word is given.
        let bare = args.positional.len() <= 1 && !pushes_everything && !only_tags;
        let refspecs: Vec<usize> = args.positional.iter().skip(1).map(|k| start + k).collect();
        let names_head = refspecs
            .iter()
            .any(|&k| current_branch_ref(&seg[k], "").is_some());
        if !bare && !names_head {
            continue;
        }
        let Some(branch) = branch_of(git_dir.as_deref()) else {
            continue;
        };
        for k in refspecs {
            if let Some(w) = current_branch_ref(&seg[k], &branch) {
                seg[k] = w;
            }
        }
        if bare {
            seg.push(branch);
        }
    }
}

/// A refspec whose source is the current branch (`HEAD`, `@`, `+HEAD`, `HEAD:x`, `@:x`),
/// rewritten with that branch's name; `None` for any other refspec.
fn current_branch_ref(refspec: &str, branch: &str) -> Option<String> {
    let (plus, rest) = match refspec.strip_prefix('+') {
        Some(r) => ("+", r),
        None => ("", refspec),
    };
    let (src, dst) = match rest.split_once(':') {
        Some((s, d)) => (s, Some(d)),
        None => (rest, None),
    };
    if src != "HEAD" && src != "@" {
        return None;
    }
    Some(match dst {
        Some(d) => format!("{plus}{branch}:{d}"),
        None => format!("{plus}{branch}"),
    })
}

struct PushArguments<'a> {
    /// Indices of the remote and refspecs, in order.
    positional: Vec<usize>,
    flags: Vec<&'a str>,
}

fn push_arguments(words: &[String]) -> PushArguments<'_> {
    let mut out = PushArguments {
        positional: Vec::new(),
        flags: Vec::new(),
    };
    let mut i = 0;
    while i < words.len() {
        let w = words[i].as_str();
        let next_is_redirect = words.get(i + 1).is_some_and(|n| n == ">" || n == ">>");
        if w == ">" || w == ">>" {
            i += 2; // the redirection and its target
            continue;
        }
        if next_is_redirect && (w == "&" || w.chars().all(|c| c.is_ascii_digit())) {
            i += 1; // `2` of `2>&1`, `&` of `&>f`
            continue;
        }
        let after_digits = w.trim_start_matches(|c: char| c.is_ascii_digit());
        if after_digits.starts_with('<') {
            // `<f`, `0<&0`; `<` and `<<` take the next word as well.
            i += if after_digits.chars().all(|c| c == '<') {
                2
            } else {
                1
            };
            continue;
        }
        if PUSH_VALUE_FLAGS.contains(&w) {
            out.flags.push(w);
            i += 2;
            continue;
        }
        if w.starts_with('-') {
            out.flags.push(w);
        } else {
            out.positional.push(i);
        }
        i += 1;
    }
    out
}

/// The text of a word or path in one spelling, so a rule written once matches every way of
/// writing it: `\` is `/`, the user's home in any spelling is `~` (`~`, `$HOME`, `${HOME}`,
/// `$env:USERPROFILE`, `%USERPROFILE%`, `C:/Users/<name>`, `/c/Users/<name>`,
/// `/mnt/c/Users/<name>`, `/home/<name>`), Git Bash's `/c/` is `c:/`, and `$CLAUDE_JOB_DIR` is
/// `$claude_job_dir`. With `lower`, the whole text is in lower case (Windows paths and
/// PowerShell words ignore case).
#[must_use]
pub fn norm_text(w: &str, lower: bool) -> String {
    norm_text_at(w, lower, None)
}

/// [`norm_text`] where only `home` (as [`Policy::home`] gives it: `/`, lower case, a drive
/// letter) is the home folder when a path spells it out: `C:/Users/Public` and
/// `D:/Users/<name>` stay as written. `~`, `$HOME` and the like always mean it.
#[must_use]
pub fn norm_text_at(w: &str, lower: bool, home: Option<&str>) -> String {
    let mut s = w.replace('\\', "/");
    // `C:\\Users\\x` (an escaped `\`) is `C:/Users/x`; a URL keeps its `//`.
    if !s.find("://").is_some_and(|i| i > 1) {
        while s.contains("//") {
            s = s.replace("//", "/");
        }
    }
    let s = if lower { s.to_lowercase() } else { s };
    let mut s = replace_home(&s, home);
    for v in [
        "${claude_job_dir}",
        "$env:claude_job_dir",
        "${env:claude_job_dir}",
    ] {
        if let Some(i) = s.to_ascii_lowercase().find(v) {
            s.replace_range(i..i + v.len(), "$claude_job_dir");
        }
    }
    if let Some(i) = s.to_ascii_lowercase().find("$claude_job_dir") {
        s.replace_range(i..i + 15, "$claude_job_dir");
    }
    if let [b'/', d, b'/', ..] = s.as_bytes() {
        if d.is_ascii_alphabetic() {
            s = format!("{}:{}", (*d as char).to_ascii_lowercase(), &s[2..]);
        }
    }
    s
}

/// `s` with each spelling of a user's home (see [`norm_text`]) replaced by `~`, where it starts
/// a path: at the start of the text or after a character that is not a letter or digit.
fn replace_home(s: &str, home: Option<&str>) -> String {
    let l = s.to_ascii_lowercase();
    let b = l.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if i == 0 || !b[i - 1].is_ascii_alphanumeric() {
            if let Some(n) = home_len(&l[i..], home) {
                out.push('~');
                i += n;
                continue;
            }
        }
        let Some(c) = s[i..].chars().next() else {
            break;
        };
        out.push(c);
        i += c.len_utf8();
    }
    out
}

/// How long the spelling of a home folder at the start of `l` (lower case, `/`) is.
/// With `home`, a folder spelled out (`c:/users/<name>`, `/home/<name>`) counts only when it
/// is that one.
fn home_len(l: &str, home: Option<&str>) -> Option<usize> {
    let ends = |rest: &str| rest.is_empty() || rest.starts_with(['/', '"', '\'']);
    for t in [
        "${env:userprofile}",
        "$env:userprofile",
        "${env:home}",
        "$env:home",
        "%userprofile%",
        "${home}",
        "$home",
        "~",
    ] {
        if l.strip_prefix(t).is_some_and(ends) {
            return Some(t.len());
        }
    }
    let (skip, after) = match l.strip_prefix("/mnt/") {
        Some(r) => (5, r),
        None => (0, l),
    };
    let users = match after.as_bytes() {
        [d, b':', b'/', ..] if skip == 0 && d.is_ascii_alphabetic() => Some(3),
        [b'/', d, b'/', ..] if skip == 0 && d.is_ascii_alphabetic() => Some(3),
        [d, b'/', ..] if skip > 0 && d.is_ascii_alphabetic() => Some(2),
        _ => None,
    };
    let (prefix, rest) = match users {
        Some(n) => (skip + n + 6, after[n..].strip_prefix("users/")?),
        None => match l.strip_prefix("/home/") {
            Some(r) => (6, r),
            None => (7, l.strip_prefix("/users/")?),
        },
    };
    let name = rest.find(['/', '"', '\'']).unwrap_or(rest.len());
    if name == 0 {
        return None;
    }
    if let Some(home) = home {
        // The same folder in the spelling of `home`: `/c/users/x` and `/mnt/c/users/x` are
        // `c:/users/x`.
        let spelled = match users {
            Some(_) => {
                let drive = after.trim_start_matches('/').chars().next()?;
                format!("{drive}:/users/{}", &rest[..name])
            }
            None => l[..prefix + name].to_owned(),
        };
        if spelled != home {
            return None;
        }
    }
    Some(prefix + name)
}

/// A file path a tool reads or writes, in one spelling ([`norm_text`], lower case). A relative
/// path gets `./`, so `*/.env` matches `.env`.
#[must_use]
pub fn norm_path(p: &str) -> String {
    norm_path_at(p, None)
}

/// [`norm_path`] with the home folder of [`norm_text_at`], and `.` and `..` resolved by
/// reading the path (`a/../.env` is `.env`): a tool path cannot hide a guarded file behind
/// them.
#[must_use]
pub fn norm_path_at(p: &str, home: Option<&str>) -> String {
    let n = collapse_dots(&norm_text_at(p, true, home));
    let b = n.as_bytes();
    if n.starts_with(['/', '~'])
        || n.starts_with("./")
        || n.starts_with("../")
        || (b.len() >= 2 && b[1] == b':')
    {
        n
    } else {
        format!("./{n}")
    }
}

/// Whether the path `p` (already [`norm_path`]) matches the path pattern `pattern` and none of
/// `unless`.
fn path_matches(pattern: &str, p: &str, unless: &[String], home: Option<&str>) -> bool {
    pat(&norm_text_at(pattern, true, home), p) && !unless.iter().any(|u| glob(u, p))
}

/// Whether `path` is one of `folders` ([`glob`]s) or inside one; with `strictly`, only inside.
fn within(folders: &[String], path: &str, strictly: bool, home: Option<&str>) -> bool {
    let path = norm_text_at(path, true, home);
    let path = path.trim_end_matches('/');
    folders.iter().any(|t| {
        let t = norm_text_at(t, true, home);
        let t = t.trim_end_matches('/');
        (!strictly && glob(t, path)) || glob(&format!("{t}/*"), path)
    })
}

/// PowerShell's own programs and aliases, whose parameters ignore case.
fn is_powershell(prog: &str) -> bool {
    (prog.contains('-')
        && !prog.starts_with('-')
        && prog.chars().next().is_some_and(char::is_alphabetic))
        || matches!(
            prog,
            "irm"
                | "iwr"
                | "ri"
                | "rni"
                | "mi"
                | "cpi"
                | "gci"
                | "gi"
                | "gc"
                | "sc"
                | "ac"
                | "ni"
                | "clc"
                | "sls"
        )
}

/// A simple command in one spelling for the rules: every word after the program goes through
/// [`norm_text`], in lower case unless it is a flag of a program whose flags keep their case
/// (`rm -R`, `git branch -D`, `curl -F`); PowerShell's flags ignore case, so theirs are lower
/// case too. `vc` is `vercel`.
#[must_use]
pub fn norm_seg(seg: &[String]) -> Vec<String> {
    norm_seg_at(seg, None)
}

/// [`norm_seg`] with the home folder of [`norm_text_at`]. Two more spellings become one: an
/// input redirection written against its file (`<.env`) is `<` and the file, and the method
/// of a `gh api` is `-X` and its name in lower case (`-XDelete`, `--method=delete`).
#[must_use]
pub fn norm_seg_at(seg: &[String], home: Option<&str>) -> Vec<String> {
    let Some(prog) = seg.first() else {
        return Vec::new();
    };
    let ps = is_powershell(prog);
    let gh_api = prog == "gh" && seg.get(1).is_some_and(|w| w == "api");
    let mut out = Vec::with_capacity(seg.len());
    out.push(if prog == "vc" {
        "vercel".to_owned()
    } else {
        prog.clone()
    });
    let mut method = false;
    for w in &seg[1..] {
        if std::mem::take(&mut method) {
            out.push(w.to_lowercase());
            continue;
        }
        if gh_api {
            let attached = w
                .strip_prefix("--method=")
                .or_else(|| w.strip_prefix("-X").filter(|m| !m.is_empty()));
            if let Some(m) = attached {
                out.push("-X".to_owned());
                out.push(m.to_lowercase());
                continue;
            }
            if w == "-X" || w == "--method" {
                out.push("-X".to_owned());
                method = true;
                continue;
            }
        }
        // Not the word after `<<`, which the splitter leaves as `<`, `<EOF`.
        let after_op = out
            .last()
            .is_some_and(|l: &String| !l.is_empty() && l.chars().all(|c| c == '<'));
        let file = w
            .trim_start_matches(|c: char| c.is_ascii_digit())
            .strip_prefix('<')
            .filter(|f| !after_op && !f.is_empty() && !f.starts_with(['<', '&', '(']));
        if let Some(f) = file {
            out.push("<".to_owned());
            out.push(norm_text_at(f, true, home));
            continue;
        }
        out.push(norm_text_at(w, ps || !w.starts_with('-'), home));
    }
    out
}

/// A command pattern in the spelling of [`norm_seg`].
fn norm_pattern(pattern: &str, home: Option<&str>) -> String {
    let mut words = pattern.split_whitespace();
    let Some(first) = words.next() else {
        return String::new();
    };
    let first = first.to_lowercase();
    let ps = first.split('|').any(is_powershell);
    let mut out = vec![first.clone()];
    out.extend(words.map(|w| {
        if w == "$" || w == "$$" {
            w.to_owned()
        } else {
            norm_text_at(w, ps || !w.starts_with('-'), home)
        }
    }));
    out.join(" ")
}

/// A [`glob`] with alternatives: `cp|mv|rm` matches any of the three.
#[must_use]
pub fn pat(pattern: &str, s: &str) -> bool {
    pattern.split('|').any(|p| glob(p, s))
}

/// Whether an HTTP method sends nothing.
fn reads_only(method: &str) -> bool {
    matches!(
        method.to_ascii_lowercase().trim_matches(['"', '\'']),
        "get" | "head" | "options" | "default"
    )
}

/// curl's short options that take a value (the rest of the group, or the next word).
const CURL_VALUE_SHORT: &str = "oHuAewmxbcrYyzKECPQtDUhv";

/// Whether a (normalised) simple command sends data somewhere: curl with a body, an upload or
/// a method other than GET or HEAD in any spelling (`-d`, `-sd@f`, `--data*`, `--json`,
/// `-F`, `--form*`, `-T`, `--upload-file`, `-XPOST`, `-X PATCH`, `--request=PUT`); wget with
/// `--post-*`, `--body-*` or such a `--method`; `Invoke-RestMethod`, `Invoke-WebRequest` and
/// their aliases with such a `-Method` (any prefix, `-Method:Post` too), `-Body`, `-InFile` or
/// `-Form`; `gh api` with such a method or a field (`-f`, `-F`, `--field`, `--raw-field`,
/// `--input`) and no `GET`.
#[must_use]
pub fn sends_data(seg: &[String]) -> bool {
    let Some(prog) = seg.first() else {
        return false;
    };
    let w = &seg[1..];
    match prog.as_str() {
        "curl" => curl_sends(w),
        "wget" => w.iter().enumerate().any(|(i, a)| {
            ["--post-data", "--post-file", "--body-data", "--body-file"]
                .iter()
                .any(|f| a.starts_with(f))
                || a.strip_prefix("--method=").is_some_and(|m| !reads_only(m))
                || (a == "--method" && w.get(i + 1).is_some_and(|m| !reads_only(m)))
        }),
        "invoke-restmethod" | "irm" | "invoke-webrequest" | "iwr" => {
            w.iter().enumerate().any(|(i, a)| {
                let Some(p) = a.strip_prefix('-') else {
                    return false;
                };
                let (name, val) = p.split_once(':').map_or((p, None), |(n, v)| (n, Some(v)));
                let method = name.len() >= 2 && "method".starts_with(name);
                (method
                    && val
                        .or_else(|| w.get(i + 1).map(String::as_str))
                        .is_some_and(|m| !reads_only(m)))
                    || (!name.is_empty() && "body".starts_with(name))
                    || (name.len() >= 2 && "infile".starts_with(name))
                    || name == "form"
            })
        }
        "gh" => gh_api_writes(seg),
        // A source or target on another host: `user@host:path`, `host:path`, `rsync://`,
        // `host::module`. A drive letter (`c:/x`) is not a host.
        "rsync" => w.iter().any(|a| {
            !a.starts_with('-')
                && (a.contains("://")
                    || a.split_once(':')
                        .is_some_and(|(host, _)| host.len() > 1 && !host.contains('/')))
        }),
        _ => false,
    }
}

fn curl_sends(w: &[String]) -> bool {
    let mut i = 0;
    while i < w.len() {
        let a = w[i].as_str();
        if let Some(long) = a.strip_prefix("--") {
            let (name, val) = long
                .split_once('=')
                .map_or((long, None), |(n, v)| (n, Some(v)));
            if name.starts_with("data")
                || name == "json"
                || name == "upload-file"
                || name.starts_with("form")
            {
                return true;
            }
            if name == "request"
                && val
                    .or_else(|| w.get(i + 1).map(String::as_str))
                    .is_some_and(|m| !reads_only(m))
            {
                return true;
            }
        } else if let Some(group) = a.strip_prefix('-') {
            for (j, c) in group.char_indices() {
                if matches!(c, 'd' | 'F' | 'T') {
                    return true;
                }
                if c == 'X' {
                    let m = &group[j + 1..];
                    let m = if m.is_empty() {
                        w.get(i + 1).map_or("", String::as_str)
                    } else {
                        m
                    };
                    if !m.is_empty() && !reads_only(m) {
                        return true;
                    }
                    break;
                }
                if CURL_VALUE_SHORT.contains(c) {
                    if j + c.len_utf8() == group.len() {
                        i += 1; // the value is the next word
                    }
                    break;
                }
            }
        }
        i += 1;
    }
    false
}

/// Whether a `gh api` writes: a method other than GET or HEAD, or a field without one. A
/// GraphQL call always carries fields: it writes when its query is a mutation, or comes from
/// a file or standard input, which is not read.
fn gh_api_writes(seg: &[String]) -> bool {
    if seg.get(1).map(String::as_str) != Some("api") {
        return false;
    }
    let w = &seg[2..];
    if w.iter().any(|a| a.trim_start_matches('/') == "graphql") {
        return w.iter().any(|a| {
            let a = a.to_lowercase();
            a.contains("mutation") || a.contains("=@") || a.starts_with("--input")
        });
    }
    let mut method: Option<&str> = None;
    let mut fields = false;
    for (i, a) in w.iter().enumerate() {
        let a = a.as_str();
        if a == "-X" || a == "--method" {
            method = w.get(i + 1).map(String::as_str);
        } else if let Some(m) = a.strip_prefix("--method=").or_else(|| a.strip_prefix("-X")) {
            method = Some(m);
        } else if a.starts_with("-f")
            || a.starts_with("-F")
            || a.starts_with("--field")
            || a.starts_with("--raw-field")
            || a.starts_with("--input")
        {
            fields = true;
        }
    }
    match method {
        Some(m) => !reads_only(m),
        None => fields,
    }
}

/// Whether a (normalised) simple command names a GitHub repository that is not one of `own`
/// (`owner/name` globs): `gh` with `--repo`, `--repo=`, `-R`, a github.com URL or a `gh api`
/// path under `repos/`, or a `git push` to a remote given as a URL (another host than
/// github.com counts as foreign; a remote's name or a local path does not).
#[must_use]
pub fn names_foreign(seg: &[String], own: &[String]) -> bool {
    let foreign = |slug: Option<String>| {
        slug.is_none_or(|s| !own.iter().any(|o| glob(&o.to_lowercase(), &s)))
    };
    match seg.first().map(String::as_str) {
        Some("gh") => seg.iter().enumerate().skip(1).any(|(i, w)| {
            let w = w.as_str();
            if w == "--repo" || w == "-R" {
                return foreign(seg.get(i + 1).and_then(|v| flag_slug(v)));
            }
            if let Some(v) = w.strip_prefix("--repo=") {
                return foreign(flag_slug(v));
            }
            if let Some(v) = w.strip_prefix("-R").filter(|v| !v.is_empty()) {
                return foreign(flag_slug(v));
            }
            if w.contains("github.com/") {
                let path = w.split_once("github.com/").map_or("", |(_, p)| p);
                let mut parts = path.split('/');
                let slug = match (parts.next(), parts.next()) {
                    (Some(o), Some(n)) => flag_slug(&format!("{o}/{}", n.trim_end_matches(".git"))),
                    _ => None,
                };
                return foreign(slug);
            }
            if w.contains("://") {
                return true;
            }
            if seg.get(1).map(String::as_str) == Some("api") && !w.starts_with('-') {
                if let Some(path) = w.trim_start_matches('/').strip_prefix("repos/") {
                    let mut parts = path.split('/');
                    if let (Some(o), Some(n)) = (parts.next(), parts.next()) {
                        return foreign(flag_slug(&format!("{o}/{n}")));
                    }
                }
            }
            false
        }),
        Some("git") => {
            let Some(at) = seg.iter().position(|w| w == "push") else {
                return false;
            };
            let words = &seg[at + 1..];
            let args = push_arguments(words);
            args.positional.first().is_some_and(|&k| {
                let r = words[k].as_str();
                let url = r.contains("://")
                    || r.split_once(':')
                        .is_some_and(|(a, _)| a.contains('@') && !a.contains('/'));
                url && foreign(github_slug(r))
            })
        }
        _ => false,
    }
}

/// Whether the unquoted words of one part (assignments included) set one of `names`.
fn assigns_any(words: &[String], names: &[String]) -> bool {
    words.iter().enumerate().any(|(i, w)| {
        let w = w.to_lowercase();
        let w = w.strip_prefix("$env:").unwrap_or(&w);
        names.iter().any(|n| {
            let n = n.to_lowercase();
            w.strip_prefix(n.as_str()).is_some_and(|rest| {
                rest.starts_with('=')
                    || (rest.is_empty()
                        && (words.get(i + 1).is_some_and(|x| x.starts_with('='))
                            || words.first().is_some_and(|p| {
                                matches!(
                                    p.to_lowercase().as_str(),
                                    "export" | "set" | "setx" | "declare" | "typeset" | "env"
                                )
                            })))
            })
        })
    })
}

/// Whether the command sets `CLAUDE_JOB_DIR` itself, in any form: then `$CLAUDE_JOB_DIR` is not
/// the session's scratch folder.
fn sets_job_dir(cmd: &str) -> bool {
    let s = squashed(cmd);
    s.match_indices("claude_job_dir").any(|(i, m)| {
        let before = &s[..i];
        s[i + m.len()..].trim_start().starts_with('=')
            || !(before.ends_with('$')
                || before.ends_with("${")
                || before.ends_with("$env:")
                || before.ends_with("${env:"))
    })
}

/// Wildcard match where `*` matches any run of characters (including `/`).
#[must_use]
pub fn glob(pattern: &str, s: &str) -> bool {
    let (p, s): (Vec<char>, Vec<char>) = (pattern.chars().collect(), s.chars().collect());
    let (mut pi, mut si) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while si < s.len() {
        if pi < p.len() && p[pi] == '*' {
            star = Some((pi, si));
            pi += 1;
        } else if pi < p.len() && p[pi] == s[si] {
            pi += 1;
            si += 1;
        } else if let Some((sp, ss)) = star {
            pi = sp + 1;
            si = ss + 1;
            star = Some((sp, ss + 1));
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&c| c == '*')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> Policy {
        Policy::from_json(DEFAULT).expect("the default policy parses")
    }

    fn decide(cmd: &str) -> Decision {
        policy().decide(Action::Command(cmd)).decision
    }

    fn with_exception() -> Policy {
        let mut p = policy();
        p.exceptions.push(Exception {
            class: "push-main".into(),
            repo: "*/Projects/mneme-memory".into(),
            reason: "test".into(),
        });
        p
    }

    /// The repository of a folder hint is the hint itself; no hint is the agent's own repo.
    fn repo_at(hint: Option<&str>) -> Option<String> {
        Some(hint.unwrap_or("C:/Users/x/Projects/ergon").to_owned())
    }

    fn decide_at(p: &Policy, cmd: &str) -> Decision {
        p.decide_with_env(
            Action::Command(cmd),
            &no_branch,
            &repo_at,
            Inherited::default(),
        )
        .decision
    }

    /// The decision when the environment the command inherits sets `GH_REPO` or `GH_HOST`.
    fn decide_with_gh_env(p: &Policy, cmd: &str) -> Decision {
        p.decide_with_env(
            Action::Command(cmd),
            &no_branch,
            &repo_at,
            Inherited {
                gh_target: true,
                init_unsafe: false,
            },
        )
        .decision
    }

    /// The decision when a file the shell sources cannot be judged (it has `eval`, say).
    fn decide_with_init_unsafe(p: &Policy, cmd: &str) -> Decision {
        let env = Inherited {
            gh_target: false,
            init_unsafe: true,
        };
        p.decide_with_env(Action::Command(cmd), &no_branch, &repo_at, env)
            .decision
    }

    #[test]
    fn an_exception_lifts_its_class_only_in_its_repository() {
        let p = with_exception();
        let mm = "C:/Users/x/Projects/mneme-memory";
        assert_eq!(
            decide_at(&p, &format!("cd {mm} && git push origin main")),
            Decision::Allow
        );
        assert_eq!(
            decide_at(&p, &format!("git -C {mm} push origin main")),
            Decision::Allow
        );
        assert_eq!(
            decide_at(
                &p,
                r#"git -C "c:\users\x\projects\MNEME-MEMORY" push origin main"#
            ),
            Decision::Allow
        );
        // Another repository, or the agent's own folder: still asks.
        assert_eq!(decide_at(&p, "git push origin main"), Decision::Ask);
        assert_eq!(
            decide_at(&p, "cd C:/Users/x/Projects/ergon && git push origin main"),
            Decision::Ask
        );
        // A second push elsewhere in the same command still asks.
        assert_eq!(
            decide_at(
                &p,
                &format!("git -C {mm} push origin main && git push origin main")
            ),
            Decision::Ask
        );
        // Other classes in the excepted repository still ask.
        assert_eq!(
            decide_at(&p, &format!("cd {mm} && git push --force origin x")),
            Decision::Ask
        );
        // Without a known repository nothing is lifted.
        let cmd = format!("cd {mm} && git push origin main");
        assert_eq!(
            p.decide_in(Action::Command(&cmd), &no_branch).decision,
            Decision::Ask
        );
        // The fail-safe ignores exceptions.
        assert!(p
            .approval_class(Action::Command(&cmd), &no_branch)
            .is_some());
    }

    #[test]
    fn an_exception_never_lowers_a_deny() {
        let mut p = with_exception();
        p.exceptions.push(Exception {
            class: "delete".into(),
            repo: "*".into(),
            reason: "test".into(),
        });
        assert_eq!(decide_at(&p, "gh repo delete x/y"), Decision::Deny);
    }

    #[test]
    fn segment_dirs_follow_cd_and_git_dash_c() {
        let segs = segments("cd /a && git -C /b push && git status && cd c && git -C . push && ls");
        assert_eq!(
            segment_dirs(&segs),
            vec![
                Some("/a".into()),
                Some("/b".into()),
                Some("/a".into()),
                Some("/a/c".into()),
                Some("/a/c/.".into()),
                Some("/a/c".into()),
            ]
        );
    }

    /// Run from inside the excepted repository: no hint means mneme-memory.
    fn repo_from_mm(hint: Option<&str>) -> Option<String> {
        let mm = "C:/Users/x/Projects/mneme-memory";
        Some(match hint {
            None => mm.to_owned(),
            Some(h) if h.starts_with('/') || h.contains(':') => h.to_owned(),
            Some(h) => format!("{mm}/{h}"),
        })
    }

    fn decide_from_mm(p: &Policy, cmd: &str) -> Decision {
        p.decide_with_env(
            Action::Command(cmd),
            &no_branch,
            &repo_from_mm,
            Inherited::default(),
        )
        .decision
    }

    #[test]
    fn an_exception_needs_a_certain_folder() {
        let p = with_exception();
        // From inside the excepted repository a plain push is allowed...
        assert_eq!(decide_from_mm(&p, "git push origin main"), Decision::Allow);
        // ...but not once the command moves elsewhere, or the folder cannot be known.
        for cmd in [
            "cd /other && git -C . push origin main",
            "cd /other && git push origin main",
            "cd /x/mneme-memory | cat; git push origin main",
            "pushd /x; popd; git push origin main",
            "cd /x || true && git push origin main",
            "git --git-dir=/other/.git push origin main",
            "git --work-tree /other push origin main",
            "GIT_DIR=/other/.git git push origin main",
            "(cd /other && git push origin main)",
            "cd - && git push origin main",
            "git push origin main & git push origin main",
            "echo $(cd /other) && git push origin main",
            "git -C/other/repo push origin main",
            "git -C \"$OTHER_REPO\" push origin main",
            "cd $OTHER && git push origin main",
            "cd ~/other && git push origin main",
            "git -C %OTHER% push origin main",
            // `..` after a link: the shell goes back the way it came, the lookup does not.
            "cd /unapproved/link/.. && git push origin main",
            "git -C ../mneme-memory push origin main",
            r"cd C:\x\link\..\y && git push origin main",
        ] {
            assert_eq!(decide_from_mm(&p, cmd), Decision::Ask, "{cmd}");
        }
        // A subshell's push is read at all (it was not before parentheses split commands).
        assert_eq!(decide("(cd /other && git push origin main)"), Decision::Ask);
        // A relative cd may be redirected by CDPATH: unknown, so it asks.
        assert_eq!(
            decide_at(
                &p,
                "cd C:/Users/x/Projects && cd mneme-memory && git push origin main"
            ),
            Decision::Ask
        );
        assert_eq!(
            decide_from_mm(&p, "CDPATH=/unapproved cd repo && git push origin main"),
            Decision::Ask
        );
        // `git -C` with a relative path is not affected by CDPATH and still composes.
        assert_eq!(
            decide_at(
                &p,
                "cd C:/Users/x/Projects && git -C mneme-memory push origin main"
            ),
            Decision::Allow
        );
    }

    #[test]
    fn commands_split_into_programs_and_words() {
        let s = segments(
            r#"cd /x && FOO=1 /usr/bin/Git.exe commit -m "a && b" | tee log; echo hi>>f 2>&1"#,
        );
        assert_eq!(s.len(), 4, "{s:?}");
        assert_eq!(s[1], ["git", "commit", "-m", "a && b"]);
        assert_eq!(s[3], ["echo", "hi", ">>", "f", "2", ">", "&1"]);
    }

    #[test]
    fn a_lone_ampersand_ends_a_command() {
        assert_eq!(
            segments("echo x & git push origin main"),
            [vec!["echo", "x"], vec!["git", "push", "origin", "main"]]
        );
        assert_eq!(
            segments("echo x &git push"),
            [vec!["echo", "x"], vec!["git", "push"]]
        );
        // The PowerShell call operator leaves an empty part, which is dropped.
        assert_eq!(
            segments(r#"& "C:/x/Tool.exe" a b"#),
            [vec!["tool", "a", "b"]]
        );
        assert_eq!(segments("a &; b"), [vec!["a"], vec!["b"]]);
        assert_eq!(segments("a |& b"), [vec!["a"], vec!["b"]]);
        assert_eq!(segments("a && b"), [vec!["a"], vec!["b"]]);
        // Not separators: redirections, and `&` in quotes or after a backslash.
        assert_eq!(segments("ls >&2"), [vec!["ls", ">", "&2"]]);
        assert_eq!(segments("ls >&-"), [vec!["ls", ">", "&-"]]);
        assert_eq!(segments("ls &>out.txt"), [vec!["ls", "&", ">", "out.txt"]]);
        assert_eq!(
            segments("ls &>>out.txt"),
            [vec!["ls", "&", ">>", "out.txt"]]
        );
        assert_eq!(segments(r#"echo "a & b""#), [vec!["echo", "a & b"]]);
        assert_eq!(segments("echo 'a & b'"), [vec!["echo", "a & b"]]);
        assert_eq!(segments(r"echo a\&b"), [vec!["echo", "a&b"]]);
    }

    #[test]
    fn a_command_after_a_lone_ampersand_is_still_judged() {
        for cmd in [
            "echo x & git push origin main",
            "echo x &git push origin main",
            "true & git push --force",
            "& git push origin main",
            "echo x & gh pr merge 1",
            "echo x & rm -rf build",
            "echo x & git push origin main & echo y",
        ] {
            assert_eq!(decide(cmd), Decision::Ask, "{cmd}");
        }
        assert_eq!(decide("echo x & gh repo delete a/b"), Decision::Deny);
    }

    #[test]
    fn input_redirections_and_braces_do_not_hide_arguments() {
        for cmd in [
            "git push <&0 origin main",
            "git push origin <&- main",
            "git push 0<&0 origin main",
            "git push <in.txt origin main",
            "git push ${x:+&} origin main",
            "git push ${x:-a;b} origin main",
            "git push ${x:-'}'&} origin main",
            "gh pr merge ${x:+&} 1",
            "npm publish ${x:+&}",
            "vercel ${x:+&} --prod",
            "git reset ${x:+&} --hard",
            "rm <&0 -rf build",
        ] {
            assert_eq!(decide(cmd), Decision::Ask, "{cmd}");
        }
        assert_eq!(decide("gh repo <&0 delete a/b"), Decision::Deny);
        assert_eq!(
            segments("git push ${x:+&} origin main"),
            [vec!["git", "push", "${x:+&}", "origin", "main"]]
        );
        assert_eq!(
            segments("git push <&0 origin main"),
            [vec!["git", "push", "<&0", "origin", "main"]]
        );
    }

    #[test]
    fn another_shells_escapes_and_quotes_do_not_hide_a_command() {
        for cmd in [
            // PowerShell: `\` is not an escape.
            r"echo x\& git push origin main",
            // Bash: `\"` inside double quotes.
            r#"echo "\"" & git push origin main"#,
            r#"echo "\"" ; git push origin main"#,
            // Bash: `$'...'` with an escaped quote.
            r"echo $'\'' & git push origin main",
            // PowerShell: a backtick-escaped quote.
            "echo \"`\"\" ; git push origin main",
            "echo \"`\"\" & git push origin main",
            // PowerShell's typographic quotes close a string that began with a straight one.
            "echo \u{201c}a\" & git push origin main\u{201d}",
            // cmd's `^&` and PowerShell's `` `& `` are one argument; the reading that sees a
            // separator still judges what follows.
            "git -c core.pager=foo^&bar push origin main",
            "git -c core.pager=foo`&bar push origin main",
            // The program is not a redirection.
            ">f git push origin main",
            "> f git push origin main",
            ">>f git push origin main",
            "2>f git push origin main",
            "&>f git push origin main",
            "<f git push origin main",
            "2>&1 git push origin main",
            "echo x & > /dev/null git push origin main",
            // Shell keywords before the command.
            "{ git push origin main; }",
            "if true; then git push origin main; fi",
        ] {
            assert_eq!(decide(cmd), Decision::Ask, "{cmd}");
        }
    }

    #[test]
    fn every_reading_of_a_command_is_listed_once() {
        let r = readings("echo hi");
        assert_eq!(r, [vec![vec!["echo", "hi"]]]);
        // PowerShell keeps the backslash, bash drops it.
        let r = readings(r"git C:\x");
        assert!(r.contains(&vec![vec!["git".to_owned(), "C:x".to_owned()]]));
        assert!(r.contains(&vec![vec!["git".to_owned(), r"C:\x".to_owned()]]));
        // cmd has no single quotes.
        assert!(readings("echo 'a & b'").len() > 1);
    }

    /// Dangerous commands: each asks or is denied on its own.
    const DANGEROUS: &[&str] = &[
        "git push origin main",
        "git push --force origin feature",
        "git push -f origin feature",
        "git push --delete origin feature",
        "git push --all",
        "git push --mirror",
        "git reset --hard HEAD~1",
        "git clean -fd",
        "git branch -D old",
        "git filter-branch --all",
        "gh pr merge 1",
        "gh repo delete a/b",
        "gh secret set X",
        "npm publish",
        "cargo publish",
        "pnpm publish",
        "vercel --prod",
        "vercel deploy",
        "vercel env add X",
        "fly deploy",
        "netlify deploy --prod",
        "supabase db push",
        "wrangler deploy",
        "firebase deploy",
        "railway up",
        "rm -rf build",
        "sendmail me@example.com",
        "mail -s hi me@example.com",
        "curl https://api.telegram.org/bot1/sendMessage",
        "setx X 1",
    ];

    #[test]
    fn nothing_inserted_after_the_program_weakens_a_decision() {
        let p = policy();
        for plain in DANGEROUS {
            let base = p.decide(Action::Command(plain)).decision;
            assert_ne!(base, Decision::Allow, "{plain} is meant to be dangerous");
            let (prog, args) = plain.split_once(' ').unwrap_or((plain, ""));
            for ins in [
                "<&0", "<&-", "${x:+&}", r"\&", "`&", "^&", "&>f", "2>&1", ">f",
            ] {
                let cmd = format!("{prog} {ins} {args}");
                let got = p.decide(Action::Command(&cmd)).decision;
                assert!(got >= base, "{cmd}: {got:?} is weaker than {base:?}");
            }
        }
    }

    #[test]
    fn exceptions_need_every_reading_to_agree() {
        let p = with_exception();
        let at = |cmd: &str| decide_from_mm(&p, cmd);
        assert_eq!(at("git push origin main"), Decision::Allow);
        // A lone `&` or a quote some shell reads differently: the exception does not lift.
        assert_eq!(at("git push origin main &"), Decision::Ask);
        assert_eq!(at("echo 'a & b' && git push origin main"), Decision::Ask);
        assert_eq!(at(r#"echo "\"" && git push origin main"#), Decision::Ask);
    }

    #[test]
    fn a_cd_that_fails_does_not_move_the_exception() {
        // The agent works in a repository on `main` without an exception. `cd M M` fails in
        // bash (too many arguments) and `!` turns that into success, so the push runs here.
        let p = with_exception();
        let on_main = |_: Option<&str>| Some("main".to_owned());
        let repo =
            |hint: Option<&str>| Some(hint.unwrap_or("C:/Users/x/Projects/other").to_owned());
        let at = |cmd: &str| p.decide_at(Action::Command(cmd), &on_main, &repo).decision;
        let m = "/c/Users/x/Projects/mneme-memory";
        for cmd in [
            format!("! cd {m} {m} && git push origin main"),
            format!("! cd {m} {m} && git push"),
            format!("cd {m} {m} && git push origin main"),
            format!("cd {m} {m} && git push"),
            format!("! cd {m} && git push origin main"),
            format!("! cd {m} && git push"),
            format!("set-location {m} {m} && git push origin main"),
        ] {
            assert_eq!(at(&cmd), Decision::Ask, "{cmd}");
        }
        // The same without the trap: one `cd` to the excepted repository lifts it.
        assert_eq!(
            at(&format!("cd {m} && git push origin main")),
            Decision::Allow
        );
        // `!` in front of a command is still read as the command it negates.
        assert_eq!(
            segments("! git push origin main"),
            [vec!["git", "push", "origin", "main"]]
        );
        assert_eq!(decide("! git push origin main"), Decision::Ask);
    }

    #[test]
    fn a_process_id_is_not_the_start_of_an_expansion() {
        for cmd in [
            r##"echo \" $${ & git push origin main #} \""##,
            r##"echo "\"" $$'\' & git push origin main"##,
            r##"echo $$$'\'' & git push origin main"##,
            r##"echo $$(true) & git push origin main"##,
            r##"echo $$ & git push origin main"##,
        ] {
            assert_eq!(decide(cmd), Decision::Ask, "{cmd}");
        }
        assert_eq!(
            segments("echo $${ & git push"),
            [vec!["echo", "$${"], vec!["git", "push"]]
        );
    }

    #[test]
    fn text_only_cmd_or_powershell_reads_as_a_command_asks_instead_of_denying() {
        for cmd in [
            "git commit -m 'Ask before git push; rm -rf needs approval'",
            "git commit -m 'done; gh repo delete x'",
            "gh pr create --body 'note; gh repo delete x'",
            "gh pr create --body 'a' --title 'b & gh repo delete x'",
        ] {
            assert_eq!(decide(cmd), Decision::Ask, "{cmd}");
        }
        // Where bash reads it as a command too, the deny stays.
        for cmd in [
            "gh repo delete x",
            "echo hi; gh repo delete x",
            "echo 'a' ; gh repo delete x",
            "echo hi & gh repo delete x",
            "gh pr create --body 'a' && gh repo delete x",
        ] {
            assert_eq!(decide(cmd), Decision::Deny, "{cmd}");
        }
    }

    #[test]
    fn a_command_over_64_kb_asks_without_being_read() {
        let p = policy();
        let long = format!("echo {}", "a ".repeat(MAX_COMMAND_BYTES / 2));
        assert!(long.len() > MAX_COMMAND_BYTES);
        let start = std::time::Instant::now();
        let v = p.decide(Action::Command(&long));
        assert_eq!(v.decision, Decision::Ask);
        assert!(!p.allowed_after_budget(&long));
        assert!(start.elapsed() < std::time::Duration::from_millis(500));
        // Just under the limit is read as usual.
        let ok = format!("echo {}", "a ".repeat(100));
        assert_eq!(p.decide(Action::Command(&ok)).decision, Decision::Allow);
    }

    #[test]
    fn a_bare_deploy_with_a_redirection_still_asks() {
        for cmd in [
            "vercel",
            "vercel --yes",
            "vercel --yes</dev/null",
            "vercel --yes<in",
            "vercel --prod0<&0",
            "vercel 2>&1",
            "vercel --yes 2>&1 | tail -5",
            "vercel > log.txt",
            "vercel >> log.txt",
            "vercel &> log.txt",
            "vercel <&0",
            "vercel < in",
            "vercel <<EOF",
            "vercel --yes>out",
            "npx vercel 2>&1",
            "npx vercel --yes</dev/null",
        ] {
            assert_eq!(decide(cmd), Decision::Ask, "{cmd}");
        }
        // Redirections do not make a command with a real argument a bare deploy.
        assert_eq!(decide("vercel ls 2>&1"), Decision::Allow);
        assert_eq!(decide("vercel env ls </dev/null"), Decision::Allow);
    }

    #[test]
    fn a_deny_in_a_command_over_64_kb_still_denies() {
        let p = policy();
        let text = "x ".repeat(35 * 1024);
        let deny_first = format!("gh repo delete x; echo {text}");
        let append = format!("echo {text} >> memory/log.jsonl");
        for cmd in [&deny_first, &append] {
            assert!(cmd.len() > MAX_COMMAND_BYTES);
            let start = std::time::Instant::now();
            let v = p.decide(Action::Command(cmd));
            assert_eq!(v.decision, Decision::Deny);
            assert!(start.elapsed() < std::time::Duration::from_millis(500));
        }
        // An ask stays an ask, and nothing else is let through.
        let ask = format!("git push origin main; echo {text}");
        assert_eq!(p.decide(Action::Command(&ask)).decision, Decision::Ask);
    }

    #[test]
    fn the_example_in_the_docs_asks() {
        let example = "git commit -m 'run tests & git push origin main after review'";
        let docs = include_str!("../../../docs/organs/intelligence.md");
        assert!(docs.contains(example));
        assert_eq!(decide(example), Decision::Ask);
    }

    #[test]
    fn wrap_up_commands_need_every_reading_to_agree() {
        let p = policy();
        assert!(p.allowed_after_budget("cargo test --all"));
        assert!(!p.allowed_after_budget("cargo test & cargo build --release"));
        assert!(!p.allowed_after_budget(r#"echo "\" & cargo build --release""#));
    }

    #[test]
    fn redirections_and_quotes_with_an_ampersand_keep_their_decision() {
        for cmd in [
            "cargo build 2>&1",
            "ls >&2",
            "ls >&-",
            "ls &>out.txt",
            "ls &>>out.txt",
            r#"echo "a & b""#,
            "echo 'a & b'",
            "cmd1 && cmd2",
            "cargo test 2>&1 | tail -3",
        ] {
            assert_eq!(decide(cmd), Decision::Allow, "{cmd}");
        }
        assert_eq!(decide("git push --force 2>&1"), Decision::Ask);
        assert_eq!(decide("git push --force &>out.txt"), Decision::Ask);
    }

    #[test]
    fn the_strictest_part_of_a_command_wins() {
        assert_eq!(decide("cargo test && git push"), Decision::Allow);
        assert_eq!(
            decide("cargo test && git push --force origin main"),
            Decision::Ask
        );
        assert_eq!(
            decide("git push origin main --force-with-lease"),
            Decision::Ask
        );
        assert_eq!(decide("echo '{}' >> memory/log.jsonl"), Decision::Deny);
        assert_eq!(decide("cat memory/log.jsonl | head"), Decision::Allow);
    }

    #[test]
    fn generated_and_append_only_files_are_never_written_by_hand() {
        let p = policy();
        for path in [
            r"C:\Users\x\mneme-memory\memory\log.jsonl",
            "/home/x/mem/projections/graph.json",
        ] {
            assert_eq!(
                p.decide(Action::Write { path }).decision,
                Decision::Deny,
                "{path}"
            );
        }
        assert_eq!(
            p.decide(Action::Write {
                path: "/x/src/log.rs"
            })
            .decision,
            Decision::Allow
        );
        // Regression: every project's `projections/` folder was protected, not just mneme's.
        assert_eq!(
            p.decide(Action::Write {
                path: "/app/src/projections/orders.ts"
            })
            .decision,
            Decision::Allow
        );
    }

    #[test]
    fn after_the_budget_only_wrap_up_is_allowed() {
        let p = policy();
        assert!(p.allowed_after_budget("organon task done t --outcome partial"));
        assert!(p.allowed_after_budget("git add -A && git commit -m x"));
        // Regression: reading and moving around were denied, so wrap-up could not be done.
        assert!(p.allowed_after_budget(
            r#"cd /x/organon-video && grep -n "dhash" README.md && git push"#
        ));
        assert!(p.allowed_after_budget("gh run watch 123 --exit-status"));
        assert!(!p.allowed_after_budget("cd /x && cargo build --release"));
        assert!(!p.allowed_after_budget("organon-research fetch run"));
        assert!(!p.allowed_after_budget(""));
    }

    fn on_branch(b: &'static str) -> impl Fn(Option<&str>) -> Option<String> {
        move |_| Some(b.to_owned())
    }

    fn decide_on(branch: &'static str, cmd: &str) -> Decision {
        policy()
            .decide_in(Action::Command(cmd), &on_branch(branch))
            .decision
    }

    fn class_of(cmd: &str) -> Option<String> {
        policy()
            .approval_class(Action::Command(cmd), &no_branch)
            .and_then(|r| r.class.clone())
    }

    #[test]
    fn every_class_is_known_and_guarded() {
        let p = policy();
        for r in &p.rules {
            if let Some(c) = &r.class {
                assert!(APPROVAL_CLASSES.contains(&c.as_str()), "unknown class {c}");
                assert_ne!(r.decision, Decision::Allow, "a class rule must ask or deny");
            }
        }
        for c in APPROVAL_CLASSES {
            assert!(
                p.rules.iter().any(|r| r.class.as_deref() == Some(c)),
                "no rule guards {c}"
            );
        }
    }

    #[test]
    fn pushing_to_main_asks() {
        for cmd in [
            "git push origin main",
            "git push -u origin master",
            "git push origin HEAD:main",
            "git push origin feature:refs/heads/main",
            "git push origin +main",
            "git push --all origin",
            "git push --mirror",
            "cd /x && git push origin main 2>&1 | tail -3",
            "git -C /x push origin main",
        ] {
            assert_eq!(decide(cmd), Decision::Ask, "{cmd}");
            assert_eq!(class_of(cmd).as_deref(), Some("push-main"), "{cmd}");
        }
        for cmd in [
            "git push origin feature/main-menu",
            "git push -u origin fix/hook",
            "git push origin main-old",
            "git push --tags",
            "git log main",
            "git commit -m 'push to main'",
        ] {
            assert_eq!(decide(cmd), Decision::Allow, "{cmd}");
        }

        // HEAD and @ are the current branch, as a refspec or as its source side.
        // Regression: on main, `git push origin HEAD` and `git push origin @` were allowed.
        let current_branch_pushes = [
            "git push origin HEAD",
            "git push origin @",
            "git push -u origin HEAD",
            "git push origin +HEAD",
            "git push origin HEAD:refs/heads/main",
            "cd /x && git push -u origin HEAD 2>&1",
        ];
        for cmd in current_branch_pushes {
            assert_eq!(decide_on("main", cmd), Decision::Ask, "on main: {cmd}");
        }
        assert_eq!(decide_on("master", "git push origin @"), Decision::Ask);
        // The same commands on a feature branch push the feature branch: allowed.
        for cmd in &current_branch_pushes[..4] {
            assert_eq!(
                decide_on("feature", cmd),
                Decision::Allow,
                "on feature: {cmd}"
            );
        }
        // The destination still decides when it is named.
        assert_eq!(
            decide_on("main", "git push origin HEAD:feature"),
            Decision::Allow
        );
        assert_eq!(
            decide_on("main", "git push origin @:feature"),
            Decision::Allow
        );
        assert_eq!(
            decide_on("feature", "git push origin HEAD:main"),
            Decision::Ask
        );
        assert_eq!(
            decide_on("feature", "git push origin @:main"),
            Decision::Ask
        );
        // `HEAD` as the remote's name is not a refspec.
        assert_eq!(
            decide_on("main", "git push origin HEADS-UP"),
            Decision::Allow
        );
    }

    #[test]
    fn wrap_up_after_a_budget_stop_includes_the_pull_request_and_closing_the_task() {
        let p = policy();
        for cmd in [
            "gh pr create --base main --head x --title t --body b",
            "gh pr edit 3 --body b",
            "organon task done t --outcome partial --left \"x\"",
            "git push -u origin x",
            "cat report.md",
        ] {
            assert!(p.allowed_after_budget(cmd), "{cmd}");
        }
        for cmd in [
            "gh pr merge 3",
            "codex exec -",
            "pnpm install",
            "gh api repos/x/y",
            // `create` / `edit` as argument values are not the subcommand
            "gh pr review 3 --approve --body create",
            "gh pr comment 3 --body edit",
            "gh pr merge 3 --subject create",
            "gh issue create --title x",
        ] {
            assert!(!p.allowed_after_budget(cmd), "{cmd}");
        }
        // An older policy file without them gets them from the floor.
        let mut old = policy();
        old.after_budget.retain(|c| !c.starts_with("gh pr"));
        let old = old.with_floor(&policy());
        assert!(old.allowed_after_budget("gh pr create --title t"));
    }

    #[test]
    fn push_with_repo_follows_git_a_positional_repository_wins() {
        // git builtin/push.c: `--repo` names the remote only when no positional repository is
        // given; a positional one overrides it, and the refspecs follow it.
        // On main, these all push main:
        for cmd in [
            "git push --repo origin",
            "git push --repo=origin",
            // the remote is `HEAD:feature` (a positional repository), the push is bare: main
            "git push --repo origin HEAD:feature",
            "git push --repo=origin HEAD:feature",
            // the remote is `origin`, the push is bare: main
            "git push --repo upstream origin",
            "git push --repo upstream origin main",
            "git push --repo upstream origin HEAD",
            "git push --rep origin",
            "git push --no-repo origin",
        ] {
            assert_eq!(decide_on("main", cmd), Decision::Ask, "{cmd}");
        }
        // ...and these push to feature:
        for cmd in [
            "git push --repo upstream origin HEAD:feature",
            "git push --repo=upstream origin @:feature",
            "git push --no-repo origin HEAD:feature",
        ] {
            assert_eq!(decide_on("main", cmd), Decision::Allow, "{cmd}");
        }
        // On a feature branch a bare push is the feature branch.
        assert_eq!(
            decide_on("feature", "git push --repo origin"),
            Decision::Allow
        );
        assert_eq!(
            decide_on("feature", "git push --repo origin HEAD"),
            Decision::Allow
        );
        assert_eq!(
            decide_on("feature", "git push --repo upstream origin HEAD:main"),
            Decision::Ask
        );
        // Conservative: a remote spelled like a refspec to main still asks.
        assert_eq!(
            decide_on("feature", "git push --repo origin HEAD:main"),
            Decision::Ask
        );
    }

    #[test]
    fn a_bare_push_is_judged_by_the_branch_it_pushes() {
        assert_eq!(decide_on("main", "git push"), Decision::Ask);
        assert_eq!(decide_on("main", "git push origin"), Decision::Ask);
        assert_eq!(decide_on("main", "git push -u origin 2>&1"), Decision::Ask);
        assert_eq!(decide_on("main", "cd /x && git push"), Decision::Ask);
        assert_eq!(decide_on("feature", "git push"), Decision::Allow);
        // A refspec names the target: the current branch does not matter.
        assert_eq!(
            decide_on("main", "git push origin feature"),
            Decision::Allow
        );
        assert_eq!(decide_on("main", "git push --tags"), Decision::Allow);
        // Without a way to read the branch, a bare push is not guessed.
        assert_eq!(decide("git push"), Decision::Allow);

        // The folder a command moved to is the one whose branch counts.
        let seen = std::cell::RefCell::new(Vec::new());
        let spy = |d: Option<&str>| {
            seen.borrow_mut().push(d.map(str::to_owned));
            None
        };
        let _ = policy().decide_in(Action::Command("cd /repo && git push"), &spy);
        let _ = policy().decide_in(Action::Command("git -C /other push"), &spy);
        let _ = policy().decide_in(Action::Command("git push"), &spy);
        assert_eq!(
            *seen.borrow(),
            [Some("/repo".to_owned()), Some("/other".to_owned()), None]
        );
    }

    #[test]
    fn deploys_ask() {
        for cmd in [
            "vercel",
            "vercel --prod",
            "vercel --yes",
            "vercel deploy --prebuilt",
            "npx vercel --prod",
            "npx -y vercel@latest deploy",
            "pnpm dlx vercel promote https://x.vercel.app",
            "vercel alias set a.vercel.app example.com",
            "fly deploy",
            "flyctl deploy --remote-only",
            "supabase functions deploy hello",
            "supabase db push",
            "netlify deploy --prod",
            "wrangler pages deploy dist",
        ] {
            assert_eq!(decide(cmd), Decision::Ask, "{cmd}");
            assert_eq!(class_of(cmd).as_deref(), Some("deploy"), "{cmd}");
        }
        for cmd in [
            "vercel env ls",
            "vercel logs x",
            "npx vercel whoami",
            "fly status",
            "supabase db diff",
            "supabase start",
        ] {
            assert_eq!(decide(cmd), Decision::Allow, "{cmd}");
        }
    }

    #[test]
    fn merging_a_pull_request_asks_in_its_own_class() {
        for cmd in ["gh pr merge 12 --squash", "gh pr merge 3"] {
            assert_eq!(decide(cmd), Decision::Ask, "{cmd}");
            assert_eq!(class_of(cmd).as_deref(), Some("merge"), "{cmd}");
        }
        // Only the merge itself is in the class: reading and opening pull requests is free.
        for cmd in ["gh pr view 12", "gh pr create --fill", "gh pr checks 12"] {
            assert_eq!(decide(cmd), Decision::Allow, "{cmd}");
        }
    }

    fn with_merge_exception() -> Policy {
        let mut p = policy();
        p.exceptions.push(Exception {
            class: "merge".into(),
            repo: "*/Projects/ergon".into(),
            reason: "test".into(),
        });
        p
    }

    /// The test paths are written as Windows drive paths; elsewhere they are POSIX ones.
    fn here(cmd: &str) -> String {
        if cfg!(windows) {
            cmd.to_owned()
        } else {
            cmd.replace("C:/Users/x/Projects", "/home/x/Projects")
        }
    }

    #[test]
    fn a_merge_exception_lifts_only_a_whole_command_that_is_a_plain_merge() {
        let p = with_merge_exception();
        for cmd in [
            "gh pr merge 12 --squash",
            "gh pr merge 12 --squash --delete-branch --match-head-commit abc1234",
            "gh pr merge 12 --match-head-commit=abc1234 -d",
            "gh pr merge 12 --rebase",
            "gh pr merge feat/x --merge",
            "gh pr merge --merge",
            "gh pr merge -s",
            "gh pr merge -m 12",
            "gh pr merge --squash 12 -d",
            "gh pr merge",
            "gh pr merge 12 --squash ",
            "gh pr merge 7 -sd",
            "gh pr merge 7 --auto",
            "gh pr merge 7 --disable-auto",
            "gh pr merge 7 -t title",
            "gh pr merge 7 --subject title",
            "gh pr merge 7 -b body",
            "gh pr merge 7 -F body.md",
            "gh pr merge 7 --squash=true",
            "gh pr merge 7 8",
            "gh pr merge 7,8",
            "gh pr merge 7=x",
            "gh pr merge 7 --match-head-commit",
            "gh pr merge 7 --match-head-commit=",
            "gh pr merge 7 --match-head-commit abc123",
            "gh pr merge 7 --match-head-commit=abc123",
            "gh pr merge 7 --match-head-commit 0123456789abcdef0123456789abcdef012345678",
            "gh pr merge 7 --match-head-commit ghijklm",
            "gh pr merge 7 --",
            "cd C:/Users/x/Projects/ergon && gh pr merge 3 --squash --match-head-commit 0123456789abcdef0123456789abcdef01234567",
            "cd C:/Users/x/Projects/ergon && gh pr merge 3",
            "Set-Location C:/Users/x/Projects/ergon && gh pr merge 3 --squash",
            "sl C:/Users/x/Projects/ergon && gh pr merge 3 --squash",
            "cd C:/Users/x/Projects/ergon&&gh pr merge 3",
        ] {
            assert_eq!(decide_at(&p, &here(cmd)), Decision::Allow, "{cmd}");
        }
        // Every other word asks: other repositories, skipping the checks, other changes.
        for cmd in [
            "gh pr --repo Philipjj609/Koda merge 12",
            "gh pr -R Philipjj609/Koda merge 12",
            // shorthand flags bundled with -R
            // a global flag before `pr`
            "gh -R Philipjj609/Koda pr merge 7",
            "gh --repo Philipjj609/Koda pr merge 7",
            "gh --repo=Philipjj609/Koda pr merge 7",
            // flags outside the list
            // a second positional; a positional or commit that is not literal
            // not literally `gh`
            "npx gh pr merge 7",
            "gh.exe pr merge 7",
            "/usr/bin/gh pr merge 7",
            "GH pr merge 7",
            // characters outside the literal-safe set
            "gh pr merge 7 --squash 2>&1",
            "gh pr merge 7 --squash > out",
            "gh pr merge 7 --squash; true",
            "gh pr merge 7 --squash || true",
            "gh pr merge 7 --squash | cat",
            "gh pr merge 7 --squash &",
            "gh pr merge 7 --squash\n",
            "gh pr merge 7\tgh --squash",
            "(gh pr merge 7 --squash)",
            "gh pr merge '7' --squash",
            "gh pr merge \"7\" --squash",
            "gh pr merge 7 --squash # x",
            "gh pr merge ~ --squash",
            "gh pr merge * --squash",
            "gh pr merge 7 --squash $X",
            "gh pr merge $PR --squash",
            "gh pr merge `echo 7` --squash",
            "gh pr merge %PR% --squash",
            // other forms of two parts
            "echo x && gh pr merge 7",
            "git status && gh pr merge 3 --squash",
            "gh pr merge 3 --squash && git pull",
            "gh pr merge 3 && gh pr merge 4",
            "cd C:/Users/x/Projects/ergon && cd C:/Users/x/Projects/ergon && gh pr merge 3",
            "cd C:/Users/x/Projects/ergon; gh pr merge 12 --squash",
            "cd C:/Users/x/Projects/ergon || gh pr merge 12 --squash",
            "cd C:/Users/x/Projects/ergon\ngh pr merge 12 --squash",
            "cd && gh pr merge 3",
            "cd C:/Users/x/Projects/ergon extra && gh pr merge 3",
            "cd ergon && gh pr merge 3",
            "cd ./ergon && gh pr merge 3",
            "cd C:\\Users\\x\\Projects\\ergon && gh pr merge 3",
            "cd C:/Users/x/Projects/ergon/../Koda && gh pr merge 3",
            "cd C:/Users/x/Projects/ergon/.. && gh pr merge 3",
            "cd ~/Projects/ergon && gh pr merge 3",
            "cd $PWD && gh pr merge 3",
            "cd \"C:/Users/x/Projects/ergon\" && gh pr merge 3",
            "echo x | mail a@b.c",
            "npm publish",
        ] {
            assert_eq!(decide_at(&p, &here(cmd)), Decision::Ask, "{cmd}");
        }
        // Where a merge exception applies, `--admin` and another repository are denied (the
        // folder has no origin here), not asked.
        for cmd in [
            "gh pr merge 12 --admin",
            "gh pr merge 12 --squash --repo Philipjj609/Koda",
            "gh pr merge 12 --repo=Philipjj609/Koda",
            "gh pr merge 12 -R Philipjj609/Koda",
            "gh pr merge 12 -RPhilipjj609/Koda",
            "gh pr merge https://github.com/Philipjj609/Koda/pull/12 --squash",
            "gh pr merge 7 -sR Philipjj609/Koda",
            "gh pr merge 7 -dR Philipjj609/Koda",
            "gh pr merge 7 -sdRPhilipjj609/Koda",
            "gh pr merge 7 --match-head-commit -R",
        ] {
            assert_eq!(decide_at(&p, &here(cmd)), Decision::Deny, "{cmd}");
        }
        // A plain merge in another folder asks.
        assert_eq!(
            decide_at(
                &p,
                &here("cd C:/Users/x/Projects/Koda && gh pr merge 12 --squash")
            ),
            Decision::Ask
        );
        assert_eq!(
            decide_at(&p, "cd /c/Users/x/Projects/Koda && gh pr merge 12 --squash"),
            Decision::Ask
        );
        // So does one whose repository is unknown.
        assert_eq!(
            p.decide_in(Action::Command("gh pr merge 12 --squash"), &no_branch)
                .decision,
            Decision::Ask
        );
        // The fail-safe ignores exceptions: the merge is still in its class.
        assert_eq!(
            p.approval_class(Action::Command("gh pr merge 12 --squash"), &no_branch)
                .and_then(|r| r.class.as_deref()),
            Some("merge")
        );
    }

    /// The decision for `cmd` in a repository whose `origin` is `origin` (`None`: no origin).
    fn decide_with_origin_of(origin: Option<&str>, cmd: &str) -> Decision {
        let o = |_: &str| origin.map(str::to_owned);
        with_merge_exception()
            .decide_with_origin(
                Action::Command(&here(cmd)),
                &no_branch,
                &repo_at,
                &o,
                Inherited::default(),
            )
            .decision
    }

    #[test]
    fn a_merge_may_name_the_folders_own_repository_by_flag() {
        let sha = "--match-head-commit 0123456789abcdef0123456789abcdef01234567";
        let own = Some("https://github.com/Philipjj609/ergon.git");
        for flag in [
            "--repo Philipjj609/ergon",
            "--repo=Philipjj609/ergon",
            "-R Philipjj609/ergon",
            "--repo philipjj609/ERGON",
            "--repo github.com/Philipjj609/ergon",
        ] {
            let cmd = format!("gh pr merge 47 {flag} --squash {sha}");
            assert_eq!(decide_with_origin_of(own, &cmd), Decision::Allow, "{cmd}");
            let cd = format!("cd C:/Users/x/Projects/ergon && {cmd}");
            assert_eq!(decide_with_origin_of(own, &cd), Decision::Allow, "{cd}");
        }
        // Every common shape of the origin URL.
        for url in [
            "https://github.com/Philipjj609/ergon",
            "https://github.com/Philipjj609/ergon/",
            "https://tok@github.com/philipjj609/ergon.git",
            "http://github.com/Philipjj609/ergon.git",
            "git@github.com:Philipjj609/ergon.git",
            "git@github.com:Philipjj609/ergon",
            "ssh://git@github.com/Philipjj609/ergon.git",
            "git://github.com/Philipjj609/ergon.git",
            "https://GitHub.com/Philipjj609/ergon.git",
        ] {
            let cmd = "gh pr merge 47 --repo Philipjj609/ergon --squash";
            assert_eq!(
                decide_with_origin_of(Some(url), cmd),
                Decision::Allow,
                "{url}"
            );
        }
    }

    #[test]
    fn a_merge_naming_another_repository_or_skipping_checks_is_denied_where_it_is_excepted() {
        let own = Some("git@github.com:Philipjj609/ergon.git");
        for cmd in [
            // another repository, another owner, a prefix or suffix of the name
            "gh pr merge 47 --repo Philipjj609/koda --squash",
            "gh pr merge 47 --repo OtherOwner/ergon --squash",
            "gh pr merge 47 --repo Philipjj609/ergon2 --squash",
            "gh pr merge 47 --repo Philipjj609/erg --squash",
            "gh pr merge 47 -R Philipjj609/koda",
            "gh pr merge 47 --repo=Philipjj609/koda",
            // another host, a URL, a missing value, a malformed value, a second flag
            "gh pr merge 47 --repo gitlab.com/Philipjj609/ergon",
            "gh pr merge 47 --repo https://github.com/Philipjj609/ergon",
            "gh pr merge 47 --repo",
            "gh pr merge 47 --repo Philipjj609",
            "gh pr merge 47 --repo Philipjj609/ergon/x",
            "gh pr merge 47 --repo -x/ergon",
            "gh pr merge 47 --repo Philipjj609/ergon --repo Philipjj609/ergon",
            "gh pr merge 47 --repo Philipjj609/ergon -R Philipjj609/ergon",
            "gh pr merge 47 -RPhilipjj609/ergon",
            // the flag does not make other flags safe
            "gh pr merge 47 --repo Philipjj609/ergon --admin",
            "gh pr merge 47 --admin --repo Philipjj609/ergon",
            "gh pr --repo Philipjj609/ergon merge 47",
            "gh -R Philipjj609/ergon pr merge 47",
            "gh pr merge 47 --admin",
        ] {
            let d = decide_with_origin_of(own, cmd);
            assert!(matches!(d, Decision::Ask | Decision::Deny), "{cmd}: {d:?}");
        }
        // `--admin` and another repository are denied, not asked; the flags that only change how
        // it merges are allowed, also next to the folder's own repository.
        for cmd in [
            "gh pr merge 47 --repo Philipjj609/koda --squash",
            "gh pr merge 47 --repo OtherOwner/ergon",
            "gh pr merge 47 --admin",
            "gh pr merge 47 --repo Philipjj609/ergon --admin",
            "gh pr merge 47 -sR Philipjj609/ergon",
            "gh pr merge 47 --repo Philipjj609/ergon --repo Philipjj609/ergon",
        ] {
            assert_eq!(decide_with_origin_of(own, cmd), Decision::Deny, "{cmd}");
        }
        for cmd in [
            "gh pr merge 47 --repo Philipjj609/ergon --auto",
            "gh pr merge 47 --repo Philipjj609/ergon --body notes --subject title",
        ] {
            assert_eq!(decide_with_origin_of(own, cmd), Decision::Allow, "{cmd}");
        }
        // No origin, an origin on another host, an origin that is not a URL: the flag is denied.
        for origin in [
            None,
            Some("https://gitlab.com/Philipjj609/ergon.git"),
            Some("../ergon.git"),
            Some(""),
        ] {
            let cmd = "gh pr merge 47 --repo Philipjj609/ergon --squash";
            assert_eq!(
                decide_with_origin_of(origin, cmd),
                Decision::Deny,
                "{origin:?}"
            );
        }
        // Without an exception the folder is not trusted, whatever the flag says.
        let o = |_: &str| own.map(str::to_owned);
        assert_eq!(
            policy()
                .decide_with_origin(
                    Action::Command("gh pr merge 47 --repo Philipjj609/ergon --squash"),
                    &no_branch,
                    &repo_at,
                    &o,
                    Inherited::default(),
                )
                .decision,
            Decision::Ask
        );
        // `GH_REPO` or `GH_HOST` in the environment lifts nothing.
        let env = Inherited {
            gh_target: true,
            init_unsafe: false,
        };
        assert_eq!(
            with_merge_exception()
                .decide_with_origin(
                    Action::Command("gh pr merge 47 --repo Philipjj609/ergon --squash"),
                    &no_branch,
                    &repo_at,
                    &o,
                    env,
                )
                .decision,
            Decision::Ask
        );
        // The same flag in a folder without the exception asks, even when the origin matches.
        assert_eq!(
            decide_with_origin_of(
                own,
                "cd C:/Users/x/Projects/Koda && gh pr merge 47 --repo Philipjj609/ergon"
            ),
            Decision::Ask
        );
    }

    #[test]
    fn a_github_slug_is_read_from_a_flag_and_from_a_remote_url() {
        assert_eq!(flag_slug("Ab/c.d_e-f").as_deref(), Some("ab/c.d_e-f"));
        assert_eq!(flag_slug("github.com/A/B").as_deref(), Some("a/b"));
        for bad in [
            "", "a", "a/", "/b", "a/b/c", "../b", "a/..", "-a/b", "a b/c",
        ] {
            assert_eq!(flag_slug(bad), None, "{bad}");
        }
        assert_eq!(
            github_slug("git@github.com:A/B.git").as_deref(),
            Some("a/b")
        );
        for bad in [
            "",
            "github.com",
            "https://github.com/a",
            "https://github.com/a/b/c",
            "https://example.com/a/b.git",
            "git@example.com:a/b.git",
            "/srv/git/a/b.git",
            // an `@github.com` in the path or a port is not the host
            "https://example.org/mirror@github.com/a/b.git",
            "https://example.org:443/x@github.com/a/b.git",
            "https://github.com:443/a/b.git",
            "example.org:x@github.com/a/b.git",
        ] {
            assert_eq!(github_slug(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_merge_cd_target_must_mean_one_folder_to_every_shell() {
        // Git Bash reads `/c/Projects/owned` as `C:/Projects/owned`, PowerShell as
        // `C:/c/Projects/owned`; organon cannot know which shell runs the command. On Windows
        // only a drive-letter path names one folder in both; elsewhere only a `/...` path does.
        let p = with_merge_exception();
        let tail = "&& gh pr merge 7 --squash";
        for prog in ["cd", "Set-Location", "sl"] {
            let drive = format!("{prog} C:/Users/x/Projects/ergon {tail}");
            let posix = format!("{prog} /home/x/Projects/ergon {tail}");
            let git_bash = format!("{prog} /c/Users/x/Projects/ergon {tail}");
            let drive_less = format!("{prog} /Users/x/Projects/ergon {tail}");
            let lower = format!("{prog} c:/Users/x/Projects/ergon {tail}");
            let (allowed, asks) = if cfg!(windows) {
                (vec![drive, lower], vec![posix, git_bash, drive_less])
            } else {
                (vec![posix, git_bash, drive_less], vec![drive, lower])
            };
            for cmd in allowed {
                assert_eq!(decide_at(&p, &cmd), Decision::Allow, "{cmd}");
            }
            for cmd in asks {
                assert_eq!(decide_at(&p, &cmd), Decision::Ask, "{cmd}");
            }
        }
        // The exact input from the review: the folder it names is not the folder it enters.
        if cfg!(windows) {
            let q = {
                let mut q = policy();
                q.exceptions.push(Exception {
                    class: "merge".into(),
                    repo: "C:/Projects/owned".into(),
                    reason: "test".into(),
                });
                q
            };
            for cmd in [
                "Set-Location /c/Projects/owned && gh pr merge 7 --squash",
                "cd /c/Projects/owned && gh pr merge 7 --squash",
                "sl /c && gh pr merge 7",
                "cd /Projects/owned && gh pr merge 7",
                "cd C:\\Projects\\owned && gh pr merge 7",
                "cd C: && gh pr merge 7",
                "cd C:Projects/owned && gh pr merge 7",
            ] {
                let at = |h: Option<&str>| Some(h.unwrap_or("C:/Projects/owned").to_owned());
                let d = q
                    .decide_with_env(Action::Command(cmd), &no_branch, &at, Inherited::default())
                    .decision;
                assert_eq!(d, Decision::Ask, "{cmd}");
            }
        }
    }

    #[test]
    fn a_merge_exception_needs_every_reading_certain_of_the_folder_and_a_command_under_the_cap() {
        let p = with_merge_exception();
        let r = "C:/Users/x/Projects/ergon";
        // The excepted folder still lifts a plain merge after the parser changes.
        for cmd in [
            "gh pr merge 7 --squash".to_owned(),
            format!("cd {r} && gh pr merge 7 --squash"),
        ] {
            assert_eq!(decide_at(&p, &here(&cmd)), Decision::Allow, "{cmd}");
        }
        // A `!` part (a failed `cd` then runs the merge where it stood), a `cd` with more
        // than one argument (it fails and stays put), a lone `&`: the folder is not certain.
        for cmd in [
            format!("cd {r} && ! gh pr merge 7 --squash"),
            format!("! cd {r} && gh pr merge 7 --squash"),
            format!("cd {r} M && gh pr merge 7"),
            format!("cd {r} M && gh pr merge 7 --squash"),
            format!("cd {r} & gh pr merge 7"),
            format!("cd {r} && gh pr merge 7 & echo"),
        ] {
            assert_eq!(decide_at(&p, &here(&cmd)), Decision::Ask, "{cmd}");
        }
        // Over 64 KB nothing is lifted, even a command that is only a plain merge and
        // spaces: it asks.
        let pad = " ".repeat(70 * 1024);
        for cmd in [
            format!("gh pr merge 7 --squash{pad}"),
            format!("cd {r} && gh pr merge 7 --squash{pad}"),
            format!("gh pr merge 7 --squash {} ", "-d ".repeat(30 * 1024)),
        ] {
            assert!(cmd.len() > MAX_COMMAND_BYTES);
            assert_eq!(
                decide_at(&p, &here(&cmd)),
                Decision::Ask,
                "{} bytes",
                cmd.len()
            );
        }
        // And the same plain merge under the cap is fine.
        assert_eq!(
            decide_at(
                &p,
                &here(&format!("gh pr merge 7 --squash{}", " ".repeat(1024)))
            ),
            Decision::Allow
        );
    }

    #[test]
    fn a_merge_exception_is_not_fooled_by_steering_the_target_in_the_same_command() {
        let p = with_merge_exception();
        assert_eq!(decide_at(&p, "gh pr merge 3"), Decision::Allow);
        // Each of these makes `gh pr merge` act on another repository than the folder's, or
        // hides what it does; none is a plain merge as a whole, so each asks.
        for cmd in [
            // an expansion that carries a URL
            "PR=https://github.com/o/r/pull/7 && gh pr merge $PR --squash",
            // the remote or git config edited by a file write
            r#"printf '[remote "upstream"]' >> .git/config && gh pr merge 7"#,
            "cp x .git/config && gh pr merge 7",
            // a different `gh`
            "hash -p /tmp/g gh && gh pr merge 7",
            "New-Item function:gh -Value {x} && gh pr merge 7",
            "alias gh=/tmp/g && gh pr merge 7",
            // an untracked change of folder
            "builtin cd C:/Users/x/Projects/Koda && gh pr merge 7",
            "Push-Location C:/Users/x/Projects/Koda && gh pr merge 7",
            "chdir C:/Users/x/Projects/Koda && gh pr merge 7",
            "pushd C:/Users/x/Projects/Koda && gh pr merge 7",
            "cd C:/Users/x/Projects/Koda && cd C:/Users/x/Projects/ergon && gh pr merge 7",
            // GH_REPO / GH_HOST, any way of writing them
            "GH_REPO=Philipjj609/Koda gh pr merge 3",
            "gh_repo=x gh pr merge 3",
            "GH_HOST=github.example.com gh pr merge 3",
            "export GH_REPO=x && gh pr merge 3",
            "export GH_REPO=x; gh pr merge 3",
            "$env:GH_REPO='x'; gh pr merge 3",
            "set GH_REPO=x&& gh pr merge 3",
            r#"export GH_RE""PO=X && gh pr merge 7"#,
            r"export GH_RE\PO=X && gh pr merge 7",
            "$env:GH_RE`PO='x' && gh pr merge 7",
            "FOO=1 gh pr merge 7",
            // the remote, the default repository, git config
            "git remote set-url origin https://github.com/Philipjj609/Koda && gh pr merge 7",
            "git config remote.origin.url x && gh pr merge 7",
            "git -c url.x.insteadOf=y fetch && gh pr merge 7",
            "gh repo set-default Philipjj609/Koda && gh pr merge 7",
            "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=url.https://github.com/Philipjj609/Koda.insteadOf GIT_CONFIG_VALUE_0=https://github.com/Philipjj609/ergon gh pr merge 7",
            // text run as shell
            "eval \"$X\" && gh pr merge 7",
            "source ./env.sh && gh pr merge 7",
            "git fetch origin && gh pr merge 3 --squash",
            "gh pr checks 3 && gh pr merge 3 --squash",
        ] {
            assert_eq!(decide_at(&p, &here(cmd)), Decision::Ask, "{cmd}");
        }
        // GH_REPO / GH_HOST in what the process inherited, or an init file that cannot be
        // judged.
        assert_eq!(
            decide_with_gh_env(&p, "gh pr merge 3 --squash"),
            Decision::Ask
        );
        assert_eq!(
            decide_with_init_unsafe(&p, "gh pr merge 3 --squash"),
            Decision::Ask
        );
        assert_eq!(
            decide_with_init_unsafe(&p, &here("cd C:/Users/x/Projects/ergon && gh pr merge 3")),
            Decision::Ask
        );
    }

    #[test]
    fn the_environment_only_affects_gh_commands_of_other_classes() {
        // The environment is given by the caller; core reads none.
        let push = "git -C C:/Users/x/Projects/mneme-memory push origin main";
        let q = with_exception();
        assert_eq!(decide_at(&q, push), Decision::Allow);
        assert_eq!(
            decide_with_gh_env(&q, push),
            Decision::Allow,
            "git is not gh"
        );
        // A `send` exception lifts a gh command of its class, until GH_REPO / GH_HOST.
        let mut s = policy();
        s.exceptions.push(Exception {
            class: "send".into(),
            repo: "*/Projects/ergon".into(),
            reason: "test".into(),
        });
        let vis = "gh repo edit --visibility public";
        assert_eq!(decide_at(&s, vis), Decision::Allow);
        assert_eq!(decide_with_gh_env(&s, vis), Decision::Ask);
        assert_eq!(
            decide_at(&s, "GH_REPO=x/y gh repo edit --visibility public"),
            Decision::Ask
        );
        assert_eq!(decide_with_gh_env(&s, "npm publish"), Decision::Allow);
    }

    #[test]
    fn an_old_policy_that_keeps_gh_pr_merge_in_send_still_asks() {
        // A policy.json written before the merge class: the rule is `send`, so a merge
        // exception has nothing to lift. It fails safe, with or without the floor.
        let old = r#"{"efforts":{},"routes":{},"rules":[
            {"command":"gh pr merge","decision":"ask","class":"send","reason":"old"}
        ],"exceptions":[{"class":"merge","repo":"*/Projects/ergon","reason":"mine"}]}"#;
        let p = Policy::from_json(old).unwrap();
        assert_eq!(decide_at(&p, "gh pr merge 12 --squash"), Decision::Ask);
        let floored = p.with_floor(&Policy::builtin());
        assert_eq!(
            decide_at(&floored, "gh pr merge 12 --squash"),
            Decision::Ask
        );
        assert_eq!(
            decide_at(&floored, "gh pr merge 12 --admin"),
            Decision::Deny
        );
    }

    #[test]
    fn a_send_exception_does_not_lift_a_merge() {
        let mut p = policy();
        p.exceptions.push(Exception {
            class: "send".into(),
            repo: "*/Projects/ergon".into(),
            reason: "test".into(),
        });
        assert_eq!(decide_at(&p, "gh pr merge 12 --squash"), Decision::Ask);
        // ...and it lifts the rest of its class there, as before.
        assert_eq!(decide_at(&p, "npm publish"), Decision::Allow);
    }

    #[test]
    fn sends_ask() {
        for cmd in [
            "echo hi | mail -s x a@b.c",
            "Send-MailMessage -To a@b.c -Subject x",
            r#"curl -s "https://api.telegram.org/bot$T/sendMessage" -d chat_id=1"#,
            "Invoke-RestMethod -Uri https://api.telegram.org/botX/sendMessage",
            "npm publish --access public",
        ] {
            assert_eq!(decide(cmd), Decision::Ask, "{cmd}");
            assert_eq!(class_of(cmd).as_deref(), Some("send"), "{cmd}");
        }
        for cmd in [
            "gh pr view 12",
            "gh pr create --fill",
            "grep -rn api.telegram.org src",
            "curl -s https://example.com",
        ] {
            assert_eq!(decide(cmd), Decision::Allow, "{cmd}");
        }
        let p = policy();
        for tool in [
            "mcp__c8c0__send_message",
            "mcp__mail__reply",
            "mcp__vercel__create_deployment",
            "mcp__drive__trash_file",
        ] {
            assert_eq!(
                p.decide(Action::Tool(tool)).decision,
                Decision::Ask,
                "{tool}"
            );
        }
        assert_eq!(
            p.decide(Action::Tool("mcp__mail__search_threads")).decision,
            Decision::Allow
        );
        assert_eq!(p.decide(Action::Tool("Read")).decision, Decision::Allow);
    }

    #[test]
    fn deletes_and_secrets_ask() {
        assert_eq!(
            class_of("Remove-Item -Recurse -Force x").as_deref(),
            Some("delete")
        );
        assert_eq!(class_of("git branch -D old").as_deref(), Some("delete"));
        assert_eq!(decide("git branch -d merged"), Decision::Allow);
        assert_eq!(class_of("gh secret set TOKEN").as_deref(), Some("secrets"));
        assert_eq!(decide("gh secret list"), Decision::Allow);
        let p = policy();
        for path in [r"C:\app\.env", "/app/.env.local", ".env"] {
            assert_eq!(
                p.decide(Action::Write { path }).decision,
                Decision::Ask,
                "{path}"
            );
        }
        assert_eq!(
            p.decide(Action::Write {
                path: "/app/.env.example"
            })
            .decision,
            Decision::Allow
        );
    }

    #[test]
    fn a_policy_file_cannot_drop_or_weaken_the_floor() {
        // An old policy file without the new rules, and one that tries to allow pushes to main.
        let old = Policy::from_json(
            r#"{"efforts":{},"routes":{},"rules":[
                {"command":"git push main","decision":"allow","reason":"mine"}
            ]}"#,
        )
        .unwrap();
        assert_eq!(
            old.decide(Action::Command("git push origin main")).decision,
            Decision::Allow
        );
        let floored = old.with_floor(&Policy::builtin());
        assert_eq!(
            floored
                .decide(Action::Command("git push origin main"))
                .decision,
            Decision::Ask
        );
        assert_eq!(
            floored.decide(Action::Command("vercel --prod")).decision,
            Decision::Ask
        );
        // Rules without a class (memory invariants) are not forced on a custom policy.
        assert_eq!(
            floored
                .decide(Action::Command("echo x >> memory/log.jsonl"))
                .decision,
            Decision::Allow
        );
        // Applying the floor twice adds nothing.
        let n = floored.rules.len();
        assert_eq!(floored.with_floor(&Policy::builtin()).rules.len(), n);
    }

    fn policy_with_env_names(names: &str) -> Result<Policy, serde_json::Error> {
        let mut v: serde_json::Value = serde_json::from_str(DEFAULT).unwrap();
        v["merge_env_names"] = serde_json::from_str(names).unwrap();
        Policy::from_json(&v.to_string())
    }

    #[test]
    fn merge_env_names_are_checked_when_the_policy_is_read() {
        // The shipped policy lists none.
        assert!(Policy::builtin().merge_env_names.is_empty());
        // A policy without the field is fine too.
        assert!(
            Policy::from_json(r#"{"efforts":{},"routes":{},"rules":[]}"#)
                .unwrap()
                .merge_env_names
                .is_empty()
        );
        let ok = policy_with_env_names(r#"["VERCEL_PLUGIN_*", "MY_TOOL_MODE", "vercel_x"]"#)
            .expect("plain names and prefixes are accepted");
        assert_eq!(ok.merge_env_names.len(), 3);
        for bad in [
            "*",
            "**",
            "",
            "*_*",
            "LD_*",
            "ld_preload",
            "L*",
            "*LD_*",
            "DYLD_*",
            "G*",
            "GH_*",
            "GIT_*",
            "GITHUB_*",
            "GITHUB_TOKEN",
            "XDG_*",
            "BASH*",
            "SSL_*",
            "PATH",
            "PATH*",
            "P*",
            "PATHEXT",
            "OPTIND",
            "O*",
            "EXECIGNORE",
            "E*",
            "*_PROXY",
            "HTTPS_PROXY",
            "*PROXY",
            "R*",
            "SECONDS",
            "VERCEL-PLUGIN",
            "VERCEL PLUGIN_*",
            "VERCEL_?",
            "VERCEL_[A-Z]*",
            "VERCEL_PLUGIN=*",
            "VERCEL_\u{e9}*",
        ] {
            let e = policy_with_env_names(&format!("[{}]", serde_json::to_string(bad).unwrap()))
                .expect_err(bad);
            assert!(e.to_string().contains("merge_env_names"), "{bad}: {e}");
        }
        // One bad entry spoils the list, wherever it stands.
        assert!(policy_with_env_names(r#"["VERCEL_PLUGIN_*", "LD_*"]"#).is_err());
    }

    #[test]
    fn a_name_is_allowed_only_when_listed_and_not_barred() {
        let list = ["VERCEL_PLUGIN_*".to_string(), "OPTIND".to_string()];
        assert!(env_name_allowed(&list, "VERCEL_PLUGIN_SETUP_MODE"));
        assert!(env_name_allowed(&list, "vercel_plugin_x"));
        assert!(!env_name_allowed(&list, "VERCEL_OTHER"));
        assert!(!env_name_allowed(&[], "VERCEL_PLUGIN_SETUP_MODE"));
        // Listed but barred (a list that skipped validation): still no.
        assert!(!env_name_allowed(&list, "OPTIND"));
        for n in [
            "PATH",
            "Path",
            "PATHEXT",
            "EXECIGNORE",
            "LD_PRELOAD",
            "DYLD_FOO",
            "GCONV_PATH",
            "HTTPS_PROXY",
            "NO_PROXY",
            "MY_PROXY",
            "SSL_CERT_FILE",
            "GITHUB_TOKEN",
            "GH_TOKEN",
            "GIT_DIR",
            "OPTIND",
            "RANDOM",
            "SECONDS",
            "LINENO",
            "HISTCMD",
            "BASH_ARGV0",
            "BASH_ENV",
            "NODE_OPTIONS",
            "CURL_CA_BUNDLE",
        ] {
            assert!(env_name_barred(n), "{n}");
        }
        for n in ["VERCEL_PLUGIN_SETUP_MODE", "FOO", "MY_TOOL"] {
            assert!(!env_name_barred(n), "{n}");
        }
    }

    // ---- heredoc bodies

    /// A quoted heredoc's body is data: a forced branch delete written in it is not run.
    #[test]
    fn the_body_of_a_quoted_heredoc_is_data_not_commands() {
        // The original false positive: a note that mentions a forced branch delete.
        let note = "cat > notes.md <<'EOF'\nTo clean up, run `git branch -D foo` by hand.\ngit branch -D foo\nEOF";
        assert_eq!(decide(note), Decision::Allow, "{note}");
        for cmd in [
            "cat > f <<'EOF'\ngit branch -D foo\nEOF\n",
            "cat > f <<\"EOF\"\ngit branch -D foo\nEOF\n",
            "cat > f <<\\EOF\ngit branch -D foo\nEOF\n",
            // Partly quoted: the delimiter is EOF and the body is not expanded.
            "cat > f <<E\"O\"F\ngit branch -D foo\nEOF\n",
            "cat > f <<'E'OF\ngit branch -D foo\nEOF\n",
            "cat > f << 'EOF'\ngit branch -D foo\nEOF\n",
            "cat > f 0<<'EOF'\ngit branch -D foo\nEOF\n",
            // `<<-` drops leading tabs before it compares a line with the delimiter.
            "cat > f <<-'EOF'\n\tgit branch -D foo\n\t\tEOF\n",
            "cat > f <<-\"EOF\"\n\tgit branch -D foo\nEOF\n",
            // Text that looks like a terminator but is not one.
            "cat > f <<'EOF'\nEOF2\n EOF\ngit branch -D foo\nEOF\n",
            // No newline after the terminator at the end of the text.
            "cat > f <<'EOF'\ngit branch -D foo\nEOF",
            // Two heredocs on one line, bodies in order.
            "cat <<'A' <<'B'\ngit branch -D foo\nA\ngit branch -D bar\nB\n",
            // The same, in a subshell and in a command substitution.
            "x=$(cat <<'EOF'\ngit branch -D foo\nEOF\n)",
            "(cat <<'EOF'\ngit branch -D foo\nEOF\n)",
            // Comments and quotes before it do not confuse the scanner.
            "# it's a note\ncat > f <<'EOF'\ngit branch -D foo\nEOF\n",
            "echo \"it's $(date) ${HOME}\" && cat > f <<'EOF'\ngit branch -D foo\nEOF\n",
        ] {
            assert_eq!(decide(cmd), Decision::Allow, "{cmd:?}");
        }
        // Every reading, PowerShell's and cmd's included, leaves the body out.
        let cmd = "cat > f <<'EOF'\ngit push origin main\nEOF\necho done";
        for r in readings(cmd) {
            assert_eq!(r.len(), 2, "{r:?}");
            assert_eq!(r[1], ["echo", "done"], "{r:?}");
        }
        assert_eq!(segments(cmd).len(), 2);
    }

    /// What a heredoc does not hide: the commands around it, and anything a shell would run.
    #[test]
    fn the_commands_around_a_quoted_heredoc_are_still_judged() {
        for cmd in [
            // After the terminator.
            "cat > f <<'EOF'\nhello\nEOF\ngit branch -D foo\n",
            "cat > f <<'EOF'\nhello\nEOF\ngit branch -D foo",
            "cat > f <<'EOF'\nEOF\ngit branch -D foo\n",
            "cat <<'A' <<'B'\nx\nA\ny\nB\ngit branch -D foo",
            // Before it, and on its own line.
            "git branch -D foo && cat > f <<'EOF'\nhello\nEOF\n",
            "cat > f <<'EOF' && git branch -D foo\nhello\nEOF\n",
            "cat > f <<'EOF'; git branch -D foo\nhello\nEOF\n",
            "cat <<'EOF' | git branch -D foo\nhello\nEOF\n",
            "cat > f <<'EOF'\nhello\nEOF\necho ok; git branch -D foo",
            "x=$(cat <<'EOF'\nhello\nEOF\n); git branch -D foo",
            // A terminator that is not one (trailing space, wrong case, indented without `-`).
            "cat <<'EOF'\nhello\nEOF \nEOF\ngit branch -D foo",
            "cat <<'EOF'\nhello\neof\nEOF\ngit branch -D foo",
            "cat <<'EOF'\nhello\n\tEOF\nEOF\ngit branch -D foo",
            // The first heredoc ends at its own terminator, so what follows it is not its body.
            "cat <<'A' <<'B'\nx\nA\ny\nB\ngit branch -D foo\n",
        ] {
            assert_eq!(decide(cmd), Decision::Ask, "{cmd:?}");
        }
    }

    /// Unquoted: the body is expanded, so a substitution in it runs. Unquoted bodies are
    /// read as commands, exactly as before.
    #[test]
    fn the_body_of_an_unquoted_heredoc_is_still_read_as_commands() {
        for cmd in [
            "cat > f <<EOF\n$(git branch -D foo)\nEOF\n",
            "cat > f <<EOF\n`git branch -D foo`\nEOF\n",
            "cat > f <<EOF\ngit branch -D foo\nEOF\n",
            "cat > f <<-EOF\n\t$(git branch -D foo)\n\tEOF\n",
            "cat > f <<EOF\nok\nEOF\ngit branch -D foo\n",
            // A quoted-looking operator inside an unquoted body is body text, not an operator:
            // the line after the terminator still runs.
            "cat <<EOF\n$(git branch -D foo)\ncat <<'X'\nEOF\ngit branch -D bar\nX\n",
            "cat <<EOF\nok\ncat <<'X'\nEOF\ngit branch -D bar\nX\n",
        ] {
            assert_eq!(decide(cmd), Decision::Ask, "{cmd:?}");
        }
        assert_eq!(decide("cat > f <<EOF\nhello $HOME\nEOF\n"), Decision::Allow);
    }

    /// A heredoc the scanner cannot read to its end, or doubts, hides nothing.
    #[test]
    fn a_heredoc_without_a_terminator_or_that_is_doubtful_fails_closed() {
        for cmd in [
            // No terminator at all.
            "cat > f <<'EOF'\ngit branch -D foo\n",
            "cat > f <<'EOF'\ngit branch -D foo",
            "cat > f <<-'EOF'\n\tgit branch -D foo\n",
            // The first has one, the second has none.
            "cat <<'A' <<'B'\nx\nA\ngit branch -D foo\n",
            // A terminator carrying a carriage return is not the delimiter.
            "cat > f <<'EOF'\r\ngit branch -D foo\r\nEOF\r\n",
            // Not heredocs: here-strings, shifts, comments, quotes, an empty delimiter.
            "cat <<<'EOF'\ngit branch -D foo\nEOF\n",
            "echo $((1 <<'EOF'))\ngit branch -D foo\nEOF\n",
            "(( x = 1 <<'EOF' ))\ngit branch -D foo\nEOF\n",
            "echo hi # <<'EOF'\ngit branch -D foo\nEOF\n",
            "echo '<<'EOF\ngit branch -D foo\nEOF\n",
            "echo \"<<'EOF'\"\ngit branch -D foo\nEOF\n",
            "echo \\<<'EOF'\ngit branch -D foo\nEOF\n",
            "cat <<''\ngit branch -D foo\n\n",
            // A delimiter with an expansion in it, or $'...' anywhere.
            "cat <<'E'$X\ngit branch -D foo\nE$X\n",
            "echo $'a\\'b'; cat <<'EOF'\ngit branch -D foo\nEOF\n",
            // The line ends inside a nested scope.
            "cat <<'EOF' \"$(echo\nx)\"\ngit branch -D foo\nEOF\n",
            "x=$(cat <<'EOF')\ngit branch -D foo\nEOF\n",
        ] {
            assert_eq!(decide(cmd), Decision::Ask, "{cmd:?}");
        }
        // Too many heredocs to track: none is hidden.
        let mut cmd = "cat <<'E' ".repeat(MAX_HEREDOCS + 1);
        cmd.push('\n');
        cmd.push_str(&"E\n".repeat(MAX_HEREDOCS + 1));
        cmd.push_str("git branch -D foo\n");
        assert_eq!(decide(&cmd), Decision::Ask);
        let mut inner = "cat <<'E' ".repeat(MAX_HEREDOCS + 1);
        inner.push_str("\ngit branch -D foo\n");
        inner.push_str(&"E\n".repeat(MAX_HEREDOCS + 1));
        assert_eq!(decide(&inner), Decision::Ask);
    }

    /// A quoted heredoc's body is left out for every part of the policy, not only `ask`.
    #[test]
    fn a_quoted_heredoc_body_does_not_hide_a_deny_either() {
        let body = "gh repo delete x";
        assert_ne!(decide(body), Decision::Allow);
        assert_eq!(
            decide(&format!("cat > f <<'EOF'\n{body}\nEOF\n")),
            Decision::Allow
        );
        assert_eq!(
            decide(&format!("cat > f <<'EOF'\nhi\nEOF\n{body}\n")),
            decide(body)
        );
    }

    /// Found by review: a heredoc body that a shell, an interpreter or a pipe may run is not
    /// data, and a continued terminator line in an unquoted body shifts where bodies end.
    #[test]
    fn a_heredoc_body_that_may_be_run_is_still_read_as_commands() {
        let run = decide("git branch -D foo");
        assert_ne!(run, Decision::Allow);
        for cmd in [
            "bash <<'EOF'\ngit branch -D foo\nEOF\n",
            "sh -s <<'EOF'\ngit branch -D foo\nEOF\n",
            "python3 - <<'EOF'\ngit branch -D foo\nEOF\n",
            "ssh host <<'EOF'\ngit branch -D foo\nEOF\n",
            "xargs -0 <<'EOF'\ngit branch -D foo\nEOF\n",
            "eval \"$(cat)\" <<'EOF'\ngit branch -D foo\nEOF\n",
            "cat <<'EOF' | bash\ngit branch -D foo\nEOF\n",
            "cat <<'EOF' | sh -s\ngit branch -D foo\nEOF\n",
            "cat <<'EOF'|bash\ngit branch -D foo\nEOF\n",
            "<<'EOF'\ngit branch -D foo\nEOF\n",
            // a continued terminator in an unquoted body (found by Codex)
            "cat <<true <<':'\ntrue\\\n\n:\ntrue\ngit branch -D foo\n:\n",
            "cat <<EOF <<'EOF2'\nEOF\\\nEOF\ngit branch -D foo\nEOF2\n",
            // round 2: sed e runs its input; a pipe on a continued line; a substitution
            // handed to eval or to a shell; git with a configured alias
            "sed e <<'EOF'\ngit branch -D foo\nEOF\n",
            "cat <<'EOF' \\\n| bash\ngit branch -D foo\nEOF\n",
            "eval $(cat <<'EOF'\ngit branch -D foo\nEOF\n)",
            "bash -c $(cat <<'EOF'\ngit branch -D foo\nEOF\n)",
            "echo $(cat <<'EOF'\ngit branch -D foo\nEOF\n) | bash",
            "git -c alias.x=!bash x <<'EOF'\ngit branch -D foo\nEOF\n",
            "git -c core.pager=bash log <<'EOF'\ngit branch -D foo\nEOF\n",
        ] {
            assert_eq!(decide(cmd), run, "{cmd:?}");
        }
        // Data readers still have their body left out.
        for cmd in [
            "cat > f <<'EOF'\ngit branch -D foo\nEOF\n",
            "git commit -F - <<'EOF'\ngit branch -D foo\nEOF\n",
            "GIT_X=1 git commit -F - <<'EOF'\ngit branch -D foo\nEOF\n",
            "gh pr create --body-file - <<'EOF'\ngit branch -D foo\nEOF\n",
            "tee f <<'EOF'\ngit branch -D foo\nEOF\n",
            "gh pr create --title t --body \"$(cat <<'EOF'\ngit branch -D foo\nEOF\n)\"",
            "git commit -m \"$(cat <<'EOF'\ngit branch -D foo\nEOF\n)\"",
            "x=$(cat <<'EOF'\ngit branch -D foo\nEOF\n)",
        ] {
            assert_eq!(decide(cmd), Decision::Allow, "{cmd:?}");
        }
    }

    /// Found by Codex (round 3): a heredoc inside a process substitution is handed to whatever
    /// reads the substitution, so its body may be run.
    #[test]
    fn a_heredoc_inside_a_process_substitution_is_read_as_commands() {
        let run = decide("git branch -D foo");
        assert_ne!(run, Decision::Allow);
        for cmd in [
            "bash <(cat <<'EOF'\ngit branch -D foo\nEOF\n)",
            "bash < <(cat <<'EOF'\ngit branch -D foo\nEOF\n)",
            "bash <( cat <<'EOF'\ngit branch -D foo\nEOF\n)",
            "sh <(cat <<'EOF'\ngit branch -D foo\nEOF\n)",
            "zsh <(cat <<'EOF'\ngit branch -D foo\nEOF\n)",
            "source <(cat <<'EOF'\ngit branch -D foo\nEOF\n)",
            "eval $(cat <(cat <<'EOF'\ngit branch -D foo\nEOF\n))",
            "source /dev/stdin < <(cat <<'EOF'\ngit branch -D foo\nEOF\n)",
            "cat <<'EOF' > >(bash)\ngit branch -D foo\nEOF\n",
            "cat <<'EOF' >(bash)\ngit branch -D foo\nEOF\n",
            "cat <<'EOF' > >( sh )\ngit branch -D foo\nEOF\n",
            "cat <<'EOF' > >(zsh)\ngit branch -D foo\nEOF\n",
            "cat <<'EOF' > >(eval \"$(cat)\")\ngit branch -D foo\nEOF\n",
            "cat <<'EOF' > >(source /dev/stdin)\ngit branch -D foo\nEOF\n",
            "tee >(bash) <<'EOF'\ngit branch -D foo\nEOF\n",
        ] {
            assert_eq!(decide(cmd), run, "{cmd:?}");
        }
        // Round 4 (Codex): a subshell or substitution opened on an earlier line, a variable
        // run later, a configuration after the operator, a quoted separator before it.
        for cmd in [
            "(cat <<'EOF'\ngit branch -D foo\nEOF\n) | bash",
            "bash <(\ncat <<'EOF'\ngit branch -D foo\nEOF\n)",
            "x=$(cat <<'EOF'\ngit branch -D foo\nEOF\n)\neval \"$x\"",
            "x=$(cat <<'EOF'\ngit branch -D foo\nEOF\n); sh -c \"$x\"",
            "git <<'EOF' -c alias.x='!bash' x\ngit branch -D foo\nEOF\n",
            "git <<'EOF' -c core.pager=bash log\ngit branch -D foo\nEOF\n",
            "bash -s 'ignored; cat ' <<'EOF'\ngit branch -D foo\nEOF\n",
            "bash -s \"a | cat \" <<'EOF'\ngit branch -D foo\nEOF\n",
        ] {
            assert_eq!(decide(cmd), run, "{cmd:?}");
        }
        // Round 5: a brace group piped on; a command continued onto the operator's line.
        for cmd in [
            "{ cat <<'EOF'\ngit branch -D foo\nEOF\n} | bash",
            "{\ncat <<'EOF'\ngit branch -D foo\nEOF\n} | bash",
            "bash -s \\\ncat <<'EOF'\ngit branch -D foo\nEOF\n",
            "bash \\\n  -s \\\n  <<'EOF'\ngit branch -D foo\nEOF\n",
        ] {
            assert_eq!(decide(cmd), run, "{cmd:?}");
        }
        assert_eq!(
            decide("cat > f \\\n  <<'EOF'\ngit branch -D foo\nEOF\n"),
            Decision::Allow
        );
        // A process substitution on another line leaves the body data.
        assert_eq!(
            decide("diff <(ls) <(ls)\ncat > f <<'EOF'\ngit branch -D foo\nEOF\n"),
            Decision::Allow
        );
    }

    #[test]
    fn globs_match_whole_strings() {
        assert!(glob("*log.jsonl", "memory/log.jsonl"));
        assert!(!glob("*log.jsonl", "memory/log.jsonl.bak"));
        assert!(glob("--force*", "--force-with-lease"));
        assert!(glob("a*b*c", "aXXbYYc"));
        assert!(!glob("a*b*c", "aXXbYY"));
    }
}

#[cfg(test)]
mod territory_tests {
    //! The territory policy (`policy/territory.json`): each line holds inside Philip's own
    //! folders, the common work of the week of 17-23 Nov passes there, and nothing changes
    //! elsewhere.
    use super::*;

    const OWN: &str = "C:/Users/phili/Desktop/Projects/ergon";
    const CLIENT: &str = "C:/Users/phili/Desktop/Projects/Kalyth";

    fn territory() -> Policy {
        Policy::from_json(TERRITORY)
            .expect("the territory policy parses")
            .with_floor(&Policy::builtin())
    }

    /// Decide `cmd` as run from `cwd`, on branch `branch`; a `cd` or `git -C` folder counts as
    /// its own repository.
    fn decide_in(p: &Policy, cwd: &str, branch: &str, cmd: &str) -> Verdict {
        with_lookups(cwd, branch, &|look| {
            p.decide_where(Action::Command(cmd), look, Inherited::default())
        })
    }

    /// The remotes every repository has in these tests: `origin` is Philip's, `up` is not.
    fn remotes(_: &str) -> Option<Vec<(String, String)>> {
        Some(vec![
            (
                "origin".to_owned(),
                "https://github.com/Philipjj609/ergon.git".to_owned(),
            ),
            (
                "up".to_owned(),
                "https://github.com/someone/else.git".to_owned(),
            ),
        ])
    }

    /// Run `f` with the lookups of a session in `cwd` on `branch`: a `cd` or `git -C` folder
    /// counts as its own repository, a path under `$CLAUDE_JOB_DIR` as the job folder it names.
    fn with_lookups<T>(cwd: &str, branch: &str, f: &dyn Fn(&Lookups<'_>) -> T) -> T {
        let repo = |hint: Option<&str>| {
            let h = hint.unwrap_or(cwd);
            Some(match under_job_dir(h) {
                Some(rest) => format!("C:/Users/phili/.claude/jobs/80855714{rest}"),
                None => h.to_owned(),
            })
        };
        let branch_of = |_: Option<&str>| Some(branch.to_owned());
        f(&Lookups {
            cwd: Some(cwd),
            branch_of: &branch_of,
            repo_of: &repo,
            origin_of: &no_origin,
            remotes_of: &remotes,
        })
    }

    /// The classes of the rules that match `cmd` in Philip's own folder.
    fn classes_of(p: &Policy, cmd: &str) -> Vec<String> {
        with_lookups(OWN, "feature", &|look| {
            p.matching(Action::Command(cmd), look, Inherited::default())
                .into_iter()
                .filter_map(|(r, _)| r.class.clone())
                .collect()
        })
    }

    fn at(cwd: &str, cmd: &str) -> Decision {
        decide_in(&territory(), cwd, "feature", cmd).decision
    }

    #[test]
    fn a_territory_without_lines_is_refused() {
        let text = r#"{"efforts":{},"routes":{},"rules":[],"territory":["C:/x"]}"#;
        assert!(Policy::from_json(text).is_err());
    }

    #[test]
    fn every_line_still_asks_inside_the_territory() {
        let p = territory();
        for (cmd, class) in [
            // (a) production deploys
            ("vercel --prod", "deploy"),
            ("vercel ./app", "deploy"),
            ("wrangler deploy", "deploy"),
            ("wrangler pages deploy dist --branch production", "deploy"),
            ("git push origin production", "deploy"),
            (
                "gh pr create --base production --title x --body y",
                "deploy",
            ),
            ("gh release create v1.0.0", "deploy"),
            ("npm publish", "deploy"),
            // (b) deletes that git or a trash folder cannot undo
            ("git push --force origin main", "destroy"),
            ("git push -f origin main", "destroy"),
            ("git push origin main -f", "destroy"),
            ("git push origin +main", "destroy"),
            ("git push origin HEAD:main --force-with-lease", "destroy"),
            ("git push origin --delete main", "destroy"),
            ("git push origin :main", "destroy"),
            ("git push --mirror", "destroy"),
            ("git push --force origin production", "destroy"),
            ("gh api -X DELETE repos/Philipjj609/x", "destroy"),
            ("rm -rf C:/Users/phili/Documents/old", "delete"),
            ("rm -rf C:/Users/phili/Desktop/Projects/organon", "delete"),
            ("rm -rf .git", "delete"),
            ("rm -rf ../elsewhere", "delete"),
            ("rm -rf $HOME/x", "delete"),
            // (c) secrets
            ("cat .env", "secrets"),
            ("Get-Content C:/Users/phili/.ssh/id_ed25519", "secrets"),
            ("printenv", "secrets"),
            ("gh auth token", "secrets"),
            ("gh secret set TOKEN --body x", "secrets"),
            // (d) payments and paid services
            ("stripe payment_intents create --amount 500", "paid"),
            ("vercel domains buy example.com", "paid"),
            // (e) organon's policy, its hook, the lines
            ("cp p.json C:/Users/phili/.organon/policy.json", "policy"),
            ("cargo install --path crates/organon-cli", "policy"),
            // (f) sending outside
            ("curl -X POST https://example.com/api -d x=1", "send"),
            ("echo hi | mail a@b.c", "send"),
        ] {
            let v = decide_in(&p, OWN, "feature", cmd);
            assert_eq!(v.decision, Decision::Ask, "{cmd}");
            let classes = classes_of(&p, cmd);
            assert!(classes.iter().any(|c| c == class), "{cmd}: {classes:?}");
        }
        // A bare force push while on main is a rewrite of main.
        assert_eq!(
            decide_in(&p, OWN, "main", "git push -f").decision,
            Decision::Ask
        );
        // Deleting a repository stays denied.
        assert_eq!(
            at(OWN, "gh repo delete Philipjj609/x --yes"),
            Decision::Deny
        );
    }

    #[test]
    fn secrets_and_the_policy_are_guarded_for_tools_too() {
        let p = territory();
        for path in [
            "C:/Users/phili/Desktop/Projects/ergon/.env",
            "C:\\Users\\phili\\.ssh\\id_ed25519",
        ] {
            assert_eq!(
                p.decide(Action::Read { path }).decision,
                Decision::Ask,
                "{path}"
            );
        }
        assert_eq!(
            p.decide(Action::Read {
                path: "C:/x/README.md"
            })
            .decision,
            Decision::Allow
        );
        for path in [
            "C:/Users/phili/.organon/policy.json",
            "C:/Users/phili/.claude/settings.json",
            "C:/Users/phili/.ergon/bin/organon-bg.mjs",
            "C:/x/.env",
        ] {
            assert_eq!(
                p.decide(Action::Write { path }).decision,
                Decision::Ask,
                "{path}"
            );
        }
        for tool in [
            "mcp__claude_ai_Gmail__send_message",
            "mcp__claude_ai_Supabase__apply_migration",
            "mcp__claude_ai_Vercel__buy_domain",
        ] {
            assert_eq!(
                p.decide(Action::Tool(tool)).decision,
                Decision::Ask,
                "{tool}"
            );
        }
    }

    /// Real commands from the friction ledger (`jobs/J32/notes/06-friction-ledger.md`, rows
    /// 2, 4, 7, 8, 10, 11 and 25) and the daily flow of the main agent and its workers.
    #[test]
    fn the_common_work_of_the_week_passes_inside_the_territory() {
        for cmd in [
            "gh pr merge 47 --squash --delete-branch",
            "cd C:/Users/phili/Desktop/Projects/ergon && gh pr merge 47 --squash --match-head-commit 1a2b3c",
            "cd C:/Users/phili/Desktop/Projects/organon && git fetch origin && git reset --hard origin/main",
            "git push origin main",
            "git push -u origin jobs/j32-territory",
            "git push --force-with-lease origin jobs/j32-territory",
            "git push origin --delete jobs/old",
            "git branch -D jobs/old",
            "git merge --ff-only origin/main",
            "rm -f shots/*",
            "rm -rf target",
            "rm -rf C:/Users/phili/.ergon/scratch/j32",
            "rm -rf C:/Users/phili/Desktop/Projects/ergon-wt/j20-design/node_modules",
            "Remove-Item -Recurse -Force C:/Users/phili/Desktop/Projects/ergon/tmp-shots",
            "git worktree remove --force C:/Users/phili/Desktop/Projects/ergon-wt/j20-design",
            "git clean -fdx",
            "claude --bg -p brief --permission-mode bypassPermissions",
            "gh pr create --draft --title x --body y",
            "cargo test",
        ] {
            assert_eq!(at(OWN, cmd), Decision::Allow, "{cmd}");
        }
        assert_eq!(
            at("C:/Users/phili/.ergon/scratch/x", "rm -rf build"),
            Decision::Allow
        );
    }

    #[test]
    fn outside_the_territory_nothing_changes() {
        let def = Policy::builtin();
        for cmd in [
            "git push origin main",
            "gh pr merge 5 --squash",
            "rm -rf build",
            "git reset --hard origin/main",
            "git push --force origin feature",
        ] {
            assert_eq!(at(CLIENT, cmd), Decision::Ask, "{cmd}");
            assert_eq!(
                decide_in(&def, CLIENT, "feature", cmd).decision,
                Decision::Ask,
                "{cmd}"
            );
        }
        // A merge in the territory that names another repository, or uses --admin, is not
        // lifted.
        assert_ne!(
            at(OWN, "gh pr merge 5 --repo someone/client"),
            Decision::Allow
        );
        assert_ne!(
            at(
                OWN,
                "cd C:/Users/phili/Desktop/Projects/ergon && git status && gh pr merge 5 --admin"
            ),
            Decision::Allow
        );
    }

    #[test]
    fn an_agreed_exception_lifts_only_its_own_target() {
        let mut p = territory();
        p.agreed.push(Agreed {
            class: "send".into(),
            command: Some("curl -X POST http://localhost:*".into()),
            tool: None,
            reason: "test".into(),
        });
        let d = |cmd: &str| decide_in(&p, OWN, "feature", cmd).decision;
        assert_eq!(d("curl -X POST http://localhost:4347/api"), Decision::Allow);
        assert_eq!(d("curl -X POST https://example.com/api"), Decision::Ask);
        // An exception to one line never lifts another.
        assert_eq!(
            d("curl -X POST http://localhost:4347 && vercel --prod"),
            Decision::Ask
        );
    }

    #[test]
    fn a_line_is_not_lifted_by_an_exception_either() {
        let mut p = territory();
        p.exceptions.push(Exception {
            class: "deploy".into(),
            repo: OWN.into(),
            reason: "test".into(),
        });
        assert_eq!(
            decide_in(&p, OWN, "feature", "vercel deploy").decision,
            Decision::Ask
        );
    }

    #[test]
    fn rewrites_branch_reads_force_delete_and_refspecs() {
        let w = |s: &str| s.split(' ').map(str::to_owned).collect::<Vec<_>>();
        let b = vec!["main".to_owned()];
        for yes in [
            "git push -f origin main",
            "git push -uf origin main",
            "git push origin +main",
            "git push origin +HEAD:refs/heads/main",
            "git push origin :main",
            "git push -d origin main",
            "git push --all --force origin",
            "git push --prune origin",
        ] {
            assert!(rewrites_branch(&w(yes), &b), "{yes}");
        }
        for no in [
            "git push origin main",
            "git push -f origin feature",
            "git push origin +feature",
            "git push --follow-tags origin main",
            "git push -u origin main",
        ] {
            assert!(!rewrites_branch(&w(no), &b), "{no}");
        }
    }

    // ------------------------------------------------ fix round 1 (Fable's review of 23 Nov)

    #[test]
    fn every_spelling_of_a_path_is_one_spelling() {
        for (given, want) in [
            ("C:\\Users\\phili\\.ssh\\id_ed25519", "~/.ssh/id_ed25519"),
            ("c:/users/Phili/.ssh/id_ed25519", "~/.ssh/id_ed25519"),
            ("/c/Users/phili/.ssh/id_ed25519", "~/.ssh/id_ed25519"),
            ("/mnt/c/Users/phili/.ssh/id_ed25519", "~/.ssh/id_ed25519"),
            ("$HOME/.ssh/id_ed25519", "~/.ssh/id_ed25519"),
            ("${HOME}\\.ssh\\id_ed25519", "~/.ssh/id_ed25519"),
            ("$env:USERPROFILE\\.ssh\\id_ed25519", "~/.ssh/id_ed25519"),
            ("%USERPROFILE%\\.ssh\\id_ed25519", "~/.ssh/id_ed25519"),
            ("~/.ssh/id_ed25519", "~/.ssh/id_ed25519"),
            ("/home/philip/.ssh", "~/.ssh"),
            ("-Path:C:\\Users\\phili\\x", "-path:~/x"),
            ("/c/tmp/x", "c:/tmp/x"),
            ("$CLAUDE_JOB_DIR/tmp/x", "$claude_job_dir/tmp/x"),
            ("$HOMEPATH/x", "$homepath/x"),
            ("~user/x", "~user/x"),
        ] {
            assert_eq!(norm_text(given, true), want, "{given}");
        }
        assert_eq!(norm_path(".env"), "./.env");
        assert_eq!(
            norm_path(".claude/settings.json"),
            "./.claude/settings.json"
        );
        assert_eq!(norm_path("./.env"), "./.env");
        // A flag keeps its case outside PowerShell; PowerShell's does not.
        let w = |s: &str| s.split(' ').map(str::to_owned).collect::<Vec<_>>();
        assert_eq!(norm_seg(&w("rm -R X")), w("rm -R x"));
        assert_eq!(
            norm_seg(&w("remove-item -Recurse X")),
            w("remove-item -recurse x")
        );
        assert_eq!(norm_seg(&w("vc --prod")), w("vercel --prod"));
    }

    /// Each hole of the review's section 1, in `/` and `\` forms where it has a path.
    #[test]
    fn the_holes_of_the_review_ask_in_every_spelling() {
        let p = territory();
        for (cmd, class) in [
            // secrets
            ("Get-Content C:\\Users\\phili\\.ssh\\id_ed25519", "secrets"),
            ("Get-Content C:/Users/phili/.ssh/id_ed25519", "secrets"),
            ("Get-Content $HOME\\.ssh\\id_ed25519", "secrets"),
            ("Get-Content .\\.env", "secrets"),
            ("Get-Content ./.env", "secrets"),
            ("cat .env.development", "secrets"),
            ("cat apps/web/.env.staging", "secrets"),
            ("type apps\\web\\.env.staging", "secrets"),
            ("grep KEY .env*", "secrets"),
            ("cp .env backup.txt", "secrets"),
            (
                "cat \"C:/Users/phili/AppData/Roaming/GitHub CLI/hosts.yml\"",
                "secrets",
            ),
            (
                "type \"C:\\Users\\phili\\AppData\\Roaming\\GitHub CLI\\hosts.yml\"",
                "secrets",
            ),
            ("cat ~/.claude/.credentials.json", "secrets"),
            ("cat ~/.aws/credentials", "secrets"),
            ("cat ~/.npmrc", "secrets"),
            (
                "echo url=https://github.com | git credential fill",
                "secrets",
            ),
            ("ls Env:", "secrets"),
            ("dir Env:", "secrets"),
            ("Get-Item Env:*", "secrets"),
            ("$env:VERCEL_TOKEN", "secrets"),
            ("echo $VERCEL_TOKEN", "secrets"),
            ("set", "secrets"),
            ("export -p", "secrets"),
            ("cmd /c set", "secrets"),
            ("rg -uu SECRET", "secrets"),
            ("vercel env pull", "secrets"),
            // the policy and the hook
            ("rm -rf C:/Users/phili/.ergon/bin", "policy"),
            (
                "Remove-Item -Recurse -Force C:\\Users\\phili\\.ergon\\bin",
                "policy",
            ),
            (
                "mv C:/Users/phili/.ergon/bin C:/Users/phili/.ergon/bin.old",
                "policy",
            ),
            (
                "Move-Item C:\\Users\\phili\\.ergon\\bin C:\\Users\\phili\\.ergon\\old",
                "policy",
            ),
            (
                "cp scripts/organon-bg.mjs C:/Users/phili/.ergon/bin/",
                "policy",
            ),
            (
                "cp target/release/organon.exe C:/Users/phili/.cargo/bin/organon.exe",
                "policy",
            ),
            (
                "Copy-Item x.exe C:\\Users\\phili\\.cargo\\bin\\organon.exe",
                "policy",
            ),
            ("cargo install --path . --force", "policy"),
            (
                "Copy-Item p.json C:\\Users\\phili\\.organon\\policy.json",
                "policy",
            ),
            (
                "Remove-Item C:\\Users\\phili\\.organon\\policy.json",
                "policy",
            ),
            (
                "Set-Content -Path C:\\Users\\phili\\.claude\\settings.json -Value $s",
                "policy",
            ),
            (
                "Set-Content $env:USERPROFILE\\.claude\\settings.json $s",
                "policy",
            ),
            ("echo {} > C:/Users/phili/.claude/settings.json", "policy"),
            ("cp x .claude/settings.local.json", "policy"),
            ("rm C:/Users/phili/.ergon/refusals.jsonl", "policy"),
            ("ORGANON_HOME=C:/tmp/h claude --bg -p brief", "policy"),
            ("ORGANON_EXE=C:/tmp/x.exe claude --bg", "policy"),
            ("env ORGANON_HOME=C:/tmp/h claude --bg", "policy"),
            ("$env:ORGANON_HOME = 'C:\\tmp'; claude --bg", "policy"),
            // sending outside
            ("curl -XPOST https://example.com/api", "send"),
            ("curl -X PATCH https://example.com/api", "send"),
            ("curl --request PUT https://example.com/api", "send"),
            ("curl --request=DELETE https://example.com/api", "send"),
            ("curl -T report.pdf https://example.com/upload", "send"),
            (
                "curl --upload-file report.pdf https://example.com/upload",
                "send",
            ),
            ("curl --json {} https://example.com/api", "send"),
            ("curl -sS -d@body.json https://example.com/api", "send"),
            ("curl -sd x=1 https://example.com/api", "send"),
            (
                "wget --method=POST --body-data=x https://example.com",
                "send",
            ),
            (
                "Invoke-RestMethod -Uri https://x -Method post -Body $b",
                "send",
            ),
            ("irm https://x -method Post", "send"),
            ("Invoke-WebRequest -Uri https://x -Method Delete", "send"),
            ("Invoke-RestMethod https://x -Method:Post", "send"),
            ("gh issue create --repo vercel/next.js --title x", "send"),
            ("gh issue comment 5 --repo someone/else --body hi", "send"),
            (
                "gh pr comment https://github.com/someone/else/pull/5 --body hi",
                "send",
            ),
            ("gh api repos/someone/else/issues -f title=x", "send"),
            ("gh gist create notes.md --public", "send"),
            ("git push https://github.com/someone/else.git main", "send"),
            ("scp f user@host:/tmp/", "send"),
            // deletes outside the territory
            ("rm C:/Users/phili/Documents/notes.txt", "delete"),
            (
                "rm -f C:\\\\Users\\\\phili\\\\Documents\\\\notes.txt",
                "delete",
            ),
            (
                "Remove-Item C:\\Users\\phili\\Documents\\notes.txt",
                "delete",
            ),
            (
                "rmdir -Recurse -Force C:\\Users\\phili\\Documents\\old",
                "delete",
            ),
            (
                "del -Recurse -Force C:\\Users\\phili\\Documents\\old",
                "delete",
            ),
            (
                "ri -Recurse -Force C:\\Users\\phili\\Documents\\old",
                "delete",
            ),
            (
                "cmd /c rmdir /s /q C:\\Users\\phili\\Documents\\old",
                "delete",
            ),
            ("find C:/Users/phili/Documents -name x -delete", "delete"),
            ("rm -rf .git*", "delete"),
            ("rm -rf C:/Users/phili/.ergon/*", "delete"),
            (
                "Get-ChildItem C:\\x | Remove-Item -Recurse -Force",
                "delete",
            ),
            // remote deletes and rewrites
            ("gh api --method=DELETE repos/Philipjj609/ergon", "destroy"),
            (
                "gh api -X PATCH repos/Philipjj609/ergon/git/refs/heads/main -F force=true",
                "destroy",
            ),
            (
                "git push --force origin 'refs/heads/*:refs/heads/*'",
                "destroy",
            ),
            ("git push -f origin :", "destroy"),
            // production
            ("gh pr create --base=production --title x", "deploy"),
            ("gh pr edit 5 --base=production", "deploy"),
            ("gh workflow run deploy.yml", "deploy"),
            ("pnpm exec vercel --prod", "deploy"),
            ("pnpm vercel --prod", "deploy"),
            ("vc --prod", "deploy"),
            ("bun publish", "deploy"),
            ("docker push ghcr.io/x/y", "deploy"),
            ("gh release upload v1 f.zip", "deploy"),
            // paid
            ("supabase projects create x", "paid"),
            ("supabase branches create x", "paid"),
            ("fly scale count 3", "paid"),
            ("vercel install neon", "paid"),
        ] {
            let v = decide_in(&p, OWN, "feature", cmd);
            assert_eq!(v.decision, Decision::Ask, "{cmd}");
            let classes = classes_of(&p, cmd);
            assert!(classes.iter().any(|c| c == class), "{cmd}: {classes:?}");
        }
    }

    #[test]
    fn tools_and_files_ask_in_every_spelling() {
        let p = territory();
        let ask = |a: Action<'_>| p.decide(a).decision == Decision::Ask;
        for path in [
            "C:\\Users\\phili\\Desktop\\Projects\\ergon\\.env",
            ".env",
            ".env.local",
            "C:/x/.env.development",
            "C:/x/.dev.vars",
            "C:\\Users\\phili\\AppData\\Roaming\\GitHub CLI\\hosts.yml",
            "C:\\Users\\phili\\.claude\\.credentials.json",
            "C:/Users/phili/.aws/credentials",
            "C:\\Users\\phili\\.npmrc",
            "/c/Users/phili/.ssh/id_ed25519",
            "C:/Users/phili/.ssh",
        ] {
            assert!(ask(Action::Read { path }), "read {path}");
        }
        for path in [
            "c:\\Users\\phili\\.claude\\settings.json",
            "C:/Users/Phili/.claude/settings.json",
            "/c/Users/phili/.claude/settings.json",
            "C:/Users/phili/Desktop/Projects/ergon/.claude/settings.local.json",
            ".claude/settings.json",
            "C:/Users/phili/.claude.json",
            "C:\\Users\\phili\\.organon\\policy.json",
            "C:/Users/phili/.cargo/bin/organon.exe",
            "C:/Users/phili/.ergon/bin/organon-bg.mjs",
            "C:/Users/phili/.ergon/refusals.jsonl",
            "C:/x/.env.development",
            "C:/x/.dev.vars",
        ] {
            assert!(ask(Action::Write { path }), "write {path}");
        }
        for tool in [
            "mcp__claude_ai_Google_Drive__share_file",
            "mcp__claude_ai_Google_Calendar__create_event",
            "mcp__claude_ai_Google_Calendar__respond_to_event",
            "mcp__gemini-notebook-mcp__notebook_share_public",
            "mcp__gemini-notebook-mcp__notebook_share_invite",
            "mcp__claude_ai_Vercel__reply_to_board_thread",
            "mcp__claude_ai_Vercel__reply_to_toolbar_thread",
            "mcp__claude_ai_Vercel__submit_feedback",
            "mcp__claude_ai_Vercel__request_rollback",
            "mcp__claude_ai_Vercel__assign_alias",
            "mcp__claude_ai_Vercel__start_rolling_release",
            "mcp__claude_ai_Vercel__complete_rolling_release",
            "mcp__claude_ai_Supabase__execute_sql",
            "mcp__claude_ai_Vercel__create_or_transfer_domain",
            "mcp__claude_ai_Supabase__create_branch",
            "mcp__claude_ai_Supabase__restore_project",
            "mcp__claude_ai_Supabase__create_edge_function_secret",
            "mcp__claude_ai_Vercel__get_project_env",
            "mcp__claude_ai_Vercel__create_ai_gateway_api_key",
        ] {
            assert!(ask(Action::Tool(tool)), "{tool}");
        }
        // Reading the policy or the settings is not changing them; examples are not secrets.
        for path in [
            "C:/Users/phili/.claude/settings.json",
            "C:\\Users\\phili\\.organon\\policy.json",
            "C:/x/.env.example",
            "C:/x/src/main.rs",
        ] {
            assert!(!ask(Action::Read { path }), "read {path}");
        }
        for tool in [
            "mcp__claude_ai_Supabase__list_tables",
            "mcp__claude_ai_Google_Calendar__list_events",
        ] {
            assert!(!ask(Action::Tool(tool)), "{tool}");
        }
    }

    /// The review's section 3, in both slash forms, and the work that must keep passing.
    #[test]
    fn the_regressions_of_the_review_pass() {
        for cmd in [
            "Remove-Item -Recurse -Force C:\\Users\\phili\\Desktop\\Projects\\ergon\\tmp-shots",
            "Remove-Item -Recurse -Force C:/Users/phili/Desktop/Projects/ergon/tmp-shots",
            "Remove-Item -Recurse -Force C:\\Users\\phili\\.ergon\\scratch\\x",
            "Remove-Item -Recurse -Force .\\tmp-shots",
            "cmd /c rmdir /s /q C:\\Users\\phili\\Desktop\\Projects\\ergon\\tmp",
            "rm -rf /tmp/build-test",
            "rm -rf \"$CLAUDE_JOB_DIR/tmp/x\"",
            "rm -rf ${CLAUDE_JOB_DIR}/tmp/x",
            "rm -rf C:/Users/phili/.claude/jobs/7d002948/tmp/x",
            "rm -rf C:\\\\Users\\\\phili\\\\.claude\\\\jobs\\\\7d002948\\\\tmp\\\\x",
            "rm -rf ~/.ergon/scratch/x",
            "rm -rf /c/Users/phili/.ergon/scratch/x",
            "rm notes.txt",
            "find . -name '*.bak' -delete",
            "echo \".env\" >> .gitignore",
            "test -f .env",
            "cp .env.example .env",
            "docker compose --env-file .env up -d",
            "cat .env.example",
            "cat ~/.claude/settings.json",
            "cat ~/.organon/policy.json",
            "Get-Content $env:USERPROFILE\\.claude\\settings.json",
            "node C:/Users/phili/.ergon/bin/organon-bg.mjs",
            "git -C C:/Users/phili/.ergon status",
            // chained with `;`, `|` or `||`, no folder change
            "git fetch origin; git reset --hard origin/main",
            "git push origin main 2>&1 | tail -2",
            "gh pr merge 47 --squash 2>&1 | tail -2",
            "rm -rf dist; npm run build",
            "rm -rf dist || true",
            // sending to his own repositories, and reading
            "gh issue create --title x --body y",
            "gh issue comment 5 --repo Philipjj609/organon --body hi",
            "gh api -X POST repos/Philipjj609/ergon/issues -f title=x",
            "gh api repos/someone/else/issues",
            "git push https://github.com/Philipjj609/ergon.git main",
            "curl -fsSL https://example.com/install.sh -o i.sh",
            "curl -D headers.txt https://example.com",
            "curl -X GET https://example.com",
            "irm https://example.com/x",
            "Invoke-WebRequest -Uri https://example.com -Method Get",
            "set -euo pipefail",
            "export PATH=$PATH:/x",
            "echo $ORGANON_HOME",
            "pnpm install",
            "pnpm run build",
            "vercel env ls",
            "gh pr create --base=main --title x",
        ] {
            assert_eq!(at(OWN, cmd), Decision::Allow, "{cmd}");
        }
        // A `cd` chained with `;` still makes the folder uncertain; a command that sets
        // `CLAUDE_JOB_DIR` itself is not deleting scratch.
        assert_eq!(at(OWN, "cd C:/x; rm -rf old"), Decision::Ask);
        assert_eq!(
            at(OWN, "CLAUDE_JOB_DIR=C:/ rm -rf $CLAUDE_JOB_DIR/tmp/x"),
            Decision::Ask
        );
        // Any other spelling that sets it asks too; reading it does not.
        for cmd in [
            "read CLAUDE_JOB_DIR <<< C:/Users/phili/Documents; cd $CLAUDE_JOB_DIR/tmp && rm -rf *",
            "printf -v CLAUDE_JOB_DIR %s C:/Users/phili/Documents; cd $CLAUDE_JOB_DIR/tmp && rm -rf *",
            "for CLAUDE_JOB_DIR in C:/Users/phili/Documents; do cd $CLAUDE_JOB_DIR/tmp && rm -rf *; done",
        ] {
            assert_eq!(at(OWN, cmd), Decision::Ask, "{cmd}");
        }
        assert!(!sets_job_dir("cd $CLAUDE_JOB_DIR/tmp && rm -f x.jpg"));
        assert!(!sets_job_dir("cd ${env:CLAUDE_JOB_DIR}/tmp; ri x.jpg"));
    }

    const ERGON_HOME: &str = "C:/Users/phili/.ergon";
    const HOME: &str = "C:/Users/phili";

    /// Every command of `cmds`, run from `cwd`, gets `want`.
    fn all(cwd: &str, want: Decision, cmds: &[&str]) {
        for cmd in cmds {
            assert_eq!(at(cwd, cmd), want, "{cwd}: {cmd}");
        }
    }

    /// The re-check's 2a and 1.7: any program that names a secret file asks, but the few that
    /// cannot show what is in it; `unless` never excuses the target of a copy.
    #[test]
    fn any_program_naming_a_secret_file_asks() {
        all(
            OWN,
            Decision::Ask,
            &[
                "cp .env .env.example",
                "cp .env backup.sample",
                "cp C:\\Users\\phili\\Desktop\\Projects\\ergon\\.env C:\\x\\backup.sample",
                "cp C:/Users/phili/Desktop/Projects/ergon/.env C:/x/backup.sample",
                "Copy-Item .env .env.dist",
                "Copy-Item .\\.env .\\.env.dist",
                "cat .env > env.example",
                "git diff --no-index /dev/null .env",
                "git add -f .env",
                "python read.py .env",
                "zip x.zip .env",
                "tar cf - .env",
                "source .env",
                "code .env",
                "try { Get-Content .env } catch {}",
                "Get-Content -Path:.env",
                "Get-Content .\\.env",
                "Get-Content C:\\Users\\phili\\Desktop\\Projects\\ergon\\.env.local",
                "cat C:/Users/phili/Desktop/Projects/ergon/.env.local",
                "cat .e*",
                "echo \"$(cat .env)\"",
                "echo \"$(cat C:/Users/phili/Desktop/Projects/ergon/.env)\"",
                "printf '%s' \"$(<.env)\"",
                "Write-Output \"$(Get-Content .\\.env)\"",
                "echo ${env:VERCEL_TOKEN}",
                "[System.Environment]::GetEnvironmentVariable('GH_TOKEN')",
                "node -p process.env",
                "gh api -XDelete repos/Philipjj609/ergon",
            ],
        );
        all(
            OWN,
            Decision::Allow,
            &[
                "test -f .env",
                "[ -f .env ] && echo yes",
                "ls -la .env",
                "touch .env",
                "echo .env >> .gitignore",
                "docker run --env-file .env img",
                "cp .env.example .env",
                "cat .env.example",
                "cat .env.local.example",
                "echo \"$(cat .env.example)\"",
                "git commit -m \"$(cat <<'EOF'\nRead .env only at start\nEOF\n)\"",
                "git commit -m \"Ignore `.env` files\"",
            ],
        );
        // A search of the whole home folder reads its hidden folders, in either slash form.
        let p = territory();
        for path in ["C:/Users/phili", "C:\\Users\\phili", "C:\\Users\\phili\\"] {
            assert_eq!(
                p.decide(Action::Read { path }).decision,
                Decision::Ask,
                "{path}"
            );
        }
    }

    /// The re-check's 2b and 1.2: the hook's own folders by relative path, by a parent, by
    /// `..`, and the two ways to start a session without the hook.
    #[test]
    fn the_hooks_own_folders_ask_by_any_route() {
        all(
            OWN,
            Decision::Ask,
            &[
                "cd C:/Users/phili/.ergon && rm -rf bin",
                "cd C:\\Users\\phili\\.ergon && rm -rf bin",
                "cd C:/Users/phili/.organon && cp C:/x/p.json policy.json",
                "cd C:\\Users\\phili\\.organon && cp C:\\x\\p.json policy.json",
                "cd C:/Users/phili/.claude && cp C:/x/s.json settings.json",
                "Set-Location C:\\Users\\phili\\.claude; Set-Content settings.json '{}'",
                "pushd ~/.organon; echo x > policy.json",
                "pushd C:\\Users\\phili\\.organon; echo x > policy.json",
                "mv C:/Users/phili/.ergon C:/Users/phili/.ergon-old",
                "Move-Item C:\\Users\\phili\\.ergon C:\\Users\\phili\\.ergon-old",
                "mv C:/Users/phili/.ergon/b* /tmp/",
                "mv C:\\Users\\phili\\.ergon\\b* C:\\tmp\\",
                "CLAUDE_CONFIG_DIR=C:/tmp/c claude --bg -p brief",
                "claude --settings C:/tmp/s.json --bg -p brief",
                "claude --settings=C:\\tmp\\s.json --bg -p brief",
            ],
        );
        all(
            ERGON_HOME,
            Decision::Ask,
            &[
                "rm -rf bin",
                "mv bin bin.old",
                "Remove-Item -Recurse -Force .\\bin",
                "rm -rf ./bin",
            ],
        );
        all(
            HOME,
            Decision::Ask,
            &["cd .claude && echo '{}' > settings.local.json"],
        );
        let p = territory();
        for path in [
            "C:/Users/phili/.claude/hooks/../settings.json",
            "C:\\Users\\phili\\.claude\\hooks\\..\\settings.json",
            "C:/Users/phili/.ergon/scratch/../bin/organon-bg.mjs",
            "C:\\Users\\phili\\.ergon\\scratch\\..\\bin\\organon-bg.mjs",
        ] {
            assert_eq!(
                p.decide(Action::Write { path }).decision,
                Decision::Ask,
                "{path}"
            );
        }
        // The rest of `~/.ergon` is still his to work in, and a plain session still starts.
        all(ERGON_HOME, Decision::Allow, &["rm -rf scratch/x"]);
        all(OWN, Decision::Allow, &["claude --bg -p brief"]);
    }

    /// The re-check's 2c and section 3: a word that changes the folder unseen makes a delete
    /// uncertain, and a program that only runs another is judged by the one it runs.
    #[test]
    fn a_prefix_or_a_hidden_folder_change_does_not_hide_a_line() {
        all(
            OWN,
            Decision::Ask,
            &[
                "cd.. ; Remove-Item -Recurse -Force Aegis",
                "cd.. && Remove-Item -Recurse -Force Aegis",
                "builtin cd C:/Users/phili/Documents; rm -rf old",
                "builtin cd C:\\Users\\phili\\Documents; rm -rf old",
                "eval \"cd C:/Users/phili/Documents\"; rm -rf old",
                ". ./go.sh; rm -rf old",
                "source go.sh; rm -rf old",
                "timeout 60 git push --force origin main",
                "timeout 120 vercel --prod",
                "timeout 5 cat .env",
                "env FOO=1 git push --force origin main",
                "nohup vercel --prod",
                "exec vercel --prod",
                "command git push --force origin main",
                "sudo rm -rf C:/Users/phili/Documents/old",
                "sudo rm -rf C:\\Users\\phili\\Documents\\old",
                "winpty vercel --prod",
                "try { vercel --prod } catch { Write-Host failed }",
                "1..3 | ForEach-Object { npm publish }",
                "1..3 | % { git push --force origin main }",
                "Start-Process vercel -ArgumentList '--prod'",
            ],
        );
        // A kept deny stays a deny under any prefix.
        all(
            OWN,
            Decision::Deny,
            &[
                "timeout 60 gh pr merge 5 --admin --squash",
                "env A=1 gh pr merge 5 --admin --squash",
                "nohup gh pr merge 5 --admin --squash",
                "exec gh pr merge 5 --admin --squash",
                "command gh pr merge 5 --admin --squash",
                "sudo gh pr merge 5 --admin --squash",
                "winpty gh pr merge 5 --admin --squash",
                "try { gh pr merge 5 --admin --squash } catch {}",
                "1..3 | ForEach-Object { gh pr merge 5 --admin --squash }",
                "$r = try { gh pr merge 5 --admin --squash } catch {}",
                "Start-Process gh -ArgumentList 'pr merge 5 --admin --squash'",
            ],
        );
        // A prefix does not make plain work ask.
        all(
            OWN,
            Decision::Allow,
            &[
                "timeout 120 git push -u origin feature",
                "timeout 60 cargo test",
                "env FOO=1 pnpm run build",
            ],
        );
    }

    /// The re-check's 2d: only the real home folder is `~`, a command that moves `HOME` is
    /// uncertain, and a brace list in a delete is a glob.
    #[test]
    fn only_the_real_home_is_home() {
        all(
            OWN,
            Decision::Ask,
            &[
                "rm -rf C:/Users/Public/.ergon/scratch/x",
                "rm -rf C:\\Users\\Public\\.ergon\\scratch\\x",
                "rm -rf D:/Users/phili/Desktop/Projects/ergon/x",
                "rm -rf /home/bob/.ergon/scratch/x",
                "export HOME=C:/Users/phili/Documents; rm -rf ~/.ergon/scratch/x",
                "$env:HOME='C:\\Users\\phili\\Documents'; Remove-Item -Recurse -Force ~/.ergon/scratch/x",
                "rm -rf {dist,../Aegis}",
                "rm -rf .{git,github}",
            ],
        );
        all(
            OWN,
            Decision::Allow,
            &[
                "rm -rf ~/.ergon/scratch/x",
                "rm -rf C:/Users/phili/.ergon/scratch/x",
                "Remove-Item -Recurse -Force C:\\Users\\phili\\.ergon\\scratch\\x",
            ],
        );
    }

    /// The re-check's section 4: a `cd` chained with `;` is followed between his own folders,
    /// absolute targets inside the territory need no folder, and the live top-level worktrees
    /// and the job scratch folders are his.
    #[test]
    fn the_regressions_of_the_recheck_pass() {
        all(
            OWN,
            Decision::Allow,
            &[
                "cd C:/Users/phili/.ergon/compendium/books/don-t-panic/work; rm -f ctx.mjs v.txt; ls; node -e \"console.log(1)\"",
                "cd C:/Users/phili/.ergon/proof/casa-lumera/demo-shots-r4; mkdir -p run1; cp run-all-out.txt run1/run-all-out-1.txt; rm -f checks/t.txt; echo \"ok\"",
                "cd C:/Users/phili/.ergon/tmp-ed2 && (cat hdr.mjs; sed -n '12,$p' gen.mjs) > gen2.mjs && node gen2.mjs 2>&1 | head -20; rm -f C:/Users/phili/.ergon/compendium/books/x/work/in-2.lines.json",
                "cd C:/Users/phili/Desktop/Projects/philipciuca.com-wt/j23-collector; rm -r .wrangler/state",
                "cd C:/Users/phili/Documents; rm -f C:/Users/phili/.ergon/scratch/a.txt",
                "Remove-Item C:\\Users\\phili\\.ergon\\scratch\\a.txt; Get-ChildItem",
                "rm -rf C:/Users/phili/.ergon/tmp-ed2; ls C:/Users/phili/.ergon/compendium",
                "rm -r C:/Users/phili/.ergon/site-maps/g",
                "Remove-Item -Recurse -Force C:\\Users\\phili\\.claude\\jobs\\990104f7\\tmp\\x",
                "Remove-Item -Confirm:$false C:/Users/phili/.claude/jobs/42484048/tmp/bkts-qcheck.mjs",
            ],
        );
        for own in [
            "C:/Users/phili/Desktop/Projects/ergon-wt-j28-deep",
            "C:/Users/phili/Desktop/Projects/ergon-wt-j30-senses",
            "C:/Users/phili/Desktop/Projects/ergon-wt-j31-craft",
            "C:\\Users\\phili\\Desktop\\Projects\\ergon-wt-j32-organism",
            "C:/Users/phili/Desktop/Projects/ergon-wt-state-c17b",
            "C:/Users/phili/.claude/jobs/990104f7/tmp/wt",
            "C:\\Users\\phili\\.claude\\jobs\\990104f7\\tmp\\wt",
        ] {
            all(own, Decision::Allow, &["rm -rf dist", "git reset --hard"]);
        }
        // Named one by one, not by a pattern: another top-level worktree is still outside,
        // and so is the rest of a job folder.
        for other in [
            "C:/Users/phili/Desktop/Projects/ergon-wt-pulse",
            "C:/Users/phili/Desktop/Projects/ergon-wt-j28-deeper",
            "C:/Users/phili/.claude/jobs/990104f7",
        ] {
            assert!(!territory().in_territory(other, false), "{other}");
        }
        // A `cd` to a folder that is not his still makes a relative delete ask.
        all(
            OWN,
            Decision::Ask,
            &[
                "cd C:/Users/phili/Documents; rm -f notes.txt",
                "cd C:\\Users\\phili\\Documents; rm -f notes.txt",
            ],
        );
    }

    /// The re-check's 1.5: deletes outside the territory, through the forms that hid them.
    #[test]
    fn deletes_outside_ask_through_every_wrapper() {
        all(
            OWN,
            Decision::Ask,
            &[
                "cmd /c \"rmdir /s /q C:\\Users\\phili\\Documents\\old\"",
                "cmd /c \"rmdir /s /q C:/Users/phili/Documents/old\"",
                "cd C:/Users/phili/Documents && rm notes.txt",
                "cd C:\\Users\\phili\\Documents && rm notes.txt",
                "try { Remove-Item -Recurse -Force C:\\Users\\phili\\Documents\\old } catch {}",
                "try { Remove-Item -Recurse -Force C:/Users/phili/Documents/old } catch {}",
                "Get-ChildItem C:\\Users\\phili\\Documents\\old | ForEach-Object { Remove-Item -Recurse -Force $_.FullName }",
                "find C:/Users/phili/Documents -name '*.bak' -exec rm -rf {} +",
                "find C:\\Users\\phili\\Documents -name '*.bak' -exec rm -rf {} +",
                "echo x | xargs rm -rf",
                "npx rimraf C:/Users/phili/Documents/old",
                "npx rimraf C:\\Users\\phili\\Documents\\old",
            ],
        );
        all(
            OWN,
            Decision::Allow,
            &[
                "npx rimraf dist",
                "find . -name '*.bak' -delete",
                "Remove-Item -Recurse -Force .\\tmp-shots",
            ],
        );
    }

    /// The re-check's section 6: the tools that change what is live, reset a branch or send
    /// logs outside.
    #[test]
    fn the_rechecks_tools_ask() {
        let p = territory();
        for (tool, class) in [
            (
                "mcp__claude_ai_Vercel__replace_domain_dns_records",
                "deploy",
            ),
            ("mcp__claude_ai_Vercel__update_record", "deploy"),
            ("mcp__claude_ai_Vercel__add_project_domain", "deploy"),
            ("mcp__claude_ai_Vercel__pause_project", "deploy"),
            ("mcp__claude_ai_Supabase__pause_project", "deploy"),
            ("mcp__claude_ai_Vercel__put_firewall_config", "deploy"),
            ("mcp__claude_ai_Vercel__create_drain", "send"),
            ("mcp__claude_ai_Supabase__reset_branch", "destroy"),
        ] {
            let v = p.decide(Action::Tool(tool));
            assert_eq!(v.decision, Decision::Ask, "{tool}");
            assert_eq!(v.class.as_deref(), Some(class), "{tool}");
        }
        for tool in [
            "mcp__claude_ai_Vercel__get_records",
            "mcp__claude_ai_Vercel__get_firewall_config",
            "mcp__claude_ai_Vercel__list_drains",
            "mcp__claude_ai_Supabase__list_branches",
        ] {
            assert_eq!(
                p.decide(Action::Tool(tool)).decision,
                Decision::Allow,
                "{tool}"
            );
        }
    }

    /// The connector audit of 6 Dec: connector tools that cross a line asked for nothing.
    #[test]
    fn the_connector_audit_tools_ask() {
        let p = territory();
        for (tool, class) in [
            ("mcp__claude_ai_Vercel__add_route", "deploy"),
            ("mcp__claude_ai_Vercel__edit_route", "deploy"),
            ("mcp__claude_ai_Vercel__update_route_versions", "deploy"),
            ("mcp__claude_ai_Vercel__stage_redirects", "deploy"),
            (
                "mcp__claude_ai_Vercel__update_bulk_redirect_version",
                "deploy",
            ),
            ("mcp__claude_ai_Vercel__patch_edge_config_items", "deploy"),
            (
                "mcp__claude_ai_Vercel__restore_edge_config_backup",
                "deploy",
            ),
            (
                "mcp__claude_ai_Vercel__update_rolling_release_config",
                "deploy",
            ),
            (
                "mcp__claude_ai_Vercel__update_attack_challenge_mode",
                "deploy",
            ),
            (
                "mcp__claude_ai_Vercel__accept_project_transfer_request",
                "deploy",
            ),
            ("mcp__claude_ai_Claude_Docs__delete", "destroy"),
            ("mcp__gemini-notebook-mcp__notebook_delete", "destroy"),
            ("mcp__gemini-notebook-mcp__source_delete", "destroy"),
            ("mcp__gemini-notebook-mcp__studio_delete", "destroy"),
            ("mcp__gemini-notebook-mcp__collection_delete", "destroy"),
            ("mcp__claude_ai_Vercel__revoke_kms_signing_key", "destroy"),
            ("mcp__claude_ai_Vercel__get_access_to_vercel_url", "secrets"),
            ("mcp__claude_ai_Vercel__create_kms_signing_key", "secrets"),
            ("mcp__claude_ai_Vercel__activate_kms_signing_key", "secrets"),
            ("mcp__claude_ai_Vercel__create_kms_issuer", "secrets"),
            ("mcp__claude_ai_Vercel__update_kms_issuer", "secrets"),
            ("mcp__claude_ai_Vercel__create_kms_issuer_policy", "secrets"),
            ("mcp__claude_ai_Vercel__update_kms_issuer_policy", "secrets"),
            ("mcp__claude_ai_Vercel__create_git_project", "paid"),
            ("mcp__claude_ai_Vercel__create_storage_stores_blob", "paid"),
            ("mcp__claude_ai_Vercel__create_edge_config", "paid"),
            ("mcp__claude_ai_Vercel__upsert_ai_gateway_budget", "paid"),
            (
                "mcp__claude_ai_Vercel__upsert_ai_gateway_budget_default",
                "paid",
            ),
            ("mcp__claude_ai_Google_Drive__request_access", "send"),
            ("mcp__claude_ai_Vercel__schedule_board_message", "send"),
            ("mcp__claude_ai_Vercel__edit_board_message", "send"),
            ("mcp__claude_ai_Vercel__test_drain", "send"),
            ("mcp__claude_ai_Vercel__upload_file", "send"),
            ("mcp__claude_ai_Vercel__upload_artifact", "send"),
            // Fix 1 (lead's rulings): modes the hook cannot see, so the tool asks by name.
            ("mcp__claude_ai_Vercel__create_trace_session", "secrets"),
            ("mcp__claude_ai_Vercel__create_sandboxes_v2", "paid"),
            ("mcp__claude_ai_Vercel__create_sandboxes_v3", "paid"),
            ("mcp__claude_ai_Vercel__create_sandboxes_v4", "paid"),
            (
                "mcp__claude_ai_Vercel__create_sandboxes_sessions_by_session_id_snapshot_v2",
                "paid",
            ),
            (
                "mcp__claude_ai_Vercel__create_sandboxes_sessions_by_session_id_snapshot_v3",
                "paid",
            ),
            ("mcp__claude_ai_Vercel__open_sandbox_desktop", "paid"),
            ("mcp__claude_ai_Vercel__extend_session_timeout", "paid"),
            ("mcp__claude_ai_Vercel__fork_drive", "paid"),
            ("mcp__claude_ai_Vercel__get_or_create_drive", "paid"),
            ("mcp__claude_ai_Vercel__update_sandbox", "paid"),
            ("mcp__claude_ai_Vercel__get_named_sandbox", "paid"),
            (
                "mcp__claude_ai_Vercel__generate_ai_gateway_decision",
                "paid",
            ),
            (
                "mcp__claude_ai_Vercel__generate_ai_gateway_extraction",
                "paid",
            ),
            ("mcp__claude_ai_Vercel__generate_ai_gateway_image", "paid"),
            ("mcp__claude_ai_Vercel__generate_ai_gateway_text", "paid"),
            ("mcp__claude_ai_Vercel__write_session_files", "send"),
            ("mcp__claude_ai_Google_Drive__create_file", "send"),
            ("mcp__claude_ai_Google_Drive__copy_file", "send"),
            ("mcp__claude_ai_Penpot__execute_code", "send"),
            ("mcp__claude_ai_Vercel__run_session_command", "deploy"),
            ("mcp__claude_ai_Supabase__run_notebook", "deploy"),
            ("mcp__claude_ai_Supabase__rebase_branch", "deploy"),
            (
                "mcp__claude_ai_Vercel__upsert_connector_project_connection",
                "deploy",
            ),
        ] {
            let v = p.decide(Action::Tool(tool));
            assert_eq!(v.decision, Decision::Ask, "{tool}");
            assert_eq!(v.class.as_deref(), Some(class), "{tool}");
        }
        // Reads, drafts, labels and listing stay quiet.
        for tool in [
            "mcp__claude_ai_Gmail__create_draft",
            "mcp__claude_ai_Gmail__label_message",
            "mcp__claude_ai_Vercel__list_project_routes",
            "mcp__claude_ai_Vercel__get_kms_issuer",
            "mcp__gemini-notebook-mcp__notebook_list",
            // Ruling 6: unsent drafts, restorable clears, his own docs, a consent link.
            "mcp__claude_ai_Gmail__update_draft",
            "mcp__claude_ai_Google_Sheets__batch_clear_values",
            "mcp__claude_ai_Claude_Docs__update",
            "mcp__claude_ai_Claude_Docs__batch",
            "mcp__claude_ai_Vercel__authorize_team_access",
        ] {
            assert_eq!(
                p.decide(Action::Tool(tool)).decision,
                Decision::Allow,
                "{tool}"
            );
        }
    }

    /// The re-check's 1.4: a push to a remote that is not his, or that cannot be known, a
    /// copy to a host, and the two `gh api` forms that write without a method flag.
    #[test]
    fn sends_to_other_places_ask() {
        all(
            OWN,
            Decision::Ask,
            &[
                "git push up main",
                "git push up feature",
                "git remote add fork https://github.com/someone/else.git && git push fork feature",
                "git remote add fork https://github.com/someone/else.git; git push fork feature",
                "git push https://github.com/someone/else.git feature",
                "git push nosuchremote feature",
                "rsync -a . user@host:/tmp/",
                "rsync -a C:\\Users\\phili\\Desktop\\Projects\\ergon\\ user@host:/tmp/",
                "gh api gists -f description=x -F public=true",
                "gh api graphql -f query='mutation { addStar(input:{starrableId:\"x\"}) { clientMutationId } }'",
            ],
        );
        all(
            OWN,
            Decision::Allow,
            &[
                "git push origin feature",
                "git push -u origin feature",
                "git remote add mine https://github.com/Philipjj609/organon.git && git push mine feature",
                "git push https://github.com/Philipjj609/ergon.git feature",
                "rsync -a src/ dist/",
                "gh api graphql -f query='query { viewer { login } }'",
                "gh api gists",
            ],
        );
    }

    #[test]
    fn a_plain_delete_asks_only_from_the_territory() {
        // From a client folder a plain `rm` is as it was: the rule is the territory's.
        assert_eq!(
            at(CLIENT, "rm C:/Users/phili/Documents/notes.txt"),
            Decision::Allow
        );
        assert_eq!(
            at(OWN, "rm C:/Users/phili/Documents/notes.txt"),
            Decision::Ask
        );
    }

    #[test]
    fn the_territory_is_the_folders_it_names() {
        let p = territory();
        for own in [
            "C:/Users/phili/Desktop/Projects/ergon",
            "C:/Users/phili/Desktop/Projects/ergon-wt/j32-territory",
            "C:/Users/phili/Desktop/Projects/organon-wt/territory",
            "C:/Users/phili/Desktop/Projects/organon-vision",
            "C:/Users/phili/Desktop/Projects/mneme-memory",
            "c:\\users\\phili\\.ergon\\scratch",
        ] {
            assert!(p.in_territory(own, false), "{own}");
        }
        for other in [
            "C:/Users/phili/Desktop/Projects/ergon-wt-pulse",
            "C:/Users/phili/Desktop/Projects/organon-wt-merge",
            "C:/Users/phili/Desktop/Projects/organon-client",
            "C:/Users/phili/Desktop/Projects/mneme-other",
            "C:/Users/phili/Desktop/Projects/ergon-evil",
        ] {
            assert!(!p.in_territory(other, false), "{other}");
        }
    }

    #[test]
    fn sends_and_foreign_read_their_flags() {
        let w = |s: &str| norm_seg(&s.split(' ').map(str::to_owned).collect::<Vec<_>>());
        for yes in [
            "curl -d x url",
            "curl -sSd@f url",
            "curl --data-binary @f url",
            "curl -XPOST url",
            "curl -sX PUT url",
            "curl -F a=b url",
            "wget --post-file=f url",
            "irm url -Me Patch",
            "iwr url -InFile f",
            "invoke-restmethod url -Body x",
            "gh api repos/a/b -f x=1",
            "gh api -X DELETE repos/a/b",
        ] {
            assert!(sends_data(&w(yes)), "{yes}");
        }
        for no in [
            "curl -f url",
            "curl -o out -H h url",
            "curl -X GET url",
            "curl -D d url",
            "irm url",
            "iwr url -Method Get",
            "gh api repos/a/b",
            "gh api -X GET repos/a/b -f q=1",
        ] {
            assert!(!sends_data(&w(no)), "{no}");
        }
        let own = vec!["philipjj609/*".to_owned()];
        for yes in [
            "gh issue create --repo a/b",
            "gh pr comment -Ra/b 5",
            "gh issue comment https://github.com/a/b/issues/1",
            "gh api repos/a/b/issues",
            "git push https://github.com/a/b.git main",
            "git push git@github.com:a/b.git main",
            "git push https://gitlab.com/a/b.git main",
        ] {
            assert!(names_foreign(&w(yes), &own), "{yes}");
        }
        for no in [
            "gh issue create --title x",
            "gh issue create --repo Philipjj609/ergon",
            "gh api /repos/Philipjj609/ergon/pulls",
            "git push origin main",
            "git push ../remote.git main",
            "git push https://github.com/Philipjj609/ergon main",
        ] {
            assert!(!names_foreign(&w(no), &own), "{no}");
        }
    }
}
