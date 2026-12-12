//! `proofline replay` on temporary repositories: what it rebuilds, what it
//! leaves alone and the commands it prints.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn run(dir: &Path, program: &str, args: &[&str]) -> String {
    let mut command = Command::new(program);
    let output = command.current_dir(dir).args(args).output().unwrap();
    assert!(output.status.success(), "{program} {args:?}: {output:?}");
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

/// A checkout whose `origin` is GitHub's acme/web, with bare repositories that
/// stand in for acme/web and fork/web only when printed commands run.
struct Repo(tempfile::TempDir);

impl Repo {
    fn new() -> Self {
        let repo = Self(tempfile::tempdir().unwrap());
        for owner in ["acme", "fork", "web"] {
            let bare = if owner == "web" { "-q" } else { "--bare" };
            repo.git_in(owner, &["init", "-q", bare, "-b", "main", "."]);
        }
        for (key, value) in [
            ("user.name", "dev"),
            ("user.email", "dev@example.com"),
            ("remote.origin.url", "git@github.com:acme/web.git"),
        ] {
            repo.git(&["config", key, value]);
        }
        repo.commit("src/app.rs", "one\ntwo\nthree\n", "Start");
        repo.commit(".github/workflows/ci.yml", "on: push\n", "Add CI");
        repo
    }

    fn dir(&self) -> PathBuf {
        self.0.path().join("web")
    }

    fn git(&self, args: &[&str]) -> String {
        self.git_in("web", args)
    }

    fn git_in(&self, directory: &str, args: &[&str]) -> String {
        let directory = self.0.path().join(directory);
        std::fs::create_dir_all(&directory).unwrap();
        run(&directory, "git", args)
    }

    fn write(&self, path: &str, text: &str) {
        let path = self.dir().join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn commit(&self, path: &str, text: &str, message: &str) {
        self.write(path, text);
        self.git(&["add", "--all"]);
        self.git(&["commit", "-qm", message]);
    }

    fn land(&self) {
        self.git(&["update-ref", "refs/remotes/origin/main", "main"]);
    }

    /// Runs in a subdirectory, which no printed path or tree may depend on.
    fn replay(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_proofline"))
            .current_dir(self.dir().join("src"))
            .args(["--base-url", "http://127.0.0.1:9", "replay"])
            .args(args)
            .env("GIT_LITERAL_PATHSPECS", "1")
            .output()
            .unwrap()
    }

    fn sh(&self, commands: &[&str]) {
        let mut command = Command::new("sh");
        let command = command
            .current_dir(self.dir())
            .args(["-c", &commands.join(" && ")]);
        command
            .env("GIT_CONFIG_COUNT", "2")
            .env("GIT_SSH_COMMAND", "false");
        for (index, owner) in ["acme", "fork"].into_iter().enumerate() {
            let bare = self.0.path().join(owner).display().to_string();
            let key = format!("url.{bare}.insteadOf");
            command.env(format!("GIT_CONFIG_KEY_{index}"), key);
            let url = format!("git@github.com:{owner}/web.git");
            command.env(format!("GIT_CONFIG_VALUE_{index}"), url);
        }
        let output = command.output().unwrap();
        assert!(output.status.success(), "{commands:?}: {output:?}");
    }

    fn refs(&self, owner: &str) -> String {
        self.git_in(owner, &["for-each-ref", "--format=%(refname)"])
    }

    fn rebuilt(&self, args: &[&str]) -> (String, String, String) {
        let output = self.replay(args);
        assert!(output.status.success(), "{args:?}: {output:?}");
        let commands = String::from_utf8(output.stdout).unwrap();
        let push = commands.lines().next().unwrap();
        let head = push.rsplit_once(['/', ' ']).unwrap().1.to_owned();
        (commands, head, String::from_utf8(output.stderr).unwrap())
    }

    fn refused(&self, args: &[&str], reason: &str) {
        let output = self.replay(args);
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert_eq!(output.status.code(), Some(1), "{args:?}: {stderr}");
        assert!(stderr.contains(reason), "{args:?}: {stderr}");
        assert!(output.stdout.is_empty());
        assert_eq!(self.git(&["branch", "--list", "change-*"]), "");
    }
}

#[test]
fn squash_merge_and_range_rebuild_the_original_diff_and_touch_nothing_else() {
    let repo = Repo::new();
    repo.write(".github/workflows/ci.yml", "on: pull_request\n");
    repo.write("docs/CODEOWNERS", "* @acme/all\n");
    repo.write("logo.bin", "\0\u{1}");
    repo.commit("src/app.rs", "one\n2\nthree\n", "Squash (#12)");
    repo.git(&["switch", "-qc", "topic"]);
    repo.commit("src/new file.rs", "new\n", "Topic");
    repo.git(&["switch", "-q", "main"]);
    repo.commit("src/other.rs", "other\n", "Meanwhile");
    repo.git(&["merge", "-q", "--no-ff", "-m", "Merge topic", "topic"]);
    repo.land();
    repo.commit("src/app.rs", "not landed\n", "Local work");
    repo.git(&["sparse-checkout", "set", "src"]);
    repo.write("src/app.rs", "staged\n");
    repo.git(&["add", "--all"]);
    repo.write("src/app.rs", "unstaged\n");
    let state = || {
        let refs = repo.git(&["show-ref"]);
        let others = refs.lines().filter(|line| !line.contains("/change-"));
        let refs: String = others.collect();
        let index = std::fs::read(repo.dir().join(".git/index")).unwrap();
        let file = std::fs::read(repo.dir().join("src/app.rs")).unwrap();
        (refs, index, file, repo.git(&["symbolic-ref", "HEAD"]))
    };
    let before = state();
    for (option, revision, base, head) in [
        ("--commit", "origin/main~2", "main~4", "main~3"),
        ("--commit", "origin/main", "main~2", "main~1"),
        ("--range", "main~4..origin/main", "main~4", "main~1"),
    ] {
        let first = repo.rebuilt(&[option, revision]);
        let parent = format!("{}-base", first.1);
        let only = ["--", ".", ":!.github/workflows", ":!docs/CODEOWNERS"];
        let original = [&["diff", "--binary", base, head], &only[..]].concat();
        let rebuilt = repo.git(&["diff", "--binary", &parent, &first.1]);
        assert_eq!(rebuilt, repo.git(&original));
        for branch in [&parent, &first.1] {
            let files = repo.git(&["ls-tree", "-r", "--name-only", branch]);
            let kept = files.contains("ci.yml") || files.contains("CODEOWNERS");
            assert!(!kept, "{files}");
        }
        let left_out = "change: .github/workflows/ci.yml, docs/CODEOWNERS.";
        assert_eq!(first.2.contains(left_out), base == "main~4", "{}", first.2);
        assert_eq!(repo.rebuilt(&[option, revision]), first);
    }
    assert_eq!(state(), before);
}

#[test]
fn printed_commands_hide_the_original_and_run_in_a_shell() {
    let repo = Repo::new();
    for (message, title) in [
        ("Don't drop $TOKEN (fixes #12)", r"'Don'\''t drop $TOKEN'"),
        ("web#12: high-5 GH-12 https://acme.test/12", "'high-5'"),
        ("Merge pull request #12 from a/b\n\nKeep (#12)", "'Keep'"),
        ("#12", "'Change'"),
    ] {
        repo.commit("src/app.rs", message, message);
        repo.land();
        let (commands, head, _) = repo.rebuilt(&["--commit", "main"]);
        let create = format!("--base {head}-base --head {head} --title {title} --body ''");
        assert!(commands.contains(&create), "{commands}");
        let messages = repo.git(&["log", "--format=%B", "-2", &head]);
        assert_eq!(messages.matches("[skip ci]").count(), 2, "{messages}");
        for hint in ["#12", "GH-12", "acme.test", "replay"] {
            assert!(!(commands.clone() + &messages).contains(hint), "{commands}");
        }
        pushes_and_cleans_up(&repo, &commands, &head);
    }
}

#[test]
fn a_fork_checkout_uses_only_the_upstream_repository() {
    let repo = Repo::new();
    repo.git(&["remote", "set-url", "origin", "git@github.com:fork/web.git"]);
    repo.git(&["remote", "add", "upstream", "git@github.com:acme/web.git"]);
    repo.land();
    repo.commit("src/app.rs", "landed upstream\n", "Change");
    repo.git(&["update-ref", "refs/remotes/upstream/main", "main"]);
    repo.refused(&["--commit", "main"], "no remote-tracking branch of origin");

    let (commands, head, _) = repo.rebuilt(&["--commit", "main", "--remote", "upstream"]);
    assert_eq!(commands.matches(" 'upstream' ").count(), 2);
    let target = "--repo 'https://github.com/acme/web'";
    assert_eq!(commands.matches(target).count(), 3, "{commands}");
    assert!(!commands.contains("origin") && !commands.contains("fork"));
    pushes_and_cleans_up(&repo, &commands, &head);

    repo.land();
    let mismatch = ["--commit", "main", "--repo", "acme/web"];
    repo.refused(&mismatch, "unexpected argument '--repo'");
}

/// Runs the printed push and cleanup, which must reach acme/web alone, under
/// the exact branch names.
fn pushes_and_cleans_up(repo: &Repo, commands: &str, head: &str) {
    let commands: Vec<_> = commands.lines().collect();
    repo.sh(&commands[..1]);
    let pushed = format!("refs/heads/{head}\nrefs/heads/{head}-base");
    assert_eq!((repo.refs("acme"), repo.refs("fork")), (pushed, "".into()));
    repo.sh(&commands[4..]);
    let left = repo.refs("acme") + &repo.git(&["branch", "--list", "change-*"]);
    assert_eq!(left, "");
}

#[test]
fn a_push_that_may_miss_the_pull_request_repository_is_refused() {
    let repo = Repo::new();
    repo.commit("src/app.rs", "landed\n", "Change");
    repo.land();
    let commit = ["--commit", "main"];
    let set_push = |url: &str| repo.git(&["remote", "set-url", "--push", "origin", url]);
    let mirror = repo.0.path().join("acme").display().to_string();
    set_push(&mirror);
    repo.refused(&commit, &format!("origin pushes to {mirror}, not an https"));
    set_push("ftp://me:secret@mirror.example/web");
    repo.refused(&commit, "pushes to ftp://mirror.example/web, not");
    set_push("http://github.com/acme/web");
    repo.refused(&commit, "pushes to http://github.com/acme/web, not");
    set_push("");
    repo.refused(&commit, "pushes to an empty URL");
    let dash = ["--commit=main", "--remote=--mirror"];
    repo.refused(&dash, "--mirror is not a remote");
    set_push("git@github.com:fork/web.git");
    let fork = "origin fetches from github.com/acme/web but pushes to github.com/fork/web";
    repo.refused(&commit, fork);
    repo.git(&["config", "--unset", "remote.origin.pushurl"]);
    for key in ["remote.origin.receivepack", "remote.origin.vcs"] {
        repo.git(&["config", key, "x"]);
        repo.refused(&commit, &format!("{key} is set"));
        repo.git(&["config", "--unset", key]);
    }
    let to_fork = "url.git@github.com:fork/";
    repo.git(&[
        "config",
        &format!("{to_fork}.pushInsteadOf"),
        "git@github.com:acme/",
    ]);
    repo.refused(&commit, fork);
    repo.git(&["config", "--remove-section", to_fork]);
    let alias = "git@github.com-work:acme/web.git";
    repo.git(&["remote", "set-url", "origin", alias]);
    repo.refused(&commit, "use an https remote URL");
    let home = "ssh://git@github.com/~/acme/web";
    repo.git(&["remote", "set-url", "origin", home]);
    repo.refused(&commit, "use an https remote URL");

    repo.git(&["remote", "set-url", "origin", "https://github.com/acme/web"]);
    set_push("ssh://git@ssh.github.com:443/Acme/web.git");
    repo.rebuilt(&commit);
}

#[test]
fn a_renaming_push_refspec_and_github_enterprise_still_work() {
    let repo = Repo::new();
    repo.commit("src/app.rs", "landed\n", "Change");
    repo.land();
    let rename = "refs/heads/*:refs/heads/mine/*";
    repo.git(&["config", "remote.origin.push", rename]);
    repo.git(&["config", "push.followTags", "true"]);
    repo.git(&["tag", "-am", "Release", "v1", "main~1"]);
    let (commands, head, _) = repo.rebuilt(&["--commit", "main"]);
    pushes_and_cleans_up(&repo, &commands, &head);
    let enterprise = "https://ghe.example:8443/acme/web.git";
    repo.git(&["remote", "set-url", "origin", enterprise]);
    let (commands, _, _) = repo.rebuilt(&["--commit", "main"]);
    let target = "--repo 'https://ghe.example:8443/acme/web'";
    assert_eq!(commands.matches(target).count(), 3, "{commands}");
}

#[test]
fn what_should_not_be_pushed_is_refused_without_branches() {
    let repo = Repo::new();
    let commit = ["--commit", "main"];
    let fork = "git@github.com:fork/web.git";
    repo.git(&["remote", "add", "origin/fork", fork]);
    repo.git(&["update-ref", "refs/remotes/origin/fork/main", "main"]);
    repo.refused(&commit, "no remote-tracking branch of origin");
    repo.land();
    repo.refused(&commit, "no files to review outside");
    repo.refused(&["--range", "main..main~1"], "no remote-tracking branch");
    let both = ["--commit", "main", "--range", "main~1..main"];
    repo.refused(&both, "cannot be used with");

    let key = format!("key = \"AKIA{}\"\n", "A".repeat(16));
    repo.commit("src/key.rs", &key, "Add key");
    repo.land();
    repo.refused(&commit, "src/key.rs");
    let allowed = [
        "--commit=main",
        "--allow-path=src/key.rs",
        "--remote=origin",
    ];
    let (_, head, _) = repo.rebuilt(&allowed);
    repo.git(&["branch", "-D", &format!("{head}-base")]);
    repo.git(&["branch", "-f", &head, "main"]);
    assert_eq!(repo.replay(&allowed).status.code(), Some(1));
    assert_eq!(repo.git(&["branch", "--list", "change-*"]), head);
    repo.git(&["branch", "-D", &head]);
    let gitlab = "https://gitlab.com/acme/web.git";
    repo.git(&["remote", "set-url", "origin", gitlab]);
    repo.refused(&allowed, "gitlab.com is a gitlab host");
    repo.git(&["remote", "set-url", "origin", "/srv/web.git"]);
    repo.refused(&allowed, "the remote origin names no GitHub repository");
}
