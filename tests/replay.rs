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

/// A checkout whose `origin` reads as GitHub and pushes to a bare repository.
struct Repo(tempfile::TempDir);

impl Repo {
    fn new() -> Self {
        let repo = Self(tempfile::tempdir().unwrap());
        let bare = repo.0.path().join("bare");
        run(repo.0.path(), "git", &["init", "-q", "--bare", "bare"]);
        run(repo.0.path(), "git", &["init", "-q", "-b", "main", "web"]);
        for (key, value) in [
            ("user.name", "dev"),
            ("user.email", "dev@example.com"),
            ("remote.origin.url", "git@github.com:acme/web.git"),
            ("remote.origin.pushurl", bare.to_str().unwrap()),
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
        run(&self.dir(), "git", args)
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

    fn rebuilt(&self, args: &[&str]) -> (String, String, String) {
        let output = self.replay(args);
        assert!(output.status.success(), "{args:?}: {output:?}");
        let commands = String::from_utf8(output.stdout).unwrap();
        let (_, head) = commands.lines().next().unwrap().rsplit_once(' ').unwrap();
        let head = head.to_owned();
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
        let commands: Vec<_> = commands.lines().collect();
        let bare = repo.0.path().join("bare");
        run(&repo.dir(), "sh", &["-c", commands[0]]);
        let pushed = run(&bare, "git", &["branch", "--format=%(refname:short)"]);
        assert_eq!(pushed, format!("{head}\n{head}-base"));
        run(&repo.dir(), "sh", &["-c", &commands[4..].join(" && ")]);
        assert_eq!(run(&bare, "git", &["branch"]), "");
        assert_eq!(repo.git(&["branch", "--list", "change-*"]), "");
    }
}

#[test]
fn a_fork_checkout_uses_only_the_upstream_repository() {
    let repo = Repo::new();
    let (fork, upstream) = (repo.0.path().join("bare"), repo.0.path().join("upstream"));
    run(repo.0.path(), "git", &["init", "-q", "--bare", "upstream"]);
    let push = upstream.to_str().unwrap();
    repo.git(&["remote", "set-url", "origin", "git@github.com:fork/web.git"]);
    repo.git(&["remote", "add", "upstream", "git@github.com:acme/web.git"]);
    repo.git(&["remote", "set-url", "--push", "upstream", push]);
    repo.land();
    repo.commit("src/app.rs", "landed upstream\n", "Change");
    repo.git(&["update-ref", "refs/remotes/upstream/main", "main"]);
    repo.refused(&["--commit", "main"], "no remote-tracking branch of origin");

    let (commands, head, _) = repo.rebuilt(&["--commit", "main", "--remote", "upstream"]);
    assert_eq!(commands.matches("git push 'upstream' ").count(), 2);
    let target = "--repo 'https://github.com/acme/web'";
    assert_eq!(commands.matches(target).count(), 3, "{commands}");
    assert!(!commands.contains("origin") && !commands.contains("fork"));
    let commands: Vec<_> = commands.lines().collect();
    run(&repo.dir(), "sh", &["-c", commands[0]]);
    let pushed = run(&upstream, "git", &["branch", "--format=%(refname:short)"]);
    assert_eq!(pushed, format!("{head}\n{head}-base"));
    assert_eq!(run(&fork, "git", &["branch"]), "");
    run(&repo.dir(), "sh", &["-c", &commands[4..].join(" && ")]);
    assert_eq!(run(&upstream, "git", &["branch"]), "");

    repo.land();
    let mismatch = ["--commit", "main", "--repo", "acme/web"];
    repo.refused(&mismatch, "unexpected argument '--repo'");
    let replay = ["--commit", "main", "--remote", "upstream"];
    let set_push = |url| repo.git(&["remote", "set-url", "--push", "upstream", url]);
    set_push("git@github.com:fork/web.git");
    let reason = "fetches from github.com/acme/web but pushes to github.com/fork/web";
    repo.refused(&replay, reason);
    set_push("https://github.com/Acme/web.git");
    repo.rebuilt(&replay);
}

#[test]
fn what_should_not_be_pushed_is_refused_without_branches() {
    let repo = Repo::new();
    let commit = ["--commit", "main"];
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
    repo.refused(&allowed, "the remote origin names no hosted repository");
}
