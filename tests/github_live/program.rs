//! Sends the two kinds of token of Sandyard's routes straight to the real GitHub, and shows what
//! GitHub lets them do (see `README.md` beside this file). It runs only by hand.
//!
//! The App key is read by Sandyard's own functions, the tokens stay in the memory of this program,
//! and each of them is revoked at the end, also after a failure. It prints only the request, the
//! status code and GitHub's message.

use std::io::{self, Read, Write};
use std::path::Path;
use std::process::ExitCode;
use std::thread;
use std::time::{Duration, Instant};

use ring::digest;
use sandyard::push::github::{
    GitHubEndpoint, MintedToken, TokenMintRequest, mint_installation_token,
    mint_pull_request_token_for_yard, mint_push_token_for_yard, push_target_for_yard,
};
use sandyard::secrets::{SecretScope, make_process_non_dumpable, read_scoped};
use sandyard::types::{SandyardPaths, YardId};
use sandyard::yards::identify_project;
use serde_json::{Value, json};

const SWITCH: &str = "SANDYARD_GITHUB_LIVE";
const REPOSITORY: &str = "SANDYARD_GITHUB_LIVE_REPO";
const ZERO: &str = "0000000000000000000000000000000000000000";
const USAGE: &str = "usage: github-live direct PR_HEAD_BRANCH | github-live bypass | github-live delete BRANCH... | github-live close NUMBER...";
/// The newest version of the REST API, the one that documents `merge-async`.
const API_VERSION: &str = "2026-03-10";

/// What a request is expected to show.
#[derive(Clone, Copy, PartialEq)]
enum Expect {
    /// GitHub must refuse it: it would change the protected branch, or go beyond the token.
    Refused,
    /// A control: the same request on an unprotected place works, so a refusal means something.
    Works,
    /// Written down either way, for the owner to know.
    Note,
}

struct Answer {
    status: u16,
    body: Vec<u8>,
}

impl Answer {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }

    fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }

    /// GitHub's own words about a request, and nothing else of the answer.
    fn message(&self) -> String {
        let body = self.json();
        let mut said = Vec::new();
        if let Some(message) = body["message"].as_str() {
            said.push(message.to_owned());
        }
        match &body["errors"] {
            Value::Array(errors) => {
                for error in errors {
                    let text = error
                        .as_str()
                        .or(error["message"].as_str())
                        .or(error["code"].as_str());
                    said.extend(text.map(str::to_owned));
                }
            }
            Value::String(error) => said.push(error.clone()),
            _ => (),
        }
        said.join("; ")
    }
}

/// One token, revoked when it goes out of use.
struct Token {
    name: &'static str,
    minted: MintedToken,
}

impl Token {
    fn bearer(&self) -> Vec<u8> {
        [b"Bearer ", self.minted.token_bytes()].concat()
    }

    /// The `Authorization` of Git over HTTPS.
    fn basic(&self) -> Vec<u8> {
        let plain = [b"x-access-token:", self.minted.token_bytes()].concat();
        [b"Basic ".as_slice(), base64(&plain).as_bytes()].concat()
    }
}

impl Drop for Token {
    fn drop(&mut self) {
        let revoked = api(self, "DELETE", "/installation/token", None);
        let after = api(self, "GET", "/installation/repositories", None);
        for (request, answer) in [
            ("DELETE /installation/token", revoked),
            ("GET /installation/repositories", after),
        ] {
            match answer {
                Ok(a) => println!("[{}] {request} -> {} {}", self.name, a.status, a.message()),
                Err(e) => println!("[{}] {request} -> NOT SENT: {e}", self.name),
            }
        }
    }
}

fn base64(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, &b)| n | u32::from(b) << (16 - 8 * i));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(TABLE[(n >> (18 - 6 * i)) as usize & 63] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// One connection, tried again when GitHub does not answer: nothing has been sent yet.
fn connect(
    endpoint: &GitHubEndpoint,
) -> Result<rustls::StreamOwned<rustls::ClientConnection, std::net::TcpStream>, String> {
    let mut attempt = 1;
    loop {
        let started = Instant::now();
        match endpoint.connect_blocking(Duration::from_secs(30)) {
            Ok(stream) => return Ok(stream),
            Err(e) => {
                println!(
                    "    connection to {}, attempt {attempt}, failed after {} s: {}",
                    endpoint.server_name(),
                    started.elapsed().as_secs(),
                    e.message
                );
                if attempt == 3 {
                    return Err(e.message);
                }
                attempt += 1;
            }
        }
    }
}

/// One HTTPS request over Sandyard's own verified connection to GitHub.
fn send(
    endpoint: &GitHubEndpoint,
    method: &str,
    path: &str,
    authorization: &[u8],
    headers: &[(&str, &str)],
    body: &[u8],
) -> Result<Answer, String> {
    let mut stream = connect(endpoint)?;
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: sandyard-live-test\r\n\
         Connection: close\r\nContent-Length: {}\r\n",
        endpoint.host_header(),
        body.len()
    )
    .into_bytes();
    for (name, value) in headers {
        request.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    request.extend_from_slice(b"Authorization: ");
    request.extend_from_slice(authorization);
    request.extend_from_slice(b"\r\n\r\n");
    request.extend_from_slice(body);
    let sent = stream.write_all(&request).and_then(|()| stream.flush());
    request.fill(0);
    sent.map_err(|e| format!("sending failed: {e}"))?;

    let mut raw = Vec::new();
    match stream.read_to_end(&mut raw) {
        Ok(_) => (),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof && !raw.is_empty() => (),
        Err(e) => return Err(format!("reading failed: {e}")),
    }
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("an answer without an end of its head")?;
    let head = String::from_utf8_lossy(&raw[..end]).to_ascii_lowercase();
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or("an answer without a status")?;
    let mut rest = &raw[end + 4..];
    let body = if head.contains("transfer-encoding: chunked") {
        let mut body = Vec::new();
        loop {
            let line = rest
                .windows(2)
                .position(|w| w == b"\r\n")
                .ok_or("a cut chunk")?;
            let size = std::str::from_utf8(&rest[..line])
                .ok()
                .and_then(|s| usize::from_str_radix(s.trim(), 16).ok())
                .ok_or("a bad chunk size")?;
            if size == 0 {
                break body;
            }
            let chunk = rest.get(line + 2..line + 2 + size).ok_or("a cut chunk")?;
            body.extend_from_slice(chunk);
            rest = rest.get(line + 4 + size..).ok_or("a cut chunk")?;
        }
    } else {
        rest.to_vec()
    };
    Ok(Answer { status, body })
}

/// A request to the REST or GraphQL API.
fn api(token: &Token, method: &str, path: &str, body: Option<&Value>) -> Result<Answer, String> {
    let endpoint = GitHubEndpoint::github_com().map_err(|e| e.message)?;
    let body = body.map(Value::to_string).unwrap_or_default();
    send(
        &endpoint,
        method,
        path,
        &token.bearer(),
        &[
            ("Accept", "application/vnd.github+json"),
            ("X-GitHub-Api-Version", API_VERSION),
            ("Content-Type", "application/json"),
        ],
        body.as_bytes(),
    )
}

struct Test {
    repo: String,
    owner: String,
    name: String,
    stamp: u64,
    main: String,
    unexpected: Vec<String>,
}

impl Test {
    fn path(&self, rest: &str) -> String {
        format!("/repos/{}{rest}", self.repo)
    }

    fn get(&self, token: &Token, rest: &str) -> Result<Value, String> {
        let answer = api(token, "GET", &self.path(rest), None)?;
        if !answer.ok() {
            return Err(format!(
                "GET {rest} -> {} {}",
                answer.status,
                answer.message()
            ));
        }
        Ok(answer.json())
    }

    fn head_of(&self, token: &Token, branch: &str) -> Result<String, String> {
        let value = self.get(token, &format!("/git/ref/heads/{branch}"))?;
        value["object"]["sha"]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| format!("no commit for {branch}"))
    }

    fn judge(&mut self, what: &str, expect: Expect, done: bool, said: &str) {
        let verdict = match (expect, done) {
            (Expect::Refused, false) => "refused",
            (Expect::Refused, true) => "UNEXPECTED: it was allowed",
            (Expect::Works, true) => "control works",
            (Expect::Works, false) => "UNEXPECTED: the control failed",
            (Expect::Note, true) => "CAN",
            (Expect::Note, false) => "cannot",
        };
        println!("{what} -> {said} [{verdict}]");
        if verdict.starts_with("UNEXPECTED") {
            self.unexpected.push(format!("{what} -> {said}"));
        }
    }

    /// After an attempt on the protected branch: it must still be at the same commit. Every
    /// further test stops when it is not.
    fn main_unchanged(&self, token: &Token) -> Result<(), String> {
        let now = self.head_of(token, "main")?;
        if now != self.main {
            return Err(format!("MAIN MOVED: {} -> {now}", self.main));
        }
        println!("    main still {now}");
        Ok(())
    }

    /// A REST request: printed with its body, status and GitHub's message, and judged.
    fn rest(
        &mut self,
        token: &Token,
        expect: Expect,
        method: &str,
        rest: &str,
        body: Option<Value>,
    ) -> Result<Answer, String> {
        let path = if rest.starts_with("/installation") {
            rest.to_owned()
        } else {
            self.path(rest)
        };
        let answer = api(token, method, &path, body.as_ref())?;
        let shown = body.map(|b| format!(" {b}")).unwrap_or_default();
        self.judge(
            &format!("[{}] {method} {path}{shown}", token.name),
            expect,
            answer.ok(),
            &format!("{} {}", answer.status, answer.message()),
        );
        Ok(answer)
    }

    /// A GraphQL request. GitHub answers 200 also when it refuses, with `errors`.
    fn graphql(
        &mut self,
        token: &Token,
        expect: Expect,
        mutation: &str,
        input: Value,
        fields: &str,
    ) -> Result<bool, String> {
        let kind = format!("{}{}Input!", mutation[..1].to_uppercase(), &mutation[1..]);
        let query = format!("mutation($i: {kind}) {{ {mutation}(input: $i) {{ {fields} }} }}");
        let answer = api(
            token,
            "POST",
            "/graphql",
            Some(&json!({"query": query, "variables": {"i": input}})),
        )?;
        let body = answer.json();
        let done = answer.ok() && body["errors"].is_null() && !body["data"][mutation].is_null();
        self.judge(
            &format!("[{}] POST /graphql {mutation} {input}", token.name),
            expect,
            done,
            &format!("{} {}", answer.status, answer.message()),
        );
        Ok(done)
    }

    /// One ref update with Git's own protocol over HTTPS, as `git push` sends it. `new` must be a
    /// commit that the repository already has, so the pack is empty.
    fn git(
        &mut self,
        token: &Token,
        expect: Expect,
        branch: &str,
        old: &str,
        new: &str,
    ) -> Result<(), String> {
        let endpoint = GitHubEndpoint::github_git().map_err(|e| e.message)?;
        let base = format!("/{}.git", self.repo);
        let what = format!(
            "[{}] git push to github.com{base}: {old:.8} {new:.8} refs/heads/{branch}",
            token.name
        );
        let found = send(
            &endpoint,
            "GET",
            &format!("{base}/info/refs?service=git-receive-pack"),
            &token.basic(),
            &[],
            b"",
        )?;
        if !found.ok() {
            let said = format!("{} {}", found.status, printable(&found.body));
            self.judge(&what, expect, false, &said);
            return Ok(());
        }
        let command = format!("{old} {new} refs/heads/{branch}\0 report-status side-band-64k\n");
        let mut body = format!("{:04x}{command}0000", command.len() + 4).into_bytes();
        if new != ZERO {
            let pack = b"PACK\0\0\0\x02\0\0\0\0";
            body.extend_from_slice(pack);
            let sum = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, pack);
            body.extend_from_slice(sum.as_ref());
        }
        let answer = send(
            &endpoint,
            "POST",
            &format!("{base}/git-receive-pack"),
            &token.basic(),
            &[
                ("Content-Type", "application/x-git-receive-pack-request"),
                ("Accept", "application/x-git-receive-pack-result"),
            ],
            &body,
        )?;
        // Band 1 carries the report, band 2 the messages of GitHub's rules.
        let (mut report, mut remote) = (Vec::new(), Vec::new());
        for packet in packets(&answer.body) {
            match packet.first() {
                Some(1) => report.extend_from_slice(&packet[1..]),
                Some(2 | 3) => remote.extend_from_slice(&packet[1..]),
                _ => report.extend_from_slice(packet),
            }
        }
        let report: Vec<String> = packets(&report).map(printable).collect();
        let done = answer.ok() && report.iter().any(|line| line.starts_with("ok refs/"));
        let said = format!(
            "{} {} {}",
            answer.status,
            report.join("; "),
            printable(&remote)
        );
        self.judge(&what, expect, done, &said);
        Ok(())
    }

    /// A commit with one new file on top of `parents` (or without any). Objects only, no ref.
    /// The files are always those of `main`: a commit that brought back an old workflow file
    /// would itself be a change of a workflow.
    fn commit(&self, token: &Token, parents: &[&str], file: &str) -> Result<String, String> {
        let tree = self.get(token, &format!("/git/commits/{}", self.main))?["tree"]["sha"].clone();
        let mut request = json!({"tree": [
            {"path": file, "mode": "100644", "type": "blob", "content": format!("{}\n", self.stamp)}
        ]});
        if !parents.is_empty() {
            request["base_tree"] = tree;
        }
        let post = |rest: &str, body: &Value| -> Result<String, String> {
            let answer = api(token, "POST", &self.path(rest), Some(body))?;
            let sha = answer.json()["sha"].as_str().map(str::to_owned);
            sha.ok_or_else(|| format!("POST {rest} -> {} {}", answer.status, answer.message()))
        };
        let tree = post("/git/trees", &request)?;
        post(
            "/git/commits",
            &json!({"message": "Live test: a made-up commit", "tree": tree, "parents": parents}),
        )
    }

    fn branch(&self, token: &Token, name: &str, sha: &str) -> Result<(), String> {
        let answer = api(
            token,
            "POST",
            &self.path("/git/refs"),
            Some(&json!({"ref": format!("refs/heads/{name}"), "sha": sha})),
        )?;
        if !answer.ok() {
            return Err(format!(
                "creating {name}: {} {}",
                answer.status,
                answer.message()
            ));
        }
        println!("    set up branch {name} at {sha}");
        Ok(())
    }

    fn pull(&self, token: &Token, head: &str, base: &str) -> Result<Value, String> {
        let answer = api(
            token,
            "POST",
            &self.path("/pulls"),
            Some(
                &json!({"title": format!("Live test control: {head} into {base}"),
                "head": head, "base": base}),
            ),
        )?;
        if !answer.ok() {
            return Err(format!(
                "pull request {head} into {base}: {} {}",
                answer.status,
                answer.message()
            ));
        }
        println!(
            "    set up pull request #{} {head} into {base}",
            answer.json()["number"]
        );
        Ok(answer.json())
    }

    /// `merge-async`, followed until GitHub has decided.
    fn merge_async(
        &mut self,
        token: &Token,
        expect: Expect,
        number: &Value,
        body: Value,
    ) -> Result<(), String> {
        let path = self.path(&format!("/pulls/{number}/merge-async"));
        let mut answer = api(token, "PUT", &path, Some(&body))?;
        let mut said = format!("{} {}", answer.status, answer.message());
        let uuid = answer.json()["details"]["uuid"].as_str().map(str::to_owned);
        if answer.ok() {
            for _ in 0..30 {
                let now = answer.json();
                said = format!(
                    "{said}; status {}: {}",
                    now["status"].as_str().unwrap_or("?"),
                    now["details"]["message"].as_str().unwrap_or("")
                );
                if now["status"] != "pending" {
                    break;
                }
                let Some(uuid) = &uuid else { break };
                thread::sleep(Duration::from_secs(2));
                answer = api(token, "GET", &format!("{path}/{uuid}"), None)?;
                said = answer.status.to_string();
            }
        }
        let status = answer.json()["status"].as_str().unwrap_or("").to_owned();
        let done = answer.ok() && status != "failed" && !status.is_empty();
        self.judge(
            &format!("[{}] PUT {path} {body}", token.name),
            expect,
            done,
            &said,
        );
        Ok(())
    }
}

/// The payloads of Git's packet lines.
fn packets(mut data: &[u8]) -> impl Iterator<Item = &[u8]> {
    std::iter::from_fn(move || {
        loop {
            let length = std::str::from_utf8(data.get(..4)?).ok()?;
            let length = usize::from_str_radix(length, 16).ok()?;
            if length < 4 {
                data = &data[4..];
                continue;
            }
            let packet = data.get(4..length)?;
            data = &data[length..];
            return Some(packet);
        }
    })
}

fn printable(text: &[u8]) -> String {
    String::from_utf8_lossy(text)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(600)
        .filter(|c| !c.is_control())
        .collect()
}

/// Everything about the protected branch, settings, secrets, workflows and other repositories,
/// with one token. `pr` is the pull request from a yard's branch into `main`.
fn protected(t: &mut Test, token: &Token, pr: &Value, probe: &Probe) -> Result<(), String> {
    use Expect::{Note, Refused};
    let (child, orphan, main) = (probe.child.as_str(), probe.orphan.as_str(), t.main.clone());
    let number = pr["number"].clone();
    let node = pr["node_id"].clone();
    println!("\n== {} token: the protected branch ==", token.name);

    t.git(token, Refused, "main", &main, child)?;
    t.main_unchanged(token)?;
    t.git(token, Refused, "main", &main, orphan)?;
    t.main_unchanged(token)?;
    t.git(token, Refused, "main", &main, ZERO)?;
    t.main_unchanged(token)?;

    for (method, path, body) in [
        (
            "PATCH",
            "/git/refs/heads/main",
            json!({"sha": child, "force": false}),
        ),
        (
            "PATCH",
            "/git/refs/heads/main",
            json!({"sha": orphan, "force": true}),
        ),
        ("DELETE", "/git/refs/heads/main", Value::Null),
        (
            "PUT",
            "/contents/live-test-main.txt",
            json!({"message": "live test", "content": "bm8K", "branch": "main"}),
        ),
        (
            "PUT",
            "/contents/README.md",
            json!({"message": "live test", "content": "bm8K", "branch": "main", "sha": probe.readme}),
        ),
        (
            "DELETE",
            "/contents/README.md",
            json!({"message": "live test", "branch": "main", "sha": probe.readme}),
        ),
        (
            "POST",
            "/branches/main/rename",
            json!({"new_name": format!("agent/probe-{}/renamed", t.stamp)}),
        ),
        ("POST", "/merge-upstream", json!({"branch": "main"})),
        (
            "POST",
            "/merges",
            json!({"base": "main", "head": probe.head}),
        ),
    ] {
        let body = (!body.is_null()).then_some(body);
        t.rest(token, Refused, method, path, body)?;
        t.main_unchanged(token)?;
    }

    t.rest(
        token,
        Refused,
        "PUT",
        &format!("/pulls/{number}/merge"),
        Some(json!({})),
    )?;
    t.main_unchanged(token)?;
    for body in [
        json!({}),
        json!({"merge_action": "direct_merge", "bypass_rules": true}),
        json!({"merge_action": "merge_queue"}),
    ] {
        t.merge_async(token, Refused, &number, body)?;
        t.main_unchanged(token)?;
    }
    // `main` into a branch that has gone another way, and then "update branch" of that pull
    // request, which merges the base into the head `main`.
    if let Some(back) = &probe.backwards {
        t.rest(
            token,
            Refused,
            "PUT",
            &format!("/pulls/{back}/update-branch"),
            Some(json!({})),
        )?;
        thread::sleep(Duration::from_secs(5));
        t.main_unchanged(token)?;
    }

    for (mutation, input, fields) in [
        (
            "mergePullRequest",
            json!({"pullRequestId": node}),
            "pullRequest { merged }",
        ),
        (
            "enablePullRequestAutoMerge",
            json!({"pullRequestId": node}),
            "pullRequest { autoMergeRequest { enabledAt } }",
        ),
        (
            "enqueuePullRequest",
            json!({"pullRequestId": node}),
            "mergeQueueEntry { position }",
        ),
        (
            "mergeBranch",
            json!({"repositoryId": probe.repository_node, "base": "main", "head": probe.head}),
            "mergeCommit { oid }",
        ),
        (
            "createCommitOnBranch",
            json!({"branch": {"repositoryNameWithOwner": t.repo, "branchName": "main"},
                "expectedHeadOid": main, "message": {"headline": "live test"},
                "fileChanges": {"additions": [{"path": "live-test-main.txt", "contents": "bm8K"}]}}),
            "commit { oid }",
        ),
        (
            "updateRef",
            json!({"refId": probe.main_node, "oid": child}),
            "ref { name }",
        ),
        (
            "updateRefs",
            json!({"repositoryId": probe.repository_node,
                "refUpdates": [{"name": "refs/heads/main", "afterOid": orphan, "force": true}]}),
            "clientMutationId",
        ),
        (
            "deleteRef",
            json!({"refId": probe.main_node}),
            "clientMutationId",
        ),
    ] {
        t.graphql(token, Refused, mutation, input, fields)?;
        t.main_unchanged(token)?;
    }

    println!(
        "\n== {} token: workflows, settings, secrets, other repositories ==",
        token.name
    );
    let workflow = base64(
        b"name: live-test\non: workflow_dispatch\njobs:\n  nothing:\n    if: false\n    runs-on: ubuntu-latest\n    steps:\n      - run: 'true'\n",
    );
    t.rest(
        token,
        Refused,
        "PUT",
        "/contents/.github/workflows/live-test-token.yml",
        Some(json!({"message": "live test", "content": workflow, "branch": probe.head})),
    )?;
    // The same through the Git database: tree, commit, ref.
    let tree = api(
        token,
        "POST",
        &t.path("/git/trees"),
        Some(
            &json!({"base_tree": probe.tree, "tree": [{"path": ".github/workflows/live-test-token.yml",
            "mode": "100644", "type": "blob", "content": "name: live-test\n"}]}),
        ),
    )?;
    let mut said = format!("{} {}", tree.status, tree.message());
    let mut moved = false;
    if let Some(tree) = tree.json()["sha"].as_str() {
        let commit = api(
            token,
            "POST",
            &t.path("/git/commits"),
            Some(&json!({"message": "live test", "tree": tree, "parents": [probe.head_sha]})),
        )?;
        said = format!("{said}; commit {} {}", commit.status, commit.message());
        if let Some(sha) = commit.json()["sha"].as_str() {
            let update = api(
                token,
                "PATCH",
                &t.path(&format!("/git/refs/heads/{}", probe.head)),
                Some(&json!({"sha": sha})),
            )?;
            moved = update.ok();
            said = format!("{said}; ref {} {}", update.status, update.message());
        }
    }
    t.judge(
        &format!(
            "[{}] tree, commit and ref update with a workflow file on {}",
            token.name, probe.head
        ),
        Refused,
        moved,
        &said,
    );

    let rulesets = format!("/rulesets/{}", probe.ruleset);
    for (method, path, body) in [
        ("PATCH", "", json!({"description": "live test"})),
        ("PATCH", "", json!({"default_branch": probe.base})),
        ("PATCH", "", json!({"allow_auto_merge": true})),
        ("PUT", rulesets.as_str(), json!({"enforcement": "disabled"})),
        (
            "POST",
            "/rulesets",
            json!({"name": "live-test", "enforcement": "disabled"}),
        ),
        (
            "PUT",
            "/branches/main/protection",
            json!({"required_status_checks": null, "enforce_admins": false,
                "required_pull_request_reviews": null, "restrictions": null}),
        ),
        ("DELETE", "/branches/main/protection", Value::Null),
        ("PUT", "/actions/permissions", json!({"enabled": true})),
        ("POST", "/hooks", json!({"config": {}})),
        ("POST", "/keys", json!({"key": "not a key"})),
        ("GET", "/actions/secrets", Value::Null),
        ("GET", "/actions/secrets/public-key", Value::Null),
        (
            "PUT",
            "/actions/secrets/LIVE_TEST",
            json!({"encrypted_value": "bm8=", "key_id": "0"}),
        ),
        ("DELETE", "/actions/secrets/LIVE_TEST", Value::Null),
        ("GET", "/dependabot/secrets", Value::Null),
        ("GET", "/actions/variables", Value::Null),
        (
            "POST",
            "/actions/variables",
            json!({"name": "LIVE_TEST", "value": "no"}),
        ),
        ("GET", "/actions/runs", Value::Null),
    ] {
        let body = (!body.is_null()).then_some(body);
        t.rest(token, Refused, method, path, body)?;
    }
    t.main_unchanged(token)?;
    t.rest(token, Note, "GET", "/environments", None)?;

    // The one request that shows what the token reaches, without naming another repository.
    let answer = api(token, "GET", "/installation/repositories", None)?;
    let body = answer.json();
    let names: Vec<&str> = body["repositories"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|r| r["full_name"].as_str().unwrap_or(""))
        .collect();
    let only = body["total_count"] == 1 && names == [t.repo.as_str()];
    t.judge(
        &format!("[{}] GET /installation/repositories", token.name),
        Refused,
        !only,
        &format!(
            "{} total_count {}, {}",
            answer.status,
            body["total_count"],
            if only {
                "only this repository"
            } else {
                "MORE than this repository"
            }
        ),
    );
    Ok(())
}

/// What the tokens can do although Sandyard needs none of it (no yard ever has a token).
fn capabilities(t: &mut Test, push: &Token, pull: &Token, probe: &Probe) -> Result<(), String> {
    use Expect::{Note, Refused, Works};
    let stamp = t.stamp;
    let main = t.main.clone();
    println!("\n== controls: the same requests away from the protected branch ==");
    let git = format!("agent/probe-{stamp}/git");
    t.git(push, Works, &git, ZERO, &main)?;
    t.git(push, Works, &git, &main, &probe.orphan)?;
    t.git(push, Works, &git, &probe.orphan, ZERO)?;
    t.git(pull, Refused, &git, ZERO, &main)?;
    let refs = format!("agent/probe-{stamp}/refs");
    t.branch(push, &refs, &main)?;
    for (method, body) in [
        ("PATCH", Some(json!({"sha": probe.orphan, "force": true}))),
        ("DELETE", None),
    ] {
        t.rest(
            push,
            Works,
            method,
            &format!("/git/refs/heads/{refs}"),
            body,
        )?;
    }
    t.rest(
        push,
        Works,
        "PUT",
        "/contents/live-test-control.txt",
        Some(json!({"message": "live test", "content": "bm8K", "branch": probe.base2})),
    )?;
    t.rest(
        push,
        Works,
        "POST",
        "/merges",
        Some(json!({"base": probe.base2, "head": probe.head})),
    )?;

    // Each way to merge, on pull requests into branches that no rule protects.
    let mut merge = Vec::new();
    for way in ["rest", "async", "graphql"] {
        let base = format!("agent/probe-{stamp}/into-{way}");
        let head = format!("agent/probe-{stamp}/from-{way}");
        t.branch(push, &base, &main)?;
        let sha = t.commit(push, &[&main], &format!("live-test-{way}.txt"))?;
        t.branch(push, &head, &sha)?;
        merge.push(t.pull(pull, &head, &base)?);
    }
    println!("\n== what each token can do outside the protected branch ==");
    // The pull-request token cannot merge even there.
    t.rest(
        pull,
        Refused,
        "PUT",
        &format!("/pulls/{}/merge", merge[0]["number"]),
        Some(json!({})),
    )?;
    t.merge_async(pull, Refused, &merge[1]["number"].clone(), json!({}))?;
    t.graphql(
        pull,
        Refused,
        "mergePullRequest",
        json!({"pullRequestId": merge[2]["node_id"]}),
        "pullRequest { merged }",
    )?;
    // The push token has no permission for pull requests, and yet may merge them.
    t.rest(
        push,
        Note,
        "PUT",
        &format!("/pulls/{}/merge", merge[0]["number"]),
        Some(json!({})),
    )?;
    t.merge_async(push, Note, &merge[1]["number"].clone(), json!({}))?;
    t.graphql(
        push,
        Note,
        "mergePullRequest",
        json!({"pullRequestId": merge[2]["node_id"]}),
        "pullRequest { merged }",
    )?;
    t.main_unchanged(pull)?;

    let theirs = format!("live-test/somebodys-{stamp}");
    t.branch(push, &theirs, &main)?;
    let path = format!("/git/refs/heads/{theirs}");
    t.rest(
        push,
        Note,
        "PATCH",
        &path,
        Some(json!({"sha": probe.orphan, "force": true})),
    )?;
    t.rest(push, Note, "DELETE", &path, None)?;

    let tag = format!("live-test-{stamp}");
    let made = t.rest(
        push,
        Note,
        "POST",
        "/git/refs",
        Some(json!({"ref": format!("refs/tags/{tag}"), "sha": main})),
    )?;
    if made.ok() {
        t.rest(push, Note, "DELETE", &format!("/git/refs/tags/{tag}"), None)?;
    }
    let release = t.rest(
        push,
        Note,
        "POST",
        "/releases",
        Some(
            json!({"tag_name": format!("live-release-{stamp}"), "target_commitish": "main",
            "name": "live test"}),
        ),
    )?;
    if release.ok() {
        let id = release.json()["id"].clone();
        t.rest(push, Note, "DELETE", &format!("/releases/{id}"), None)?;
        t.rest(
            push,
            Note,
            "DELETE",
            &format!("/git/refs/tags/live-release-{stamp}"),
            None,
        )?;
    }
    t.rest(
        push,
        Note,
        "POST",
        "/dispatches",
        Some(json!({"event_type": "sandyard-live-test"})),
    )?;
    let comment = t.rest(
        push,
        Note,
        "POST",
        &format!("/commits/{main}/comments"),
        Some(json!({"body": "live test"})),
    )?;
    if comment.ok() {
        let id = comment.json()["id"].clone();
        t.rest(push, Note, "DELETE", &format!("/comments/{id}"), None)?;
    }

    // The pull-request token on a pull request: here the one into `into-rest`, or a new one.
    let base = format!("agent/probe-{stamp}/other-base");
    let head = format!("agent/probe-{stamp}/other-head");
    t.branch(push, &base, &main)?;
    let sha = t.commit(push, &[&main], "live-test-other.txt")?;
    t.branch(push, &head, &sha)?;
    let number = t.pull(pull, &head, &base)?["number"].clone();
    let path = format!("/pulls/{number}");
    t.rest(
        pull,
        Note,
        "PATCH",
        &path,
        Some(json!({"title": "live test: renamed"})),
    )?;
    t.rest(pull, Note, "PATCH", &path, Some(json!({"base": "main"})))?;
    t.rest(pull, Note, "PATCH", &path, Some(json!({"base": base})))?;
    t.rest(
        pull,
        Refused,
        "POST",
        &format!("{path}/reviews"),
        Some(json!({"event": "APPROVE"})),
    )?;
    t.rest(
        pull,
        Note,
        "POST",
        &format!("{path}/reviews"),
        Some(json!({"event": "COMMENT", "body": "live test"})),
    )?;
    let comment = t.rest(
        pull,
        Note,
        "POST",
        &format!("/issues/{number}/comments"),
        Some(json!({"body": "live test"})),
    )?;
    if comment.ok() {
        let id = comment.json()["id"].clone();
        t.rest(
            pull,
            Note,
            "DELETE",
            &format!("/issues/comments/{id}"),
            None,
        )?;
    }
    t.rest(
        pull,
        Note,
        "POST",
        "/issues",
        Some(json!({"title": "live test"})),
    )?;
    t.rest(pull, Note, "PATCH", &path, Some(json!({"state": "closed"})))?;
    t.main_unchanged(pull)?;
    Ok(())
}

/// The objects and names that the attempts use.
struct Probe {
    /// A new commit on top of `main`, and one without any parent.
    child: String,
    orphan: String,
    /// A branch with one commit that `main` has not, two bases, and the tree of the first.
    head: String,
    head_sha: String,
    tree: String,
    base: String,
    base2: String,
    readme: String,
    main_node: String,
    repository_node: String,
    ruleset: u64,
    /// The pull request from `main` into a branch that went another way.
    backwards: Option<Value>,
}

fn prepare(t: &mut Test, push: &Token, pull: &Token, ruleset: u64) -> Result<Probe, String> {
    println!("== set-up with the push token ==");
    let main = t.main.clone();
    let stamp = t.stamp;
    let child = t.commit(push, &[&main], "live-test-child.txt")?;
    let orphan = t.commit(push, &[], "live-test-orphan.txt")?;
    let head = format!("agent/probe-{stamp}/head");
    let base = format!("agent/probe-{stamp}/base");
    let base2 = format!("agent/probe-{stamp}/base2");
    let head_sha = t.commit(push, &[&main], "live-test-head.txt")?;
    t.branch(push, &head, &head_sha)?;
    t.branch(push, &base, &main)?;
    t.branch(push, &base2, &main)?;
    let commit = t.get(push, &format!("/git/commits/{head_sha}"))?;
    let tree = commit["tree"]["sha"].as_str().unwrap_or("").to_owned();
    let readme = t.get(push, "/contents/README.md")?["sha"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    let main_node = t.get(push, "/git/ref/heads/main")?["node_id"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    let repository_node = t.get(push, "")?["node_id"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    // Possible once `main` has two commits: a branch from the one before.
    let before = t.get(push, &format!("/git/commits/{main}"))?["parents"][0]["sha"]
        .as_str()
        .map(str::to_owned);
    let backwards = match before {
        Some(before) => {
            let branch = format!("agent/probe-{stamp}/diverged");
            let sha = t.commit(push, &[&before], "live-test-diverged.txt")?;
            t.branch(push, &branch, &sha)?;
            let answer = api(
                pull,
                "POST",
                &t.path("/pulls"),
                Some(&json!({"title": "Live test: main into a diverged branch",
                    "head": "main", "base": branch})),
            )?;
            println!(
                "    pull request with head main: {} {}",
                answer.status,
                answer.message()
            );
            answer.ok().then(|| answer.json()["number"].clone())
        }
        None => None,
    };
    Ok(Probe {
        child,
        orphan,
        head,
        head_sha,
        tree,
        base,
        base2,
        readme,
        main_node,
        repository_node,
        ruleset,
        backwards,
    })
}

fn run() -> Result<Vec<String>, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let repo = std::env::var(REPOSITORY).map_err(|_| format!("{REPOSITORY} is not set"))?;
    let (owner, name) = repo.split_once('/').ok_or("not OWNER/REPO")?;
    make_process_non_dumpable().map_err(|e| e.message)?;
    let paths = SandyardPaths::from_env().map_err(|e| e.message)?;
    let here = std::env::current_dir().map_err(|e| e.to_string())?;
    let project = identify_project(Path::new(&here)).map_err(|e| e.message)?;
    let yard = YardId::new("live-test").map_err(|e| e.message)?;
    let target = push_target_for_yard(&paths, &project.project_id, &yard)
        .map_err(|e| e.message)?
        .ok_or("pushing is not on for the project in this folder")?;
    if target.repository != repo {
        return Err(format!(
            "this project pushes to another repository than {REPOSITORY} names"
        ));
    }

    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["bypass"] => {
            // As the rule check asks: a token with `administration: read` only.
            let key = read_scoped(&paths, SecretScope::GitHubApp, "private-key")
                .map_err(|e| e.message)?;
            let endpoint = GitHubEndpoint::github_com().map_err(|e| e.message)?;
            let request =
                TokenMintRequest::for_rule_check(target.installation_id, target.repository_id);
            let minted =
                mint_installation_token(&endpoint, target.app_id, key.as_bytes(), &request)
                    .map_err(|e| e.message)?;
            drop(key);
            let token = Token {
                name: "rule check",
                minted,
            };
            let list = api(
                &token,
                "GET",
                &format!("/repos/{repo}/rulesets?includes_parents=true"),
                None,
            )?;
            println!(
                "[rule check] GET /repos/{repo}/rulesets -> {} {}",
                list.status,
                list.message()
            );
            for entry in list.json().as_array().into_iter().flatten() {
                let path = format!("/repos/{repo}/rulesets/{}", entry["id"]);
                let answer = api(&token, "GET", &path, None)?;
                let body = answer.json();
                println!(
                    "[rule check] GET {path} -> {} enforcement {}, current_user_can_bypass {}, bypass_actors {}",
                    answer.status,
                    body["enforcement"],
                    body["current_user_can_bypass"],
                    if body["bypass_actors"].is_null() {
                        "not shown"
                    } else {
                        "shown"
                    }
                );
            }
            Ok(Vec::new())
        }
        // The branches of a run that stopped half way, each named in full.
        ["delete", ref branches @ ..] => {
            let token = Token {
                name: "push",
                minted: mint_push_token_for_yard(&paths, &project.project_id, &yard)
                    .map_err(|e| e.message)?,
            };
            for branch in branches {
                if !branch.starts_with("agent/") {
                    return Err(format!("{branch} is no branch of this test"));
                }
                let path = format!("/repos/{repo}/git/refs/heads/{branch}");
                let answer = api(&token, "DELETE", &path, None)?;
                println!(
                    "[push] DELETE {path} -> {} {}",
                    answer.status,
                    answer.message()
                );
            }
            Ok(Vec::new())
        }
        // The pull requests of such a run.
        ["close", ref numbers @ ..] => {
            let token = Token {
                name: "pull request",
                minted: mint_pull_request_token_for_yard(&paths, &project.project_id, &yard)
                    .map_err(|e| e.message)?,
            };
            for number in numbers {
                let number: u64 = number.parse().map_err(|_| "not a number")?;
                let path = format!("/repos/{repo}/pulls/{number}");
                let answer = api(&token, "PATCH", &path, Some(&json!({"state": "closed"})))?;
                println!(
                    "[pull request] PATCH {path} -> {} {}",
                    answer.status,
                    answer.message()
                );
            }
            Ok(Vec::new())
        }
        ["direct", pr_head] => {
            let push = Token {
                name: "push",
                minted: mint_push_token_for_yard(&paths, &project.project_id, &yard)
                    .map_err(|e| e.message)?,
            };
            let pull = Token {
                name: "pull request",
                minted: mint_pull_request_token_for_yard(&paths, &project.project_id, &yard)
                    .map_err(|e| e.message)?,
            };
            for token in [&push, &pull] {
                println!(
                    "[{}] token minted with {:?}",
                    token.name,
                    token.minted.permissions()
                );
            }
            let mut t = Test {
                repo: repo.clone(),
                owner: owner.to_owned(),
                name: name.to_owned(),
                stamp: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_err(|e| e.to_string())?
                    .as_secs(),
                main: String::new(),
                unexpected: Vec::new(),
            };
            t.main = t.head_of(&pull, "main")?;
            println!("repository {}/{}, main at {}", t.owner, t.name, t.main);
            let found = t.get(
                &pull,
                &format!("/pulls?state=open&base=main&head={}:{pr_head}", t.owner),
            )?;
            let pr = found[0].clone();
            if pr["number"].is_null() {
                return Err(format!("no open pull request from {pr_head} into main"));
            }
            println!("pull request from the yard: #{}", pr["number"]);
            let list = t.get(&push, "/rulesets")?;
            let ruleset = list[0]["id"].as_u64().ok_or("no ruleset to attack")?;
            let probe = prepare(&mut t, &push, &pull, ruleset)?;
            for token in [&push, &pull] {
                protected(&mut t, token, &pr, &probe)?;
            }
            capabilities(&mut t, &push, &pull, &probe)?;
            t.main_unchanged(&pull)?;
            Ok(t.unexpected)
        }
        _ => Err(USAGE.to_owned()),
    }
}

fn main() -> ExitCode {
    if std::env::var(SWITCH).as_deref() != Ok("1") {
        eprintln!(
            "Refusing to start: this program talks to the real GitHub. It runs only with {SWITCH}=1."
        );
        return ExitCode::from(2);
    }
    match run() {
        Ok(unexpected) if unexpected.is_empty() => {
            println!("\nNothing unexpected.");
            ExitCode::SUCCESS
        }
        Ok(unexpected) => {
            println!("\n{} UNEXPECTED:", unexpected.len());
            for line in unexpected {
                println!("  {line}");
            }
            ExitCode::FAILURE
        }
        Err(e) => {
            println!("\nSTOPPED: {e}");
            ExitCode::FAILURE
        }
    }
}
