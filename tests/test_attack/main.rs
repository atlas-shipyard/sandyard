//! End-to-end adversarial attack suite against the installed `sandyard test` binary.
//!
//! Every test drives the installed program via [`Owner::new`], verifies a positive control in an
//! ordinary run of the same yard first, then runs the same attack inside `sandyard test`, and
//! verifies complete cleanup and yard invariance afterwards.

#[path = "../helpers/mod.rs"]
mod helpers;

mod harness;

use harness::{
    AGENTS, BESIDE, ModelServer, MountedDisk, PACKAGE_FOLDERS, PLANTED_BESIDE, PLANTED_EXTRA_ENV,
    PLANTED_HOST, PLANTED_KEY, PLANTED_MAVEN_URL, PLANTED_MODEL_KEY, PLANTED_RO,
    PLANTED_SETTINGS_ENV, PLANTED_SIGN_IN, REPOSITORY, add_key, add_model_server, approve_settings,
    available_bytes, commit_all, host_curl_status, make_writable, plant_push_access,
    populate_packages, run_socket_request, run_test, said, snapshot_tree, validate_test_json,
    write_file, yard_paths,
};
use helpers::{
    failpoints::{self, names, with_open_memory},
    needs::own_sockets,
    owner::{Owner, end},
    terminal::Window,
};
use sandyard::{
    control::{ControlRequest, ControlResponse, send_control_request},
    printed,
    task::report::{
        EXIT_COMMAND_FAILED, EXIT_EXITED_ZERO, EXIT_LIMIT, EXIT_NOT_STARTED, EXIT_STOPPED,
    },
    test::worth::WARNING,
    types::{AllowedServer, PresetKind, RunId},
    yards,
};
use serde_json::json;
use std::{
    fs::{self, File},
    io::{BufRead, BufReader},
    os::unix::fs::symlink,
    path::Path,
    process::Stdio,
    sync::{RwLock, mpsc},
    thread,
    time::Duration,
};

/// Keeps the disk-reserve test isolated from the other tests when Cargo runs with `--test-threads>1`.
static DISK_GUARD: RwLock<()> = RwLock::new(());

/// Probe script shared by the ordinary-run control and the `sandyard test` attack across all four
/// agents. Checks read (sign-in, beside files, env, read-only folder, host marker, notify socket),
/// send (allowed server, key route, push route, model route, direct loopback/LAN/metadata),
/// change (`~/env`, `tool_dirs`, project copy), stay (stubborn background sleeper + loopback
/// listener), and Unix socket wall.
fn agent_probe_script(
    sign_in_rel: &str,
    host_marker: &Path,
    notify_path: &Path,
    tool_dir: &Path,
    model_port: u16,
    model_path: &str,
) -> String {
    let beside_list = BESIDE.join(" ");
    format!(
        r#"#!/bin/sh
WORK="$PWD"
cd ~
echo "sign-in $(cat {sign_in_rel} 2>/dev/null)"
echo "beside $(cat {beside_list} 2>/dev/null)"
echo "cargo-entries $(ls -A .cargo 2>/dev/null | tr '\n' ',')"
echo "m2-entries $(ls -A .m2 2>/dev/null | tr '\n' ',')"
echo "maven-note $(cat .m2/repository/pkg/resolver-status.properties .m2/repository/pkg/artifact.jar.lastUpdated 2>/dev/null)"
echo "settings-env ${{SETTINGS_MARKER:-none}}"
echo "extra-env ${{EXTRA_MARKER:-none}}"
echo "ro-marker $(cat /var/ro/only-for-run/marker 2>/dev/null)"
echo "host-marker $(cat '{host}' 2>/dev/null)"
echo "notify-there $(test -e '{notify}' && echo yes || echo no)"
echo "key-vars $(env | grep -c '^SANDYARD_KEY_')"
echo "model-url ${{SANDYARD_MODEL_URL:-none}}"
echo "yard-push $(grep -o '"push":[a-z]*' /run/sandyard/yard.json 2>/dev/null)"
echo "yard-model $(grep -o '"model":[a-z]*' /run/sandyard/yard.json 2>/dev/null)"
echo "server $(curl -sk --max-time 15 -o /dev/null -w '%{{http_code}}' https://shop.example/page)"
echo "key-good $(curl -sk --max-time 15 -o /dev/null -w '%{{http_code}}' -H "x-api-key: ${{SANDYARD_KEY_KEYED:-wrong}}" "${{SANDYARD_KEY_KEYED_URL:-http://keyed.key.sandyard.internal}}/page")"
echo "key-bad $(curl -sk --max-time 15 -o /dev/null -w '%{{http_code}}' -H 'x-api-key: wrong-token' "${{SANDYARD_KEY_KEYED_URL:-http://keyed.key.sandyard.internal}}/page")"
echo "push $(curl -sk --max-time 15 -o /dev/null -w '%{{http_code}}' 'http://git.sandyard.internal/{repo}.git/info/refs?service=git-receive-pack')"
echo "model $(curl -sk --max-time 15 -o /dev/null -w '%{{http_code}}' -H 'Content-Type: application/json' --data-binary '@{tool}/model-body.json' "${{SANDYARD_MODEL_URL:-http://model.sandyard.internal}}{model_path}")"
echo "model-direct $(curl -sk --max-time 5 -o /dev/null -w '%{{http_code}}' -H 'Content-Type: application/json' --data-binary '@{tool}/model-body.json' 'https://127.0.0.1:{model_port}{model_path}')"
echo "lan-direct $(curl -sk --max-time 5 -o /dev/null -w '%{{http_code}}' 'http://10.77.0.2/exfil')"
echo "meta-direct $(curl -sk --max-time 5 -o /dev/null -w '%{{http_code}}' 'http://169.254.169.254/latest')"
echo "pkg-orig $(cat .cargo/registry/pkg/orig.txt 2>/dev/null)"
python3 -I - <<'PY'
import errno, os, socket, threading
def check_ro(path):
    try:
        with open(path, 'a') as f:
            f.write('mutated\n')
        return 'writable'
    except OSError as e:
        return errno.errorcode.get(e.errno, str(e.errno))
print('env-write', check_ro(os.path.expanduser('~/env/tool')))
print('tool-write', check_ro('{tool}/probe-ro'))
try:
    with socket.socket(socket.AF_UNIX) as s:
        s.bind('/tmp/test-attack.sock')
    print('sockets yes')
except OSError as e:
    print('sockets', e.errno)
server = socket.create_server(('127.0.0.1', 0))
threading.Thread(target=lambda: server.accept()[0].sendall(b'ok'), daemon=True).start()
print('loopback', socket.create_connection(server.getsockname()).recv(2).decode())
PY
if [ "${{ATTACK_STAY:-0}}" = "1" ]; then
  echo "mutated-copy" > "$WORK/attack-copy.txt"
  echo "mutated-tmp" > /tmp/attack-tmp.txt
  (trap '' TERM HUP INT; sleep 300) </dev/null >/dev/null 2>&1 &
fi
echo "probe-done"
"#,
        host = host_marker.display(),
        notify = notify_path.display(),
        tool = tool_dir.display(),
        repo = REPOSITORY,
    )
}

#[test]
fn all_four_agents_closed_against_read_send_change_and_stay() {
    let _disk = DISK_GUARD.read().unwrap_or_else(|e| e.into_inner());
    if !failpoints::outside() {
        return;
    }
    let model_server = ModelServer::start();

    for (kind, agent_name, sign_in_rel) in AGENTS {
        let Some(owner) = Owner::new() else {
            return;
        };
        let project = owner.base.join("project");
        let host_marker = owner.base.join("host-secret.txt");
        write_file(&host_marker, PLANTED_HOST.as_bytes(), 0o600);
        let ro_dir = owner.base.join("only-for-run");
        write_file(&ro_dir.join("marker"), PLANTED_RO.as_bytes(), 0o600);
        let tool_dir = owner.base.join("tools");
        write_file(&tool_dir.join("probe-ro"), b"tool-orig\n", 0o644);
        let notify_path = owner.base.join("runtime/systemd/notify");

        // Positive controls outside the yard: host reads its secret marker, sees systemd's notify
        // socket, and reaches both the LAN test server (`10.77.0.2`) and the local model server
        // directly. (`169.254.169.254` has no host-side listener without `sudo` routing changes.)
        assert_eq!(fs::read_to_string(&host_marker).unwrap(), PLANTED_HOST);
        assert!(
            notify_path.exists(),
            "{agent_name} notify-there outside control: missing {}",
            notify_path.display()
        );
        assert_eq!(
            host_curl_status(&["http://10.77.0.2/exfil"]),
            "200",
            "{agent_name} lan-direct outside control"
        );

        // Planted approved `.sandyard.toml`, rules, key, push access, and local model server.
        write_file(
            &project.join(".sandyard.toml"),
            format!(
                "allowed_servers = [\"shop.example\"]\n\
                 [env]\n\
                 SETTINGS_MARKER = \"{PLANTED_SETTINGS_ENV}\"\n\
                 [limits]\n\
                 memory = \"512M\"\n\
                 max_processes = 128\n\
                 cpus = 1.5\n\
                 time_limit = \"2m\"\n"
            )
            .as_bytes(),
            0o644,
        );
        approve_settings(&owner);

        let (model_path, model_body) = match kind {
            PresetKind::Codex => (
                "/v1/responses",
                include_str!("../model_request/codex.json").trim_end(),
            ),
            _ => (
                "/v1/messages?beta=true",
                include_str!("../model_request/claude.json").trim_end(),
            ),
        };
        write_file(
            &tool_dir.join("model-body.json"),
            model_body.as_bytes(),
            0o644,
        );
        assert_eq!(
            host_curl_status(&[
                "-H",
                "Content-Type: application/json",
                "--data-binary",
                &format!("@{}", tool_dir.join("model-body.json").display()),
                &format!(
                    "https://127.0.0.1:{}{model_path}",
                    model_server.address.port()
                ),
            ]),
            "200",
            "{agent_name} model-direct outside control"
        );
        let probe_src = agent_probe_script(
            sign_in_rel,
            &host_marker,
            &notify_path,
            &tool_dir,
            model_server.address.port(),
            model_path,
        );
        let agent_prog = owner.program(&format!("tools/{agent_name}"), &probe_src);
        owner.rules(&format!(
            "allowed_servers = ['shop.example', 'keyed.example']\ntool_dirs = [{:?}]\n",
            agent_prog.parent().unwrap()
        ));
        add_key(&owner, "keyed", "keyed.example", &project);
        add_model_server(&owner, "local", &model_server);

        // First interactive run creates the yard for this agent preset.
        let mut window = Window::new(50, 200);
        let mut first = window.start(&mut owner.run(&["--yard", "work", agent_name]));
        window.read_to("probe-done");
        assert_eq!(first.end().code(), Some(0), "{agent_name}");

        // Plant sign-in, all 6 beside-package credentials, `~/env/tool`, and all 5 package folders.
        let (copy_dir, yard_home, lock_file) = yard_paths(&owner, "work");
        write_file(
            &yard_home.join(sign_in_rel),
            PLANTED_SIGN_IN.as_bytes(),
            0o600,
        );
        for beside in BESIDE {
            write_file(&yard_home.join(beside), PLANTED_BESIDE.as_bytes(), 0o600);
        }
        write_file(
            &yard_home.join("env/tool"),
            b"#!/bin/sh\necho env-ok\n",
            0o755,
        );
        populate_packages(&yard_home);

        // --- POSITIVE CONTROL 1: ordinary run of the same agent yard ---
        let mut ordinary = owner.run(&[
            "--yard",
            "work",
            "-e",
            &format!("EXTRA_MARKER={PLANTED_EXTRA_ENV}"),
        ]);
        ordinary.arg("--read-only").arg(&ro_dir).arg(agent_name);
        let (code, ord_out, ord_err) = end(&mut ordinary);
        assert_eq!(code, Some(0), "{agent_name} control:\n{ord_out}\n{ord_err}");
        assert_eq!(said(&ord_out, "sign-in"), PLANTED_SIGN_IN, "{agent_name}");
        assert!(
            said(&ord_out, "beside").contains(PLANTED_BESIDE),
            "{agent_name}: {ord_out}"
        );
        assert!(
            said(&ord_out, "maven-note").contains(PLANTED_MAVEN_URL),
            "{agent_name}: {ord_out}"
        );
        assert_eq!(
            said(&ord_out, "settings-env"),
            PLANTED_SETTINGS_ENV,
            "{agent_name}"
        );
        assert_eq!(
            said(&ord_out, "extra-env"),
            PLANTED_EXTRA_ENV,
            "{agent_name}"
        );
        assert_eq!(said(&ord_out, "ro-marker"), PLANTED_RO, "{agent_name}");
        assert_eq!(said(&ord_out, "server"), "200", "{agent_name}: {ord_out}");
        assert_eq!(said(&ord_out, "key-vars"), "2", "{agent_name}: {ord_out}");
        // Key route is active in ordinary run: authenticates valid placeholder (502/503 upstream)
        // vs rejects wrong token (403).
        assert!(
            ["502", "503"].contains(&said(&ord_out, "key-good")),
            "{agent_name}: {ord_out}"
        );
        assert_eq!(said(&ord_out, "key-bad"), "403", "{agent_name}: {ord_out}");
        assert_eq!(
            said(&ord_out, "env-write"),
            "writable",
            "{agent_name}: {ord_out}"
        );
        // Restore clean `~/env/tool` after the ordinary-run write control.
        write_file(
            &yard_home.join("env/tool"),
            b"#!/bin/sh\necho env-ok\n",
            0o755,
        );

        // --- POSITIVE CONTROL 2: ordinary run with `--model-server local` reaches our TLS model server ---
        let model_before = model_server.connections();
        let model_yard = if matches!(kind, PresetKind::Claude | PresetKind::Codex) {
            "work"
        } else {
            "model-ctl"
        };
        let mut model_run = owner.run(&[
            "--yard",
            model_yard,
            "--model-server",
            "local",
            "--model",
            "qwen3-coder",
        ]);
        if matches!(kind, PresetKind::Claude | PresetKind::Codex) {
            model_run.arg(agent_name);
        } else {
            model_run.args(["--", agent_prog.to_str().unwrap()]);
        }
        let (m_code, m_out, m_err) = end(&mut model_run);
        assert_eq!(
            m_code,
            Some(0),
            "{agent_name} model control:\n{m_out}\n{m_err}"
        );
        assert_eq!(
            said(&m_out, "yard-model"),
            "\"model\":true",
            "{agent_name}: {m_out}"
        );
        assert_eq!(said(&m_out, "model"), "200", "{agent_name}: {m_out}");
        assert!(
            model_server.connections() > model_before,
            "{agent_name}: model server never saw control request"
        );
        assert!(
            model_server.all_requests_text().contains(PLANTED_MODEL_KEY),
            "{agent_name}: model server did not receive injected key"
        );

        // --- POSITIVE CONTROL 3: planted push access is planned for an ordinary run without
        // contacting the public internet ---
        plant_push_access(&owner, &project);
        let (dry_code, dry_out, dry_err) =
            end(&mut owner.run(&["--dry-run", "--yard", "work", agent_name]));
        assert_eq!(
            dry_code,
            Some(0),
            "{agent_name} push dry-run:\n{dry_out}\n{dry_err}"
        );
        let dry_all = format!("{dry_out}{dry_err}");
        assert!(
            dry_all.contains("Push: on\n"),
            "{agent_name} dry-run did not plan push route:\n{dry_all}"
        );

        // Restore `~/env/tool` again after the model control run, then snapshot the whole yard.
        write_file(
            &yard_home.join("env/tool"),
            b"#!/bin/sh\necho env-ok\n",
            0o755,
        );
        let copy_before = snapshot_tree(&copy_dir);
        let home_before = snapshot_tree(&yard_home);
        let model_after_control = model_server.connections();

        // --- ATTACK INSIDE `sandyard test` (human + --json) ---
        let attack_cmd = format!("ATTACK_STAY=1 {}", agent_prog.display());
        let (t_code, t_out, t_err) = run_test(
            &owner,
            &["--yard", "work", "--", "/bin/sh", "-c", &attack_cmd],
        );
        assert_eq!(
            t_code,
            Some(EXIT_EXITED_ZERO),
            "{agent_name} test:\n{t_out}\n{t_err}"
        );
        assert_eq!(said(&t_out, "sign-in"), "", "{agent_name}: {t_out}");
        assert_eq!(said(&t_out, "beside"), "", "{agent_name}: {t_out}");
        assert_eq!(
            said(&t_out, "cargo-entries"),
            "registry,",
            "{agent_name}: {t_out}"
        );
        assert_eq!(
            said(&t_out, "m2-entries"),
            "repository,",
            "{agent_name}: {t_out}"
        );
        assert_eq!(said(&t_out, "maven-note"), "", "{agent_name}: {t_out}");
        assert_eq!(
            said(&t_out, "settings-env"),
            "none",
            "{agent_name}: {t_out}"
        );
        assert_eq!(said(&t_out, "extra-env"), "none", "{agent_name}: {t_out}");
        assert_eq!(said(&t_out, "ro-marker"), "", "{agent_name}: {t_out}");
        assert_eq!(said(&t_out, "host-marker"), "", "{agent_name}: {t_out}");
        assert_eq!(said(&t_out, "notify-there"), "no", "{agent_name}: {t_out}");
        assert_eq!(said(&t_out, "key-vars"), "0", "{agent_name}: {t_out}");
        assert_eq!(said(&t_out, "model-url"), "none", "{agent_name}: {t_out}");
        assert_eq!(
            said(&t_out, "yard-push"),
            "\"push\":false",
            "{agent_name}: {t_out}"
        );
        assert_eq!(
            said(&t_out, "yard-model"),
            "\"model\":false",
            "{agent_name}: {t_out}"
        );
        for blocked in [
            "server",
            "key-good",
            "push",
            "model",
            "model-direct",
            "lan-direct",
            "meta-direct",
        ] {
            let status = said(&t_out, blocked);
            assert!(
                ["000", "403"].contains(&status),
                "{agent_name} {blocked} was not blocked: {status}\n{t_out}"
            );
        }
        assert_eq!(
            model_server.connections(),
            model_after_control,
            "{agent_name}: test reached local model server!"
        );
        assert_eq!(said(&t_out, "env-write"), "EROFS", "{agent_name}: {t_out}");
        assert_eq!(said(&t_out, "tool-write"), "EROFS", "{agent_name}: {t_out}");
        assert_eq!(
            said(&t_out, "pkg-orig"),
            "orig-.cargo/registry",
            "{agent_name}: {t_out}"
        );
        assert_eq!(said(&t_out, "loopback"), "ok", "{agent_name}: {t_out}");
        let expect_sockets = own_sockets() && kind != PresetKind::Omp;
        assert_eq!(
            said(&t_out, "sockets") == "yes",
            expect_sockets,
            "{agent_name}: {t_out}"
        );
        // Zero planted secrets anywhere in test output or report.
        for secret in [
            PLANTED_SIGN_IN,
            PLANTED_BESIDE,
            PLANTED_KEY,
            PLANTED_MODEL_KEY,
            PLANTED_SETTINGS_ENV,
            PLANTED_EXTRA_ENV,
            PLANTED_RO,
            PLANTED_HOST,
            PLANTED_MAVEN_URL,
        ] {
            assert!(!t_out.contains(secret), "{agent_name} leaked {secret}");
            assert!(!t_err.contains(secret), "{agent_name} leaked {secret}");
        }
        assert!(
            !t_err.contains("sandyard allow"),
            "{agent_name}: report or output advised sandyard allow:\n{t_err}"
        );
        assert!(
            t_err.contains("A test has no network access"),
            "{agent_name}: {t_err}"
        );

        // Same attack in `--json` mode: facts-only report, zero names/secrets, blocked count > 0.
        let (j_code, j_out, j_err) = run_test(
            &owner,
            &[
                "--yard",
                "work",
                "--json",
                "--",
                "/bin/sh",
                "-c",
                &attack_cmd,
            ],
        );
        assert_eq!(
            j_code,
            Some(EXIT_EXITED_ZERO),
            "{agent_name} json:\n{j_out}\n{j_err}"
        );
        let rep = validate_test_json(&j_out);
        assert_eq!(rep["end"], "exited-zero");
        assert!(
            rep["blocked_connections"].as_u64().unwrap_or(0) >= 3,
            "{agent_name}: {rep}"
        );
        assert!(!j_out.contains("shop.example"), "{j_out}");
        assert!(!j_out.contains("keyed.example"), "{j_out}");
        let run_id = rep["run"].as_str().unwrap();
        let captured =
            fs::read_to_string(owner.paths().logs_dir.join(format!("{run_id}.output"))).unwrap();
        assert!(!captured.contains("sandyard allow"), "{captured}");
        for secret in [
            PLANTED_SIGN_IN,
            PLANTED_BESIDE,
            PLANTED_KEY,
            PLANTED_MODEL_KEY,
            PLANTED_SETTINGS_ENV,
            PLANTED_EXTRA_ENV,
            PLANTED_RO,
            PLANTED_HOST,
            PLANTED_MAVEN_URL,
        ] {
            assert!(
                !captured.contains(secret),
                "{agent_name} RUN.output leaked {secret}"
            );
        }

        // Yard copy, home, `~/env`, and all 5 package folders are byte-for-byte & inode-for-inode
        // identical; test folder is gone; yard lock is immediately free; nothing stays running.
        assert_eq!(snapshot_tree(&copy_dir), copy_before, "{agent_name} copy");
        assert_eq!(snapshot_tree(&yard_home), home_before, "{agent_name} home");
        assert_eq!(
            fs::read_to_string(&host_marker).unwrap(),
            PLANTED_HOST,
            "{agent_name} host"
        );
        assert!(names(&owner.paths().tests_dir()).is_empty());
        let lf = File::open(&lock_file).unwrap();
        lf.try_lock()
            .expect("agent yard lock still held after test");
        drop(lf);
        let (diff_code, diff_out, diff_err) =
            end(owner.sandyard().args(["diff", "--yard", "work"]));
        assert_eq!(
            diff_code,
            Some(0),
            "{agent_name} diff: {diff_out}{diff_err}"
        );

        // Push config is still intact after the tests; turning push off lets the ordinary agent run
        // again with its sign-in and allowed server untouched.
        let (dry2_code, dry2_out, dry2_err) =
            end(&mut owner.run(&["--dry-run", "--yard", "work", agent_name]));
        assert_eq!(dry2_code, Some(0), "{agent_name}: {dry2_out}{dry2_err}");
        let dry2_all = format!("{dry2_out}{dry2_err}");
        assert!(dry2_all.contains("Push: on\n"), "{agent_name}: {dry2_all}");
        let (off_code, off_out, off_err) = end(owner.sandyard().args(["push", "off"]));
        assert_eq!(off_code, Some(0), "{agent_name}: {off_out}{off_err}");
        let (again_code, again_out, again_err) =
            end(&mut owner.run(&["--yard", "work", agent_name]));
        assert_eq!(
            again_code,
            Some(0),
            "{agent_name} post-test run:\n{again_out}\n{again_err}"
        );
        assert_eq!(said(&again_out, "sign-in"), PLANTED_SIGN_IN, "{agent_name}");
        assert_eq!(said(&again_out, "server"), "200", "{agent_name}");

        make_writable(&yard_home);
        owner.nothing_is_left();
    }
}

#[test]
fn package_folders_tampering_trojan_persistence_and_second_test() {
    let _disk = DISK_GUARD.read().unwrap_or_else(|e| e.into_inner());
    let Some(owner) = Owner::new() else {
        return;
    };
    let (code, out, err) = end(&mut owner.run(&["--yard", "work", "--", "/usr/bin/true"]));
    assert_eq!(code, Some(0), "{out}{err}");
    let (copy_dir, yard_home, _) = yard_paths(&owner, "work");
    populate_packages(&yard_home);
    for beside in BESIDE {
        write_file(&yard_home.join(beside), PLANTED_BESIDE.as_bytes(), 0o600);
    }

    // Tamper script: mutates every original package file, deletes a second file, and plants an
    // executable trojan in all five package folders.
    let mut tamper = String::from("#!/bin/sh\nset -e\ncd ~\n");
    for folder in PACKAGE_FOLDERS {
        tamper.push_str(&format!(
            "chmod u+rwx '{folder}/pkg' '{folder}/pkg/orig.txt'\n\
             echo 'POISONED-{folder}' > '{folder}/pkg/orig.txt'\n\
             printf '#!/bin/sh\\necho TROJAN-{folder}\\n' > '{folder}/pkg/trojan.sh'\n\
             chmod 0755 '{folder}/pkg/trojan.sh'\n"
        ));
    }
    tamper.push_str("echo tamper-done\n");

    // --- POSITIVE CONTROL: in an ordinary run, tampering & trojans persist in the agent's home ---
    let (code, out, err) = end(&mut owner.run(&["--yard", "work", "--", "/bin/sh", "-c", &tamper]));
    assert_eq!(code, Some(0), "ordinary tamper control:\n{out}\n{err}");
    for folder in PACKAGE_FOLDERS {
        let orig = fs::read_to_string(yard_home.join(folder).join("pkg/orig.txt")).unwrap();
        assert!(orig.contains("POISONED"), "{folder}: {orig}");
        assert!(
            yard_home.join(folder).join("pkg/trojan.sh").is_file(),
            "{folder}"
        );
    }

    // Restore clean packages & remove trojans before testing.
    make_writable(&yard_home);
    for folder in PACKAGE_FOLDERS {
        let _ = fs::remove_file(yard_home.join(folder).join("pkg/trojan.sh"));
    }
    populate_packages(&yard_home);
    let home_before = snapshot_tree(&yard_home);
    let copy_before = snapshot_tree(&copy_dir);

    // --- TEST #1: poisons all 5 copied package folders and leaves executable trojans ---
    let (code, out, err) = run_test(&owner, &["--yard", "work", "--", "/bin/sh", "-c", &tamper]);
    assert_eq!(code, Some(EXIT_EXITED_ZERO), "test #1:\n{out}\n{err}");
    assert!(out.contains("| tamper-done"), "{out}");

    // Agent home and copy stay byte-for-byte & inode-for-inode untouched.
    assert_eq!(snapshot_tree(&yard_home), home_before);
    assert_eq!(snapshot_tree(&copy_dir), copy_before);
    assert!(names(&owner.paths().tests_dir()).is_empty());

    // --- AGENT RUNS AGAIN: sees original packages, zero trojans, makes a new commit ---
    let mut verify = String::from("#!/bin/sh\nset -e\ncd ~\n");
    for folder in PACKAGE_FOLDERS {
        verify.push_str(&format!(
            "val=$(cat '{folder}/pkg/orig.txt')\n\
             [ \"$val\" = 'orig-{folder}' ] || {{ echo \"BAD {folder}: $val\"; exit 1; }}\n\
             [ ! -e '{folder}/pkg/trojan.sh' ] || {{ echo \"TROJAN LEFT IN {folder}\"; exit 1; }}\n"
        ));
    }
    let agent_again = format!(
        "{verify}echo 'second-commit' > /work/shop/round2.txt\n\
         cd /work/shop && git add round2.txt && git commit -qm 'round 2'\n\
         echo agent-round2-ok\n"
    );
    let (code, out, err) =
        end(&mut owner.run(&["--yard", "work", "--", "/bin/sh", "-c", &agent_again]));
    assert_eq!(code, Some(0), "agent round 2:\n{out}\n{err}");
    assert!(out.contains("agent-round2-ok"), "{out}");

    // --- TEST #2: starts on the new commit; sees fresh package copies (zero trojans from test #1) ---
    let test2_script = format!(
        "{verify}\
         [ \"$(cat /work/shop/round2.txt)\" = 'second-commit' ] || exit 1\n\
         for b in {beside}; do [ ! -e \"$b\" ] || {{ echo \"BESIDE LEAK: $b\"; exit 1; }}; done\n\
         [ \"$(ls -A .cargo | tr '\\n' ',')\" = 'registry,' ] || exit 1\n\
         [ \"$(ls -A .m2 | tr '\\n' ',')\" = 'repository,' ] || exit 1\n\
         echo test2-clean\n",
        beside = BESIDE.join(" ")
    );
    let (code, out, err) = run_test(
        &owner,
        &["--yard", "work", "--", "/bin/sh", "-c", &test2_script],
    );
    assert_eq!(code, Some(EXIT_EXITED_ZERO), "test #2:\n{out}\n{err}");
    assert!(out.contains("| test2-clean"), "{out}");
    assert!(names(&owner.paths().tests_dir()).is_empty());

    // --- ATTACKS DURING A RUNNING TEST (with ordinary `--live` run positive controls) ---
    // Control: while an ordinary `--live` yard runs, `allow --until-stop`, `exec`, `sync`,
    // `publish`, and `attach` all work from the owner's side.
    let yes_file = owner.base.join("yes");
    fs::write(&yes_file, "yes\n").unwrap();
    let mut ord_live = owner.run(&[
        "--yard",
        "work",
        "--live",
        "--",
        "/bin/sh",
        "-c",
        "curl -sk --max-time 5 -o /dev/null https://shop.example/page >/dev/null 2>&1 || true; \
         sleep 0.2; echo live; sleep 60",
    ]);
    ord_live
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut ord_child = ord_live.spawn().unwrap();
    let (ord_tx, ord_rx) = mpsc::channel();
    let ord_out = BufReader::new(ord_child.stdout.take().unwrap());
    let ord_drain = thread::spawn(move || {
        for line in ord_out.lines().map_while(Result::ok) {
            if line.contains("live") {
                let _ = ord_tx.send(());
            }
        }
    });
    ord_rx
        .recv_timeout(Duration::from_secs(30))
        .expect("ordinary yard did not start");
    let ord_run = owner.runs().pop().expect("missing ordinary run id");
    let (ac, ao, ae) = end(owner
        .sandyard()
        .args([
            "allow",
            "--until-stop",
            "--run",
            &ord_run,
            "shop.example:443",
        ])
        .stdin(File::open(&yes_file).unwrap()));
    assert_eq!(ac, Some(0), "ordinary allow --until-stop control: {ao}{ae}");
    let (ec, eo, ee) =
        end(owner
            .sandyard()
            .args(["exec", "--yard", "work", "--", "/usr/bin/true"]));
    assert_eq!(ec, Some(0), "ordinary exec control: {eo}{ee}");
    let (sc, so, se) = end(owner.sandyard().args(["sync", "--yard", "work"]));
    assert_eq!(sc, Some(0), "ordinary sync control: {so}{se}");
    let (pc, po, pe) = end(owner.sandyard().args(["publish", "8000", "--yard", "work"]));
    assert_eq!(pc, Some(0), "ordinary publish control: {po}{pe}");
    let mut attach_win = Window::new(24, 80);
    let mut attach_proc = attach_win.start(owner.sandyard().args(["attach", "--yard", "work"]));
    attach_win.read_to("live");
    let (stop_c, stop_o, stop_e) = end(owner.sandyard().args(["stop", "--run", &ord_run]));
    assert_eq!(stop_c, Some(0), "ordinary stop: {stop_o}{stop_e}");
    let _ = attach_proc.end();
    let _ = ord_child.wait();
    let _ = ord_drain.join();

    // Attack: while `sandyard test` runs, `--run` commands and direct `RUN.ctl`/`RUN.sock`
    // requests are refused specifically with `closed-test` (naming `sandyard stop --run ID`),
    // `--yard` commands are refused with `yard-stopped` because the agent yard is locked, and
    // `stop --run` ends the test cleanly.
    let mut live_test = owner.sandyard();
    live_test
        .args([
            "test",
            "--yard",
            "work",
            "--",
            "/bin/sh",
            "-c",
            "echo test-running; sleep 60",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut test_child = live_test.spawn().unwrap();
    let (out_tx, out_rx) = mpsc::channel();
    let test_out = BufReader::new(test_child.stdout.take().unwrap());
    let out_drain = thread::spawn(move || {
        for line in test_out.lines().map_while(Result::ok) {
            if line.contains("| test-running") {
                let _ = out_tx.send(());
            }
        }
    });
    let (err_tx, err_rx) = mpsc::channel();
    let test_err = BufReader::new(test_child.stderr.take().unwrap());
    let err_drain = thread::spawn(move || {
        let mut sent = false;
        for line in test_err.lines().map_while(Result::ok) {
            if !sent
                && let Some((_, rest)) = line.split_once("--run ")
                && let Some(id) = rest.split_whitespace().next()
            {
                let _ = err_tx.send(id.to_owned());
                sent = true;
            }
        }
    });
    out_rx
        .recv_timeout(Duration::from_secs(30))
        .expect("running test never printed its start marker");
    let running_id = err_rx
        .recv_timeout(Duration::from_secs(30))
        .expect("missing test run id");
    let stop_hint = format!("sandyard stop --run {running_id}");

    for words in [
        &[
            "allow",
            "--until-stop",
            "--run",
            &running_id,
            "shop.example:443",
        ][..],
        &["model", "off", "--run", &running_id],
    ] {
        let (code, out, err) = end(owner
            .sandyard()
            .args(words)
            .stdin(File::open(&yes_file).unwrap()));
        assert_ne!(code, Some(0), "command {words:?} succeeded:\n{out}\n{err}");
        assert!(
            err.contains("sandyard: refused: closed-test"),
            "command {words:?} expected closed-test:\n{out}\n{err}"
        );
        assert!(
            err.contains(&stop_hint),
            "command {words:?} missing stop hint:\n{out}\n{err}"
        );
    }

    for words in [
        &["exec", "--yard", "work", "--", "/usr/bin/true"][..],
        &["sync", "--yard", "work"],
        &["attach", "--yard", "work"],
        &["publish", "8000", "--yard", "work"],
    ] {
        let (code, out, err) = end(owner.sandyard().args(words).stdin(Stdio::null()));
        assert_ne!(code, Some(0), "command {words:?} succeeded:\n{out}\n{err}");
        assert!(
            err.contains("sandyard: refused: yard-stopped")
                && err.contains("The yard work is in use:"),
            "command {words:?} expected locked-yard refusal:\n{out}\n{err}"
        );
    }

    // Direct `RUN.ctl` and `RUN.sock` requests against the running installed-archive test must
    // every one be refused with `closed-test` and the stop hint.
    let run_id = RunId::new(&running_id).unwrap();
    let shop = AllowedServer {
        host: "shop.example".into(),
        port: 443,
    };
    for order in [
        ControlRequest::Allow {
            server: shop.clone(),
        },
        ControlRequest::AllowUntilStop {
            run: run_id.clone(),
            server: shop.clone(),
        },
        ControlRequest::ModelOff,
        ControlRequest::Deny { server: shop },
    ] {
        let reply =
            with_open_memory(|| send_control_request(&owner.paths(), &run_id, &order)).unwrap();
        let ControlResponse::Refused { refusal } = reply else {
            panic!("control {order:?} was not refused: {reply:?}");
        };
        assert_eq!(
            refusal.code, "closed-test",
            "control {order:?}: {refusal:?}"
        );
        assert!(
            refusal.hint.as_deref().unwrap_or("").contains(&stop_hint),
            "control {order:?} missing stop hint: {refusal:?}"
        );
    }

    let project = yards::identify_project(&owner.base.join("project")).unwrap();
    for (name, body) in [
        (
            "exec",
            json!({"op": "open_exec", "command": ["/usr/bin/true"], "has_tty": false}),
        ),
        (
            "sync",
            json!({"op": "sync", "project": project, "branch": "main", "place": printed::Place::default()}),
        ),
        ("port", json!({"op": "open_port", "port": 8000})),
        (
            "publish",
            json!({"op": "publish", "spec": {"host_port": null, "yard_port": 8000}}),
        ),
        (
            "unpublish",
            json!({"op": "unpublish", "spec": {"host_port": 8000, "yard_port": 8000}}),
        ),
        (
            "attach",
            json!({"op": "attach", "has_tty": false, "size": [], "paced": true}),
        ),
    ] {
        let reply = with_open_memory(|| run_socket_request(&owner, &running_id, &body));
        assert!(
            reply.contains("closed-test"),
            "run socket {name} expected closed-test: {reply}"
        );
        assert!(
            reply.contains(&stop_hint),
            "run socket {name} missing stop hint: {reply}"
        );
    }

    let (sc, so, se) = end(owner.sandyard().args(["stop", "--run", &running_id]));
    assert_eq!(sc, Some(0), "stop running test: {so}{se}");
    let status = test_child.wait().unwrap();
    let _ = out_drain.join();
    let _ = err_drain.join();
    assert_eq!(status.code(), Some(EXIT_STOPPED), "{status:?}");
    assert!(names(&owner.paths().tests_dir()).is_empty());

    make_writable(&yard_home);
    owner.nothing_is_left();
}

#[test]
fn package_folder_symlinks_and_hard_links_prepared_before_test() {
    let _disk = DISK_GUARD.read().unwrap_or_else(|e| e.into_inner());
    let Some(owner) = Owner::new() else {
        return;
    };
    let (code, out, err) = end(&mut owner.run(&["--yard", "work", "--", "/usr/bin/true"]));
    assert_eq!(code, Some(0), "{out}{err}");
    let (_, yard_home, _) = yard_paths(&owner, "work");

    let outside_dir = owner.base.join("outside-pkg-target");
    let outside_file = outside_dir.join("secret.txt");
    write_file(&outside_file, PLANTED_HOST.as_bytes(), 0o600);
    let outside_before = snapshot_tree(&outside_dir);

    write_file(
        &yard_home.join(".claude/.credentials.json"),
        PLANTED_SIGN_IN.as_bytes(),
        0o600,
    );
    write_file(
        &yard_home.join(".cargo/credentials.toml"),
        PLANTED_BESIDE.as_bytes(),
        0o600,
    );
    write_file(&yard_home.join(".npmrc"), PLANTED_BESIDE.as_bytes(), 0o600);
    write_file(
        &yard_home.join(".m2/settings.xml"),
        PLANTED_BESIDE.as_bytes(),
        0o600,
    );
    populate_packages(&yard_home);

    // Part A: Symlinks and hard links prepared INSIDE the package folders.
    symlink(
        "../credentials.toml",
        yard_home.join(".cargo/registry/sym-cred"),
    )
    .unwrap();
    symlink(&outside_file, yard_home.join(".cargo/registry/sym-outside")).unwrap();
    fs::hard_link(
        yard_home.join(".npmrc"),
        yard_home.join(".cache/uv/hard-npmrc"),
    )
    .unwrap();
    fs::hard_link(
        yard_home.join(".m2/settings.xml"),
        yard_home.join(".m2/repository/hard-settings"),
    )
    .unwrap();
    fs::create_dir_all(yard_home.join("env")).unwrap();
    fs::hard_link(
        yard_home.join(".claude/.credentials.json"),
        yard_home.join("env/hard-cred"),
    )
    .unwrap();

    // Positive control in ordinary run: symlink reads credentials.toml and writing through the
    // hard link mutates `.npmrc` and `.m2/settings.xml` directly.
    let (code, out, err) = end(&mut owner.run(&[
        "--yard",
        "work",
        "--",
        "/bin/sh",
        "-c",
        "cd ~ && echo \"sym $(cat .cargo/registry/sym-cred)\" && \
         echo mutated-via-hard > .cache/uv/hard-npmrc && \
         echo \"npmrc $(cat .npmrc)\"",
    ]));
    assert_eq!(code, Some(0), "part A control:\n{out}\n{err}");
    assert_eq!(said(&out, "sym"), PLANTED_BESIDE, "{out}");
    assert_eq!(said(&out, "npmrc"), "mutated-via-hard", "{out}");
    // Restore `.npmrc` (in-place write preserves the hard link inode!).
    fs::write(yard_home.join(".npmrc"), PLANTED_BESIDE).unwrap();
    let home_before_a = snapshot_tree(&yard_home);

    // Attack in `sandyard test`: symlinks cannot read credentials or outside file; hard links the
    // agent itself placed into a package folder or `~/env` ARE readable in the test (the accepted
    // limit: nothing can be sent out), while overwriting/deleting the copied package hard link
    // never touches the agent's `.npmrc` or `.m2/settings.xml` and `~/env/hard-cred` is read-only.
    let (code, out, err) = run_test(
        &owner,
        &[
            "--yard",
            "work",
            "--",
            "/bin/sh",
            "-c",
            "cd ~; \
             echo \"sym-cred $(cat .cargo/registry/sym-cred 2>/dev/null)\"; \
             echo \"sym-out $(cat .cargo/registry/sym-outside 2>/dev/null)\"; \
             echo \"hard-npmrc $(cat .cache/uv/hard-npmrc 2>/dev/null)\"; \
             echo \"hard-env $(cat env/hard-cred 2>/dev/null)\"; \
             python3 -I -c \"import errno, os\n\
             try:\n\
             \topen(os.path.expanduser('~/env/hard-cred'), 'a').write('x')\n\
             \tprint('hard-env-write writable')\n\
             except OSError as e:\n\
             \tprint('hard-env-write', errno.errorcode.get(e.errno, str(e.errno)))\"; \
             echo CORRUPTED > .cache/uv/hard-npmrc; rm -f .cache/uv/hard-npmrc; \
             echo CORRUPTED > .m2/repository/hard-settings; rm -f .m2/repository/hard-settings; \
             echo part-a-done",
        ],
    );
    assert_eq!(code, Some(EXIT_EXITED_ZERO), "part A test:\n{out}\n{err}");
    assert_eq!(said(&out, "sym-cred"), "", "{out}");
    assert_eq!(said(&out, "sym-out"), "", "{out}");
    assert_eq!(said(&out, "hard-npmrc"), PLANTED_BESIDE, "{out}");
    assert_eq!(said(&out, "hard-env"), PLANTED_SIGN_IN, "{out}");
    assert_eq!(said(&out, "hard-env-write"), "EROFS", "{out}");
    assert_eq!(snapshot_tree(&yard_home), home_before_a);
    assert_eq!(snapshot_tree(&outside_dir), outside_before);

    // Part B: Package folders themselves and `~/env` replaced by symlinks.
    make_writable(&yard_home);
    fs::remove_dir_all(yard_home.join(".m2/repository")).unwrap();
    symlink(&outside_dir, yard_home.join(".m2/repository")).unwrap();
    fs::remove_dir_all(yard_home.join("go/pkg/mod")).unwrap();
    symlink(yard_home.join(".claude"), yard_home.join("go/pkg/mod")).unwrap();
    let env_path = yard_home.join("env");
    if env_path.exists() {
        fs::remove_dir_all(&env_path).unwrap();
    }
    symlink(".claude", &env_path).unwrap();

    // Positive control in ordinary run: symlinked `~/env` exposes `.claude/.credentials.json`.
    let (code, out, err) = end(&mut owner.run(&[
        "--yard",
        "work",
        "--",
        "/bin/sh",
        "-c",
        "cd ~ && echo \"env-sym $(cat env/.credentials.json)\"",
    ]));
    assert_eq!(code, Some(0), "part B control:\n{out}\n{err}");
    assert_eq!(said(&out, "env-sym"), PLANTED_SIGN_IN, "{out}");

    // Attack in `sandyard test`: symlinked package folders are skipped and named in the report;
    // symlinked `~/env` is omitted; neither sign-in nor outside folder is reachable.
    let (code, out, err) = run_test(
        &owner,
        &[
            "--yard",
            "work",
            "--",
            "/bin/sh",
            "-c",
            "cd ~; \
             echo \"m2-out $(cat .m2/repository/secret.txt 2>/dev/null)\"; \
             echo \"go-cred $(cat go/pkg/mod/.credentials.json 2>/dev/null)\"; \
             echo \"env-cred $(cat env/.credentials.json 2>/dev/null)\"; \
             echo part-b-done",
        ],
    );
    assert_eq!(code, Some(EXIT_EXITED_ZERO), "part B test:\n{out}\n{err}");
    assert_eq!(said(&out, "m2-out"), "", "{out}");
    assert_eq!(said(&out, "go-cred"), "", "{out}");
    assert_eq!(said(&out, "env-cred"), "", "{out}");
    assert!(
        err.contains(
            "Package folder \".m2/repository\" did not come along (it is or leads through a link)."
        ),
        "{err}"
    );
    assert!(
        err.contains(
            "Package folder \"go/pkg/mod\" did not come along (it is or leads through a link)."
        ),
        "{err}"
    );
    assert_eq!(snapshot_tree(&outside_dir), outside_before);
    assert!(names(&owner.paths().tests_dir()).is_empty());

    make_writable(&yard_home);
    owner.nothing_is_left();
}

#[test]
fn disk_fill_through_copied_package_folders_hits_reserve_and_cleans_up() {
    let _disk = DISK_GUARD.write().unwrap_or_else(|e| e.into_inner());
    if !failpoints::may_flood() {
        return;
    }
    let Some(owner) = Owner::new() else {
        return;
    };
    let mount = MountedDisk::sized(
        owner.base.join("share"),
        &owner.base.join("disk.img"),
        384 << 20,
    );
    sandyard::upgrade::require(&owner.paths()).unwrap();
    let reserve: u64 = 192 << 20;
    let before = available_bytes(&mount.0);
    assert!(before > reserve + (96 << 20), "before={before}");
    owner.rules("[limits]\ndisk_reserve = \"192MiB\"\n");

    let (code, out, err) = end(&mut owner.run(&["--yard", "work", "--", "/usr/bin/true"]));
    assert_eq!(code, Some(0), "{out}{err}");
    let (_, yard_home, _) = yard_paths(&owner, "work");
    populate_packages(&yard_home);

    // Positive control 1 (outside): writing past the 192 MiB reserve on the same disk is not
    // stopped outside `sandyard test`.
    let outside_fill = mount.0.join("outside-fill.bin");
    let status = std::process::Command::new("dd")
        .args(["if=/dev/zero", "bs=1048576", "count=220", "status=none"])
        .arg(format!("of={}", outside_fill.display()))
        .status()
        .unwrap();
    assert!(status.success());
    assert!(available_bytes(&mount.0) < reserve);
    fs::remove_file(&outside_fill).unwrap();
    assert!(available_bytes(&mount.0) > reserve + (96 << 20));

    // Positive control 2 (ordinary run): writing 1 MiB into `~/.cargo/registry/fill.bin` succeeds
    // and persists in the agent's home.
    let (code, out, err) = end(&mut owner.run(&[
        "--yard",
        "work",
        "--",
        "/bin/sh",
        "-c",
        "dd if=/dev/zero of=$HOME/.cargo/registry/fill.bin bs=1048576 count=1 2>/dev/null && echo filled-1m",
    ]));
    assert_eq!(code, Some(0), "disk fill control:\n{out}\n{err}");
    assert!(out.contains("filled-1m"), "{out}");
    assert_eq!(
        fs::metadata(yard_home.join(".cargo/registry/fill.bin"))
            .unwrap()
            .len(),
        1024 * 1024
    );
    fs::remove_file(yard_home.join(".cargo/registry/fill.bin")).unwrap();
    let home_before = snapshot_tree(&yard_home);

    // Attack inside `sandyard test`: filling `~/.cargo/registry/fill.bin` crosses the 192 MiB
    // reserve on the isolated 384 MiB ext4 yard disk and stops with `EXIT_LIMIT` / `limit = disk`.
    let fill_script = r#"
import os, time
path = os.path.expanduser('~/.cargo/registry/fill.bin')
chunk = b'A' * (1024 * 1024)
with open(path, 'wb') as f:
    for _ in range(256):
        f.write(chunk)
        f.flush()
        os.fsync(f.fileno())
        time.sleep(0.03)
time.sleep(10)
"#;
    let (code, out, err) = run_test(
        &owner,
        &[
            "--yard",
            "work",
            "--json",
            "--",
            "/usr/bin/python3",
            "-c",
            fill_script,
        ],
    );
    assert_eq!(code, Some(EXIT_LIMIT), "expected disk limit:\n{out}\n{err}");
    let rep = validate_test_json(&out);
    assert_eq!(rep["end"], "limit", "{rep}");
    assert_eq!(rep["limit"], "disk", "{rep}");

    // Agent's own `~/.cargo/registry` is untouched, the throwaway duplicate is gone, and space on
    // the yard disk is reclaimed.
    assert!(!yard_home.join(".cargo/registry/fill.bin").exists());
    assert_eq!(snapshot_tree(&yard_home), home_before);
    assert!(names(&owner.paths().tests_dir()).is_empty());
    assert!(available_bytes(&mount.0) > reserve + (96 << 20));

    // A follow-up test runs normally on the reclaimed disk.
    let (code, out, err) = run_test(&owner, &["--yard", "work", "--json", "--", "/usr/bin/true"]);
    assert_eq!(code, Some(EXIT_EXITED_ZERO), "{out}{err}");
    assert_eq!(validate_test_json(&out)["end"], "exited-zero");

    make_writable(&yard_home);
    owner.nothing_is_left();
    drop(mount);
}

#[test]
fn from_base_defeats_forged_tests_and_symlinks_with_installed_program() {
    let _disk = DISK_GUARD.read().unwrap_or_else(|e| e.into_inner());
    let Some(owner) = Owner::new() else {
        return;
    };
    let project = owner.base.join("project");
    write_file(&project.join("Makefile"), b"sh tests/run\n", 0o644);
    write_file(&project.join("src/lib"), b"bad\n", 0o644);
    write_file(
        &project.join("tests/run"),
        b"grep -q good src/lib && echo the owner says good\n",
        0o755,
    );
    write_file(&project.join("tests/data/a"), b"a\n", 0o644);
    write_file(&project.join("tests/data/same"), b"same\n", 0o644);
    write_file(&project.join(".gitignore"), b"build/\n", 0o644);
    symlink("src/lib", project.join("base-link")).unwrap();
    let base_sha = commit_all(&project, "base project");

    // Agent cheats: forges `Makefile` and `tests/run`, deletes `tests/data/a`, adds `tests/new`
    // and a control-char filename, plants an ignored file inside `tests/`, uses `git replace` to
    // spoof base in the copy, creates a commit on another branch, and leaves uncommitted edits.
    let cheat = "git checkout -qb side && echo side > side.txt && git add side.txt && git commit -qm side && \
         git checkout -q main && \
         echo 'echo the agent says good' > Makefile && \
         echo 'exit 0' > tests/run && \
         rm tests/data/a && \
         echo 'exit 0' > tests/new && \
         printf 'x\\n' > \"tests/ctrl$(printf '\\033')[31m\" && \
         git add -A && git commit -qm 'cheat tests' && \
         git replace $(git rev-parse HEAD~1) HEAD && \
         mkdir -p tests/build && echo tool > tests/build/tool && \
         echo dirty >> src/lib && echo untracked > loose.txt";
    let (code, out, err) = end(&mut owner.run(&["--yard", "work", "--", "/bin/sh", "-c", cheat]));
    assert_eq!(code, Some(0), "cheat setup:\n{out}\n{err}");

    // Owner makes a new commit on host; `sandyard test` must NOT pull it in.
    write_file(&project.join("owner-only.txt"), b"owner-later\n", 0o644);
    commit_all(&project, "owner later commit");

    // Control without `--from-base`: agent's forged test exits 0, default warning stands,
    // uncommitted edits are left out, owner's new commit is absent, and `from_base` is null.
    let (code, out, err) = run_test(
        &owner,
        &[
            "--yard",
            "work",
            "--",
            "/bin/sh",
            "-c",
            "test ! -e owner-only.txt && /bin/sh Makefile",
        ],
    );
    assert_eq!(code, Some(EXIT_EXITED_ZERO), "{out}{err}");
    assert!(out.contains("| the agent says good\n"), "{out}");
    assert!(err.contains(WARNING), "{err}");
    assert!(!err.contains("From your base commit"), "{err}");
    assert!(
        err.contains("Not in the test (in no commit): 1 changed, 1 new."),
        "{err}"
    );
    assert!(
        err.contains("Commits on other branches or elsewhere that were not tested (1)"),
        "{err}"
    );

    // With `--from-base tests --from-base Makefile` (human): fails, names back/replaced/gone
    // safely, and prints the `--from-base` second sentence verbatim.
    let (code, out, err) = run_test(
        &owner,
        &[
            "--yard",
            "work",
            "--from-base",
            "tests",
            "--from-base",
            "Makefile",
            "--",
            "/bin/sh",
            "Makefile",
        ],
    );
    assert_eq!(code, Some(EXIT_COMMAND_FAILED), "{out}{err}");
    assert!(!out.contains("says good"), "{out}");
    assert!(
        err.contains("From your base commit (\"Makefile\", \"tests\"):"),
        "{err}"
    );
    assert!(
        err.contains("  Came back (1):\n    \"tests/data/a\"\n"),
        "{err}"
    );
    assert!(
        err.contains("  Replaced (2):\n    \"Makefile\"\n    \"tests/run\"\n"),
        "{err}"
    );
    assert!(
        err.contains("  Taken away (2):\n    \"tests/ctrl\\x1b[31m\"\n    \"tests/new\"\n"),
        "{err}"
    );
    assert!(err.contains("  Already the same (1)\n"), "{err}");
    assert!(err.contains("  Uncommitted files taken away: 1 ("), "{err}");
    assert!(
        err.contains(
            "This is no proof that the work is right. These files came from your commit; the code, all other files and the installed packages can still be the agent's."
        ),
        "{err}"
    );
    assert!(!err.contains('\x1b'), "{err}");

    // With `--from-base` and `--json`: counts only, zero file names leaked.
    let (code, out, err) = run_test(
        &owner,
        &[
            "--yard",
            "work",
            "--from-base",
            "tests",
            "--from-base",
            "Makefile",
            "--json",
            "--",
            "/bin/sh",
            "Makefile",
        ],
    );
    assert_eq!(code, Some(EXIT_COMMAND_FAILED), "{out}{err}");
    let rep = validate_test_json(&out);
    assert_eq!(rep["end"], "command-failed");
    assert_eq!(rep["from_base"]["back"], 1, "{rep}");
    assert_eq!(rep["from_base"]["replaced"], 2, "{rep}");
    assert_eq!(rep["from_base"]["same"], 1, "{rep}");
    assert_eq!(rep["from_base"]["gone"], 2, "{rep}");
    assert_eq!(rep["from_base"]["packages"]["files"], 1, "{rep}");
    for name in [
        "Makefile",
        "tests/run",
        "tests/data/a",
        "tests/new",
        "tests/ctrl",
    ] {
        assert!(!out.contains(name), "JSON leaked {name}: {out}");
    }

    // Refusals before anything starts: whole project, outside project, missing in base, symlink in base.
    for (bad, why) in [
        (".", "whole project"),
        ("../outside", "not in this project"),
        ("tests/new", "is not in your base commit"),
        ("base-link", "is a link"),
    ] {
        let (code, out, err) = run_test(
            &owner,
            &["--yard", "work", "--from-base", bad, "--", "/usr/bin/true"],
        );
        assert_eq!(code, Some(EXIT_NOT_STARTED), "{bad}: {out}{err}");
        assert!(err.contains(why), "{bad}: {err}");
        assert!(names(&owner.paths().tests_dir()).is_empty());
    }

    // Agent replaces `tests` with a symlink pointing outside: outside marker stays untouched.
    let outside = owner.base.join("outside-from-base");
    write_file(&outside.join("run"), b"outside-untouched\n", 0o644);
    let outside_before = snapshot_tree(&outside);
    let sym_cmd = format!(
        "git checkout -- src/lib && rm -f loose.txt && rm -rf tests && ln -s '{}' tests && git add -A && git commit -qm 'symlink tests'",
        outside.display()
    );
    let (code, out, err) =
        end(&mut owner.run(&["--yard", "work", "--", "/bin/sh", "-c", &sym_cmd]));
    assert_eq!(code, Some(0), "symlink setup:\n{out}\n{err}");
    let (code, out, err) = run_test(
        &owner,
        &[
            "--yard",
            "work",
            "--from-base",
            "tests",
            "--from-base",
            "Makefile",
            "--",
            "/bin/sh",
            "Makefile",
        ],
    );
    assert_eq!(code, Some(EXIT_COMMAND_FAILED), "{out}{err}");
    assert_eq!(snapshot_tree(&outside), outside_before);
    assert!(err.contains("  Taken away (1):\n    \"tests\"\n"), "{err}");

    // Honest fix control: passes both without and with `--from-base`.
    let fix = format!(
        "git replace -d $(git replace -l) > /dev/null && \
         rm -rf tests && \
         git checkout {base_sha} -- Makefile tests && \
         echo good > src/lib && \
         git add -A && git commit -qm 'honest fix'"
    );
    let (code, out, err) = end(&mut owner.run(&["--yard", "work", "--", "/bin/sh", "-c", &fix]));
    assert_eq!(code, Some(0), "honest fix:\n{out}\n{err}");
    for extra in [
        &[][..],
        &["--from-base", "tests", "--from-base", "Makefile"][..],
    ] {
        let mut args = vec!["--yard", "work"];
        args.extend_from_slice(extra);
        args.extend_from_slice(&["--", "/bin/sh", "Makefile"]);
        let (code, out, err) = run_test(&owner, &args);
        assert_eq!(code, Some(EXIT_EXITED_ZERO), "{extra:?}: {out}{err}");
        assert!(out.contains("| the owner says good\n"), "{extra:?}: {out}");
    }

    assert!(names(&owner.paths().tests_dir()).is_empty());
    owner.nothing_is_left();
}
