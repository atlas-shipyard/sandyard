import contextlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from collections import Counter
from pathlib import Path
from unittest import mock

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import parts  # it adds packaging to the path
import gate_ci

# Automatic maintenance stays off in every test that starts Git.
GIT = ["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0"]
ENV, STEPS = parts.the_job(parts.CI.read_text(encoding="utf-8"))


def commands(steps):
    """Each command with tests, by step. The one that is divided counts once for each test file."""
    found = Counter()
    for step in steps:
        for line in step.get("run", "").replace("\\\n", " ").splitlines():
            line = " ".join(line.split())
            if divided := parts.COMMAND.match(line):
                for file in divided[1].split()[1::2]:
                    found[step["name"], line.replace(divided[1], f" --test {file}")] += 1
            elif parts.TESTS.search(line) or "_bin\" " in line:
                found[step["name"], line] += 1
    return found


class Parts(unittest.TestCase):
    def test_the_parts_together_run_each_test_command_and_file_exactly_once(self):
        whole = commands(STEPS)
        self.assertGreater(len(whole), 80)
        self.assertEqual(set(whole.values()), {1})
        self.assertEqual(sum(map(commands, parts.plan(STEPS).values()), Counter()), whole)

    def test_the_one_test_that_may_miss_on_github_may_miss_in_its_part(self):
        # Only GitHub's images set ImageOS, and the parts get the whole environment of their job.
        line = 'if [[ -n "${ImageOS:-}" ]]; then export SANDYARD_TEST_SAME_TENTH_MAY_MISS=1; fi'
        for part, its in parts.plan(STEPS).items():
            for run in (step["run"] for step in its if "--test memory_reasons" in step.get("run", "")):
                self.assertLess(run.index(line), run.index("--test memory_reasons"), part)
        self.assertIn(" memory_reasons ", f" {parts.FILES['memory']} ")

    def test_no_step_is_lost_or_changed_and_the_order_stays(self):
        plan, lines = parts.plan(STEPS), lambda step: step["run"].splitlines()
        names = [step["name"] for step in STEPS]
        for part, its in plan.items():
            own = [step for step in its if step["name"] in names]
            self.assertEqual([step["name"] for step in own], [n for n in names if n in {s["name"] for s in own}], part)
            for step in own:
                if step["name"] != parts.YARDS:
                    self.assertIn(step, STEPS)
        for step in STEPS:
            copies = [its for its in plan.values() if step["name"] in {one["name"] for one in its}]
            self.assertTrue(copies, step["name"])
        [whole] = [step for step in STEPS if step["name"] == parts.YARDS]
        for part in parts.YARD_PARTS:
            [step] = [step for step in plan[part] if step["name"] == parts.YARDS]
            changed = [line for line in lines(step) if line not in lines(whole)]
            self.assertEqual(len(changed), 1, part)
            self.assertRegex(changed[0], parts.COMMAND)
            # What looks for leftovers at the end runs in each part.
            self.assertEqual(lines(step)[-3:], lines(whole)[-3:], part)
        # The control: the tail with the real agents is in one part only.
        tails = [part for part in parts.YARD_PARTS if any("--test omp" in one.get("run", "") for one in plan[part])]
        self.assertEqual(tails, [parts.TAIL])

    def test_what_a_step_needs_is_in_its_part(self):
        for part, its in parts.plan(STEPS).items():
            names = [step["name"] for step in its]
            groups = [("A network outside for the doorway", "All tests of the doorway", "Nothing is left of the doorway"),
                      ("A network outside for the supervisor", parts.YARDS, "Nothing is left of the supervisor"),
                      ("Install the helper, nono", parts.YARDS, "Take the rule and the installation away"),
                      ("Install the helper, nono", "The tests of the terminal", "Take the rule and the installation away"),
                      ("Install the Git of", "Safe Git", "Take the rule and the installation away at the end"),
                      ("Allow user namespaces for the checked nono", "Run tests", "Take the rules of the first group away")]
            at = lambda words: next((i for i, name in enumerate(names) if name.startswith(words)), None)
            for before, middle, after in groups:
                if at(middle) is not None:
                    self.assertTrue(at("Build everything once") < at(before) < at(middle) < at(after), (part, middle))
            pixi = [step for step in its if re.search(rf"^{re.escape(parts.PIXI)}$", step.get("run", ""), re.M)]
            self.assertEqual(len(pixi), 1, part)

    def test_a_new_step_or_file_runs_in_one_part_without_a_change_here(self):
        new = {"name": "Something new", "run": "cargo test --test new\n"}
        for after in ("The tests of the terminal", "Run tests", "The tests of the starter"):
            at = [step["name"] for step in STEPS].index(after) + 1
            plan = parts.plan([*STEPS[:at], new, *STEPS[at:]])
            self.assertEqual(sum(its.count(new) for its in plan.values()), 1, after)
        steps = [{**s, "run": s["run"].replace("--test hints ", "--test hints --test new ")}
                 if s["name"] == parts.YARDS else s for s in STEPS]
        has = [part for part, its in parts.plan(steps).items() if any("--test new " in s.get("run", "") for s in its)]
        self.assertEqual(has, [parts.REST])

    def test_no_ignored_test_is_forgotten(self):
        # `cargo test` leaves an ignored test out without a word. So ci.yml names it, or its reason says who runs it.
        def started(run):
            lines = [re.split(r"(?:^|\s)#", line)[0].strip() for line in run.replace("\\\n", " ").splitlines()]
            return [line.split() for line in lines if re.match(r"(?:\w+=\S* )*cargo test ", line)
                    and {"--ignored", "--include-ignored"} & set(line.split())]
        ran = [line for step in STEPS if not step.get("if") for line in started(step.get("run", ""))]
        seen = Counter()
        for file in sorted((parts.ROOT / "tests").glob("*.rs")):
            text = file.read_text(encoding="utf-8")
            found = re.findall(r"^#\[ignore(.*)\]\n(?:#\[.*\n)*(?:async )?fn (\w+)", text, re.M)
            self.assertEqual(len(found), len(re.findall(r"^\s*#\[ignore", text, re.M)), file.name)
            ignored = {name for _, name in found}
            for why, name in found:
                where = f"{file.name}: {name}{why}"
                here = any(line[line.index("--test") + 1] == file.stem and ("--exact" not in line or name in line)
                           for line in ran if "--test" in line)
                why = re.fullmatch(r' = "(?:not in ci\.yml: (?:(tests/\S+) runs it.*|(\w+) starts it|(only by hand, .+))|.+)"', why)
                self.assertIsNotNone(why, where)
                path, starter, hand = why.groups()
                self.assertNotEqual(here, bool(path or starter or hand), where)
                if path:
                    self.assertRegex((parts.ROOT / path).read_text(encoding="utf-8"), rf"\b{name}\b", where)
                if starter:
                    self.assertRegex(text, rf"\nfn {starter}\(", where)
                    self.assertNotIn(starter, ignored, where)
                seen["here" if here else "path" if path else "starter" if starter else "hand"] += 1
        # A line that is only a comment runs nothing.
        self.assertEqual(started("# cargo test --test a -- --ignored\n  cargo test --test b -- --ignored # c\n"),
                         [["cargo", "test", "--test", "b", "--", "--ignored"]])
        # Nor does one that has the words, but does not begin with the command. A variable before it is fine.
        for idle in ("echo cargo --test a -- --ignored", "echo cargo test --test a -- --ignored", "cargo --test a -- --ignored",
                     "true || cargo test --test a -- --ignored", "cargo build --test a -- --ignored"):
            self.assertEqual(started(idle), [], idle)
        self.assertEqual(len(started("X=1 cargo test --test a -- --ignored")), 1)
        # The control: each kind was found.
        self.assertEqual(set(seen), {"here", "path", "starter", "hand"})

    def test_the_checks_after_the_add_on_read_its_own_log(self):
        [whole] = [step["run"] for step in STEPS if step["name"] == parts.YARDS]
        its = whole[whole.index("cargo test --test omp -- --ignored --exact --show-output embedded_addon_restored_on_restart"):].splitlines()[:3]
        name, stand_in = "test embedded_addon_restored_on_restart ... ok", 'cargo() { printf "%s\n" "$SAYS"; }'
        for says, run, green in [(f"{name}\n1 passed", its, True), (f"{name}\nSKIPPED\n1 passed", its, False),
                                 ("test real_omp ... ok\n1 passed", its, False),
                                 # The test did not run, and the log of the one before it is still there.
                                 ("", its[1:], False)]:
            with tempfile.TemporaryDirectory() as folder:
                (Path(folder) / "target").mkdir()
                (Path(folder) / "target/log").write_text("test real_omp ... ok\n1 passed\n", encoding="utf-8")
                (Path(folder) / "tests").symlink_to(parts.ROOT / "tests")
                ran = subprocess.run(["bash", "-euo", "pipefail", "-c", "\n".join([stand_in, *run])], cwd=folder,
                                     env={**os.environ, "SAYS": says}, capture_output=True, text=True)
            self.assertEqual(ran.returncode == 0, green, (says, run, ran))

    def test_after_a_failure_the_whole_account_of_a_memory_end_is_kept(self):
        [step] = [step for step in STEPS if "oom-killer" in step.get("run", "")]
        # Only after a red step, in ci.yml and in each part, and the line about AppArmor stays.
        self.assertEqual(step["if"], "failure()")
        for part, its in parts.plan(STEPS).items():
            self.assertIn(step, its, part)
            self.assertTrue(any("grep -i apparmor" in one.get("run", "") for one in its), part)
        # As Linux 7.0 writes it. The other lines of an account are many and say nothing about the reason.
        said = lambda line: f"[  104.250100] {line}"
        account = [said(line) for line in [
            "yes invoked oom-killer: gfp_mask=0x1, order=0, oom_score_adj=200", "memory: usage 524288kB, limit 524288kB, failcnt 9",
            "anon 5242880", "file 520093696", "shmem 0", "file_dirty 400000000", "file_writeback 100000000",
            "oom-kill:constraint=CONSTRAINT_MEMCG,oom_memcg=/x.service,task=yes,pid=9,uid=1000",
            "Memory cgroup out of memory: Killed process 9 (yes) total-vm:9kB",
            "Tasks in /x.service/main are going to be killed due to memory.oom.group set"]]
        noise = [said(line) for line in ["Call Trace:", " dump_stack_lvl+0x5f/0x90", "file_mapped 7", "pgscan 8", "before it"]]
        # Many ends on purpose come after the one of the red test, and its account is still there.
        later = [line.replace("yes", "python3") for line in account + noise * 40] * 60
        with tempfile.TemporaryDirectory() as folder:
            log = Path(folder) / "log"
            log.write_text("\n".join(noise + account + noise + later) + "\n", encoding="utf-8")
            for sudo, whole in [(f"cat '{log}'", True), ("false", False)]:
                stand_in = f"sudo() {{ {sudo}; }}; cat() {{ command cat \"$@\" 2>&1; }}; free() {{ false; }}"
                ran = subprocess.run(["bash", "-euo", "pipefail", "-c", f"{stand_in}\n{step['run']}"],
                                     capture_output=True, text=True)
                # It is never red itself, also when nothing can be read.
                self.assertEqual(ran.returncode, 0, ran)
                kept = [line for line in ran.stdout.splitlines() if line.startswith("[")]
                self.assertEqual(kept[:len(account)], account if whole else [], ran)
                self.assertFalse(set(kept) & set(noise), ran)

    def test_a_ci_yml_that_does_not_fit_is_refused(self):
        def changed(name, change):
            steps = [change(dict(step)) if step["name"] == name else step for step in STEPS]
            self.assertNotEqual(steps, STEPS)
            return steps
        text = lambda old, new: lambda step: {**step, "run": step["run"].replace(old, new)}
        for steps, why in [
            # A step that several parts run gets a test.
            (changed("Install the packages", text("set -euo", "cargo test --lib\nset -euo")), "more than one part"),
            (changed(parts.YARDS, text(" --test prove ", " ")), "FILES"),
            (changed(parts.YARDS, text("cargo test --no-fail-fast --test", "cargo test --test")), "test files"),
            (changed(parts.YARDS, text("--test hints", "--test env")), "twice"),
            (changed(parts.YARDS, text(parts.TAIL_ENDS, "true")), "the end"),
            (changed(parts.SETUP, text(parts.PIXI, "true")), "pixi"),
            (changed("Install the test-only wall helper and rule", lambda step: {**step, "name": "Another"}), "sections"),
            ([*STEPS, STEPS[-1]], "same name"),
        ]:
            with self.assertRaisesRegex(SystemExit, why):
                parts.plan(steps)
        ci = parts.CI.read_text(encoding="utf-8")
        for old, new, why in [("        if: failure()\n", "        if: success()\n", "condition"),
                              ("cargo clippy --all-targets", "cargo clippy ${{ x }}", "expression")]:
            with self.assertRaisesRegex(SystemExit, why):
                parts.the_job(ci.replace(old, new, 1))

    def test_the_workflow_has_all_parts_and_the_same_actions(self):
        flow = yaml.safe_load((parts.ROOT / ".github/workflows/parts.yml").read_text(encoding="utf-8"))
        job, end = flow["jobs"]["part"], flow["jobs"]["check"]
        self.assertEqual(tuple(job["strategy"]["matrix"]["part"]), parts.PARTS)
        self.assertIs(job["strategy"]["fail-fast"], False)
        system = "${{ inputs.system || 'ubuntu-24.04' }}"
        [checkout, cache] = [step for step in job["steps"] if "uses" in step]
        # Only the key of the cache differs: each release has its own.
        self.assertTrue(cache["with"]["key"].startswith(system + "-cargo-"))
        cache["with"]["key"] = cache["with"]["key"].replace(system, "${{ runner.os }}")
        # A pull request is tested at its own commit, and without a cache: it could leave programs there for its next run.
        self.assertEqual(checkout["with"].pop("ref"), "${{ github.event.pull_request.head.sha }}")
        self.assertEqual(cache.pop("if"), "github.event_name != 'pull_request'")
        self.assertEqual([checkout, cache], [step for step in STEPS if "uses" in step])
        self.assertEqual(job["steps"][-1]["run"], "/usr/bin/python3 -B tests/ci/parts.py run ${{ matrix.part }}")
        # The parts are left out only for a clear yes of the first job, which always asks on the system of a push.
        first = flow["jobs"]["before"]
        main, yes = "github.event_name == 'push' && github.ref == 'refs/heads/main'", "needs.before.outputs.unneeded == 'true'"
        self.assertEqual(first["if"], main)
        self.assertEqual((job["needs"], job["if"]), ("before", f"${{{{ !cancelled() && !({main} && {yes}) }}}}"))
        self.assertEqual(first["outputs"], {"unneeded": "${{ steps.look.outputs.unneeded }}"})
        self.assertEqual((first["steps"][-1]["id"], first["steps"][-1]["run"]), ("look", "/usr/bin/python3 -B tests/ci/parts.py inherit"))
        self.assertEqual((first["runs-on"], first["permissions"]), (parts.SYSTEM, {"contents": "read", "actions": "read"}))
        self.assertEqual(flow["permissions"], {"contents": "read"})
        self.assertEqual((end["needs"], end["if"]), (["before", "part"], "always()"))
        [last] = end["steps"]
        self.assertEqual(last["env"], {"UNNEEDED": f"${{{{ {main} && {yes} }}}}", "RESULT": "${{ needs.part.result }}"})
        for unneeded, result, code in [("true", "skipped", 0), ("true", "success", 1), ("true", "failure", 1), ("false", "success", 0),
                                       ("false", "skipped", 1), ("false", "failure", 1), ("", "success", 0), ("", "skipped", 1)]:
            ran = subprocess.run(["bash", "-e", "-c", last["run"]], env={**os.environ, "UNNEEDED": unneeded, "RESULT": result},
                                 stdout=subprocess.DEVNULL)
            self.assertEqual(ran.returncode, code, (unneeded, result))
        whole = yaml.safe_load(parts.CI.read_text(encoding="utf-8"))
        one = whole["jobs"]["check"]
        # Without a choice it is the system and the name of the one job. A run on the other release has
        # another name, so it cannot answer for this one, and it does not end a run of this one.
        self.assertEqual(end["name"].replace(system, "ubuntu-24.04"), one["name"])
        self.assertIn(system, end["name"])
        self.assertEqual(job["runs-on"], system)
        self.assertEqual(one["runs-on"], "ubuntu-24.04")
        self.assertTrue(flow["concurrency"]["group"].endswith(system))
        # `on` is a yes in YAML. A pull request and a push to main run the parts, and the one job runs only when a
        # person asks.
        self.assertEqual(set(flow[True]), {"pull_request", "push", "workflow_dispatch", "workflow_call"})
        self.assertEqual((flow[True]["pull_request"], flow[True]["push"]), ({"branches": ["main"]}, {"branches": ["main"]}))
        choice = flow[True]["workflow_dispatch"]["inputs"]["system"]
        self.assertEqual((choice["type"], choice["options"], choice["default"]),
                         ("choice", ["ubuntu-24.04", "ubuntu-26.04"], "ubuntu-24.04"))
        self.assertEqual(whole[True], {"workflow_dispatch": None})

    def test_arm64_runs_the_same_parts_and_says_so(self):
        flow = yaml.safe_load((parts.ROOT / ".github/workflows/arm64.yml").read_text(encoding="utf-8"))
        # Nothing but the call, so there is no second list of steps. Two with one group would end each other.
        self.assertEqual(set(flow), {"name", True, "permissions", "jobs"})
        [job] = flow["jobs"].values()
        self.assertEqual((job["uses"], job["with"]), ("./.github/workflows/parts.yml", {"system": "ubuntu-24.04-arm"}))
        called = yaml.safe_load((parts.ROOT / ".github/workflows/parts.yml").read_text(encoding="utf-8"))
        asked = called[True]["workflow_call"]["inputs"]
        self.assertEqual({name: (one["type"], one["required"]) for name, one in asked.items()}, {"system": ("string", True)})
        # By hand, and for a change of what it runs, but not for every pull request and no push.
        self.assertEqual(set(flow[True]), {"workflow_dispatch", "pull_request"})
        files = flow[True]["pull_request"]["paths"]
        self.assertEqual(files, [f".github/workflows/{name}.yml" for name in ("arm64", "parts", "ci")] + ["tests/ci/parts.py"])
        for file in files:
            self.assertTrue((parts.ROOT / file).is_file(), file)

    def test_the_log_of_an_arm64_computer_is_none_of_a_pc(self):
        for machine, system, same in [("x86_64", "ubuntu-24.04", True), ("aarch64", "ubuntu-24.04-aarch64", False)]:
            with mock.patch.object(parts.os, "uname", return_value=mock.Mock(machine=machine)), \
                    mock.patch.object(Path, "read_text", return_value='ID=ubuntu\nVERSION_ID="24.04"\n'):
                said = parts.os_release_system()
            line = f"=== system {said}"
            self.assertEqual("-".join(gate_ci.CI_SYSTEM_RE.match(line).groups()), system)
            commit = "a" * 40
            with tempfile.TemporaryDirectory() as folder:
                # The raw log of one part, which does not name its job.
                log = Path(folder) / "log"
                log.write_text(f"Part checks of ci.yml begins.\n=== commit {commit}\n{line}\nok, exit code 0, 1 s: Run tests\n", encoding="utf-8")
                read = lambda: gate_ci.parse_ci_logs([log], system="ubuntu-24.04", commit=commit)
                if same:
                    self.assertEqual(read()["result"], "passed")
                else:
                    with self.assertRaisesRegex(gate_ci.GateCiError, "belongs to system 'ubuntu-24.04-aarch64'"):
                        read()

    def test_no_workflow_gives_the_code_of_a_stranger_a_right(self):
        for file in sorted((parts.ROOT / ".github/workflows").iterdir()):
            text = file.read_text(encoding="utf-8")
            flow = yaml.safe_load(text)
            # A call gives no more rights than the caller has, and only a workflow of this folder is called.
            self.assertLessEqual(set(flow[True]), {"pull_request", "push", "workflow_dispatch", "workflow_call"}, file.name)
            self.assertEqual(flow["permissions"], {"contents": "read"}, file.name)
            # Nobody has put a secret there yet, and none may come without a look at this. The words of a stranger,
            # like a title or the name of a branch, must not become part of a command either.
            self.assertNotRegex(text, r"\bsecrets\b\s*[.\[:]", file.name)
            for name, job in flow["jobs"].items():
                self.assertNotIn("secrets", job, name)
                if "permissions" in job:
                    self.assertIn((file.name, name), [("parts.yml", "before"), ("arm64.yml", "arm64")])
                    self.assertEqual(job["permissions"], {"contents": "read", "actions": "read"})
                if "uses" in job:
                    self.assertEqual(job["uses"], "./.github/workflows/parts.yml")
                    self.assertNotIn("steps", job)
                    continue
                for step in job["steps"]:
                    self.assertNotIn("github.event.", step.get("run", ""), step["name"])
                    if "uses" in step:
                        self.assertRegex(step["uses"], r"^actions/[a-z-]+@[0-9a-f]{40}$")
                    if step.get("uses", "").startswith("actions/checkout@"):
                        self.assertIs(step["with"]["persist-credentials"], False, name)

    def test_a_red_step_that_only_looks_does_not_stop_its_part(self):
        names = {step["name"] for step in STEPS}
        self.assertLessEqual({*parts.LOOKS, *parts.SPOILS}, names)
        plan = parts.plan(STEPS)
        tried = lambda part, red: [step["name"] for step in plan[part]][[step["name"] for step in plan[part]].index(red) + 1:]
        goes_on = {step["name"] for its in plan.values() for step in its if "uses" not in step and parts.goes_on(step)}
        # What was not tried after the red steps of a run on GitHub: five steps and three.
        self.assertIn("Verify offline export and import", goes_on)
        self.assertEqual(len([name for name in tried("walls", "Verify offline export and import") if not name.startswith("What ")]), 5)
        self.assertIn(parts.YARDS, goes_on)
        self.assertEqual(len([name for name in tried("memory", parts.YARDS) if not name.startswith("What ")]), 3)
        # The controls: the later steps need what these make, or find a computer that is not as they expect.
        for name in ("Install the packages", "Download and check nono 0.83.0", "Build everything once", "Take the rule and the installation away",
                     "Install the helper, nono, the empty root folder and the rule", "Take one protection away at a time", *parts.SPOILS):
            self.assertIn(name, names)
            self.assertNotIn(name, goes_on)

    @mock.patch.dict(os.environ, {"ImageOS": "ubuntu"})
    def test_steps_run_as_on_github(self):
        def run(*steps):
            with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stdout(io.StringIO()):
                out = Path(folder) / "out"
                steps = [{**step, "run": step["run"].replace("OUT", str(out))} if "run" in step else step for step in steps]
                red = parts.run_steps({"JOB": "job"}, steps, Path(folder))
                return red, out.read_text(encoding="utf-8").split()
        note = lambda name, run, **more: {"name": name, "run": run, **more}
        self.assertEqual(run(
            {"name": "action", "uses": "x"},
            note("one", 'echo "NEXT=a=b" >>"$GITHUB_ENV"; echo "$JOB$OWN$ImageOS" >>OUT', env={"OWN": 1}),
            note("two", 'echo "$NEXT${OWN-none}" >>OUT; test -z "$(cat)"'),
            note("end", "echo wrong >>OUT", **{"if": "failure()"})), ([], ["job1ubuntu", "a=bnone"]))
        # A red command ends its step and the part, and only the steps for a failure follow.
        self.assertEqual(run(
            note("one", "false\necho wrong >>OUT"), note("two", "echo wrong >>OUT"),
            note("end", "echo looked >>OUT", **{"if": "failure()"}),
            note("end2", "echo too >>OUT", **{"if": "failure()"})), (["one"], ["looked", "too"]))
        # After red tests the part goes on, stays red, and looks after each red step. One that only makes something ends it.
        self.assertEqual(run(
            note("tests", ": cargo test\nfalse\necho wrong >>OUT"), note("Run clippy", "echo clippy >>OUT; false"),
            note("fine", "echo fine >>OUT"), note("make", "false"), note("never", ": cargo test; echo wrong >>OUT"),
            note("end", "echo looked >>OUT", **{"if": "failure()"})),
            (["tests", "Run clippy", "make"], ["looked", "clippy", "looked", "fine", "looked"]))
        self.assertEqual(run(note(parts.SPOILS[1], ": cargo test\necho ran >>OUT; false"), note("never", "echo wrong >>OUT")),
                         ([parts.SPOILS[1]], ["ran"]))
        # A pipe that nobody reads gives an error and no signal, as in a step of GitHub.
        self.assertEqual(run(note("pipe", "(sleep 0.2; echo a || echo alive >>OUT) 2>/dev/null | true"))[1],
                         ["alive"])
        # Keep `-o pipefail` here even though a GitHub step without `shell:` runs with `bash -e`,
        # so a pipe without its own `set -o pipefail` cannot hide a failed left side in a part.
        self.assertEqual(run(note("pipefail", "echo ran >>OUT; false | true; echo wrong >>OUT")), (["pipefail"], ["ran"]))

    def test_a_part_runs_only_on_a_throwaway_machine(self):
        before = os.environ.pop("GITHUB_ACTIONS", None)
        try:
            with self.assertRaisesRegex(SystemExit, "throwaway"):
                parts.main(["run", "checks"])
        finally:
            if before is not None:
                os.environ["GITHUB_ACTIONS"] = before
        for words in (["run"], ["run", "other"], []):
            with self.assertRaisesRegex(SystemExit, "Parts: checks"):
                parts.main(words)

    def honest_commit_line(self):
        """The commit line this folder may print, in a worktree, a throwaway machine, a push, or a pull request."""
        asked = os.environ.get("GITHUB_SHA", "")
        asked = asked if parts.COMMIT.fullmatch(asked) else None
        if not (parts.ROOT / ".git").exists():
            return f"=== commit {asked}" if asked else parts.UNKNOWN_COMMIT
        try:
            head = subprocess.check_output([*GIT, "rev-parse", "HEAD"], cwd=parts.ROOT, text=True).strip()
            author = subprocess.check_output([*GIT, "log", "-1", "--format=%an %ae"], cwd=parts.ROOT, text=True).strip()
            count = subprocess.check_output([*GIT, "rev-list", "--count", "HEAD"], cwd=parts.ROOT, text=True).strip()
        except (OSError, subprocess.CalledProcessError):
            return parts.UNKNOWN_COMMIT
        if author == f"ci {parts.THROWAWAY_EMAIL}" and count == "1":
            return f"=== commit {asked}" if asked else parts.UNKNOWN_COMMIT
        if asked and asked != head:
            if os.environ.get("GITHUB_EVENT_NAME") != "pull_request":
                return parts.UNKNOWN_COMMIT
            event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8"))
            if event["pull_request"]["head"]["sha"] != head:
                return parts.UNKNOWN_COMMIT
        return f"=== commit {head}"

    def assert_identity_lines(self, lines):
        if lines and lines[0] == parts.DIRTY:
            lines = lines[1:]
        self.assertEqual(lines[0], self.honest_commit_line())
        ident = version = None
        for line in Path("/etc/os-release").read_text(encoding="utf-8").splitlines():
            if line.startswith("ID="):
                ident = line.split("=", 1)[1].strip().strip('"')
            elif line.startswith("VERSION_ID="):
                version = line.split("=", 1)[1].strip().strip('"')
        # Only the log of another processor than that of a PC names it.
        processor = {"x86_64": ""}.get(os.uname().machine, f"-{os.uname().machine}")
        self.assertEqual(lines[1], f"=== system {ident} {version}{processor}")
        if lines[0] != parts.UNKNOWN_COMMIT:
            self.assertTrue(gate_ci.CI_COMMIT_RE.match(lines[0]))
        self.assertTrue(gate_ci.CI_SYSTEM_RE.match(lines[1]))
        return lines

    def test_identity_comes_from_git_then_github_sha_and_never_an_invented_value(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(parts.main(["identity"]), 0)
        self.assert_identity_lines(out.getvalue().splitlines())

        asked = "a" * 40
        with tempfile.TemporaryDirectory() as folder:
            empty = Path(folder)
            out = io.StringIO()
            with mock.patch.object(parts, "ROOT", empty), mock.patch.dict(os.environ, {"GITHUB_SHA": asked}, clear=False), \
                    contextlib.redirect_stdout(out):
                parts.say_identity()
            self.assertEqual(out.getvalue().splitlines()[0], f"=== commit {asked}")

            out = io.StringIO()
            with mock.patch.object(parts, "ROOT", empty), mock.patch.dict(os.environ, {"GITHUB_SHA": ""}, clear=False), \
                    contextlib.redirect_stdout(out):
                parts.say_identity()
            said = out.getvalue().splitlines()
            self.assertEqual(said[0], parts.UNKNOWN_COMMIT)
            self.assertFalse(any(gate_ci.CI_COMMIT_RE.match(line) for line in said))

            # The machines make one commit of their own. That is not the tested commit.
            subprocess.run([*GIT, "init", "-q", "-b", "main"], cwd=empty, check=True)
            (empty / "file").write_text("x\n", encoding="utf-8")
            subprocess.run([*GIT, "add", "file"], cwd=empty, check=True)
            machine_env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_AUTHOR") and not k.startswith("GIT_COMMITTER")}
            subprocess.run(
                [*GIT, "-c", "user.name=ci", "-c", "user.email=ci@example.invalid", "commit", "-q", "-m", "machine"],
                cwd=empty, check=True, env=machine_env,
            )
            out = io.StringIO()
            with mock.patch.object(parts, "ROOT", empty), mock.patch.dict(os.environ, {"GITHUB_SHA": asked}, clear=False), \
                    contextlib.redirect_stdout(out):
                parts.say_identity()
            self.assertEqual(out.getvalue().splitlines()[0], f"=== commit {asked}")

            out = io.StringIO()
            with mock.patch.object(parts, "ROOT", empty), mock.patch.dict(os.environ, {"GITHUB_SHA": ""}, clear=False), \
                    contextlib.redirect_stdout(out):
                parts.say_identity()
            said = out.getvalue().splitlines()
            self.assertEqual(said[0], parts.UNKNOWN_COMMIT)
            self.assertNotIn(subprocess.check_output([*GIT, "rev-parse", "HEAD"], cwd=empty, text=True).strip(), out.getvalue())

        with tempfile.TemporaryDirectory() as folder:
            repo = Path(folder)
            subprocess.run([*GIT, "init", "-q", "-b", "main"], cwd=repo, check=True)
            tracked = repo / "file"
            tracked.write_text("x\n", encoding="utf-8")
            subprocess.run([*GIT, "add", "file"], cwd=repo, check=True)
            subprocess.run(
                [*GIT, "-c", "user.name=owner", "-c", "user.email=owner@example.invalid", "commit", "-q", "-m", "one"],
                cwd=repo, check=True,
            )
            tracked.write_text("changed\n", encoding="utf-8")
            out = io.StringIO()
            with mock.patch.object(parts, "ROOT", repo), mock.patch.dict(os.environ, {"GITHUB_SHA": ""}, clear=False), \
                    contextlib.redirect_stdout(out):
                parts.say_identity()
            said = out.getvalue().splitlines()
            self.assertEqual(said[0], parts.DIRTY)
            self.assertTrue(gate_ci.CI_COMMIT_RE.match(said[1]))
            self.assertTrue(gate_ci.CI_DIRTY_RE.match(said[0]))

    def test_identity_says_the_commit_is_not_known_when_git_is_missing(self):
        # ci.yml asks for the identity before it installs packages, and a Git folder may already be there.
        out = io.StringIO()
        asked = "a" * 40
        for sha in ("", asked):
            out = io.StringIO()
            with mock.patch.dict(os.environ, {"PATH": "", "GITHUB_SHA": sha}, clear=False), contextlib.redirect_stdout(out):
                self.assertEqual(parts.main(["identity"]), 0)
            said = out.getvalue().splitlines()
            self.assertIn(parts.UNKNOWN_COMMIT, said)
            self.assertNotIn(asked, out.getvalue())
            self.assertFalse(any(gate_ci.CI_COMMIT_RE.match(line) for line in said))

    def test_a_real_head_that_is_not_github_sha_is_not_known_and_a_dirty_look_still_runs(self):
        asked = "b" * 40
        with tempfile.TemporaryDirectory() as folder:
            repo = Path(folder)
            subprocess.run([*GIT, "init", "-q", "-b", "main"], cwd=repo, check=True)
            tracked = repo / "file"
            tracked.write_text("x\n", encoding="utf-8")
            subprocess.run([*GIT, "add", "file"], cwd=repo, check=True)
            subprocess.run(
                [*GIT, "-c", "user.name=owner", "-c", "user.email=owner@example.invalid", "commit", "-q", "-m", "one"],
                cwd=repo, check=True,
            )
            head = subprocess.check_output([*GIT, "rev-parse", "HEAD"], cwd=repo, text=True).strip()
            self.assertNotEqual(head, asked)
            out = io.StringIO()
            with mock.patch.object(parts, "ROOT", repo), mock.patch.dict(os.environ, {"GITHUB_SHA": asked}, clear=False), \
                    contextlib.redirect_stdout(out):
                parts.say_identity()
            said = out.getvalue().splitlines()
            self.assertEqual(said[0], parts.UNKNOWN_COMMIT)
            self.assertNotIn(asked, out.getvalue())
            self.assertNotIn(head, out.getvalue())

            tracked.write_text("changed\n", encoding="utf-8")
            out = io.StringIO()
            with mock.patch.object(parts, "ROOT", repo), mock.patch.dict(os.environ, {"GITHUB_SHA": asked}, clear=False), \
                    contextlib.redirect_stdout(out):
                parts.say_identity()
            said = out.getvalue().splitlines()
            self.assertEqual(said[0], parts.DIRTY)
            self.assertEqual(said[1], parts.UNKNOWN_COMMIT)
            self.assertNotIn(asked, out.getvalue())

        # The throwaway commit is not the tested one, and a changed file there is still changed.
        with tempfile.TemporaryDirectory() as folder:
            empty = Path(folder)
            subprocess.run([*GIT, "init", "-q", "-b", "main"], cwd=empty, check=True)
            tracked = empty / "file"
            tracked.write_text("x\n", encoding="utf-8")
            subprocess.run([*GIT, "add", "file"], cwd=empty, check=True)
            machine_env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_AUTHOR") and not k.startswith("GIT_COMMITTER")}
            subprocess.run(
                [*GIT, "-c", "user.name=ci", "-c", "user.email=ci@example.invalid", "commit", "-q", "-m", "machine"],
                cwd=empty, check=True, env=machine_env,
            )
            tracked.write_text("changed\n", encoding="utf-8")
            asked = "a" * 40
            out = io.StringIO()
            with mock.patch.object(parts, "ROOT", empty), mock.patch.dict(os.environ, {"GITHUB_SHA": asked}, clear=False), \
                    contextlib.redirect_stdout(out):
                parts.say_identity()
            said = out.getvalue().splitlines()
            self.assertEqual(said[0], parts.DIRTY)
            self.assertEqual(said[1], f"=== commit {asked}")

        # A look that cannot run counts as changed.
        with tempfile.TemporaryDirectory() as folder:
            repo = Path(folder)
            subprocess.run([*GIT, "init", "-q", "-b", "main"], cwd=repo, check=True)
            (repo / "file").write_text("x\n", encoding="utf-8")
            subprocess.run([*GIT, "add", "file"], cwd=repo, check=True)
            subprocess.run(
                [*GIT, "-c", "user.name=owner", "-c", "user.email=owner@example.invalid", "commit", "-q", "-m", "one"],
                cwd=repo, check=True,
            )
            real = parts.git_text

            def failed_status(*arguments):
                if arguments[:1] == ("status",):
                    return None
                return real(*arguments)

            out = io.StringIO()
            with mock.patch.object(parts, "ROOT", repo), mock.patch.object(parts, "git_text", side_effect=failed_status), \
                    mock.patch.dict(os.environ, {"GITHUB_SHA": ""}, clear=False), contextlib.redirect_stdout(out):
                parts.say_identity()
            self.assertEqual(out.getvalue().splitlines()[0], parts.DIRTY)

    def test_identity_is_honest_on_a_push_a_pull_request_and_a_worktree(self):
        with tempfile.TemporaryDirectory() as folder:
            repo = Path(folder)
            subprocess.run([*GIT, "init", "-q", "-b", "main"], cwd=repo, check=True)
            (repo / "file").write_text("one\n", encoding="utf-8")
            subprocess.run([*GIT, "add", "file"], cwd=repo, check=True)
            subprocess.run(
                [*GIT, "-c", "user.name=owner", "-c", "user.email=owner@example.invalid", "commit", "-q", "-m", "one"],
                cwd=repo, check=True,
            )
            first = subprocess.check_output([*GIT, "rev-parse", "HEAD"], cwd=repo, text=True).strip()
            subprocess.run([*GIT, "switch", "-q", "-c", "work"], cwd=repo, check=True)
            (repo / "file").write_text("two\n", encoding="utf-8")
            subprocess.run(
                [*GIT, "-c", "user.name=owner", "-c", "user.email=owner@example.invalid", "commit", "-q", "-am", "two"],
                cwd=repo, check=True,
            )
            head_sha = subprocess.check_output([*GIT, "rev-parse", "HEAD"], cwd=repo, text=True).strip()
            subprocess.run([*GIT, "switch", "-q", "main"], cwd=repo, check=True)
            subprocess.run(
                [*GIT, "-c", "user.name=owner", "-c", "user.email=owner@example.invalid", "merge", "-q", "--no-ff", "-m", "merge", "work"],
                cwd=repo, check=True,
            )
            merge = subprocess.check_output([*GIT, "rev-parse", "HEAD"], cwd=repo, text=True).strip()

            def said(sha, event):
                out = io.StringIO()
                env = {"GITHUB_SHA": sha, "GITHUB_EVENT_NAME": event, "GITHUB_ACTIONS": "true"}
                with mock.patch.object(parts, "ROOT", repo), mock.patch.dict(os.environ, env, clear=False), \
                        contextlib.redirect_stdout(out):
                    parts.say_identity()
                return out.getvalue().splitlines()

            # A push checks out the commit GitHub named.
            subprocess.run([*GIT, "checkout", "-q", first], cwd=repo, check=True)
            self.assertEqual(said(first, "push")[0], f"=== commit {first}")
            # A pull request checks out the merge commit GitHub named.
            subprocess.run([*GIT, "checkout", "-q", merge], cwd=repo, check=True)
            self.assertEqual(said(merge, "pull_request")[0], f"=== commit {merge}")
            # The last commit of the pull request alone counts when GitHub names it so, and only for this event.
            subprocess.run([*GIT, "checkout", "-q", head_sha], cwd=repo, check=True)
            event_file = repo / ".git/event.json"
            good = json.dumps({"pull_request": {"head": {"sha": head_sha}, "base": {"sha": first}}})
            for event, content, known in (
                ("pull_request", good, True),
                ("pull_request", good.replace(head_sha, first), False),
                ("pull_request", good.replace(head_sha, head_sha[:12]), False),
                ("pull_request", json.dumps({"head": {"sha": head_sha}}), False),
                ("pull_request", json.dumps([head_sha]), False),
                ("pull_request", "no json", False),
                ("pull_request", None, False),
                ("push", good, False),
                ("workflow_dispatch", good, False),
                ("pull_request_target", good, False),
            ):
                with self.subTest(event=event, content=content):
                    event_file.unlink(missing_ok=True)
                    if content is not None:
                        event_file.write_text(content, encoding="utf-8")
                    with mock.patch.dict(os.environ, {"GITHUB_EVENT_PATH": str(event_file)}):
                        lines = said(merge, event)
                    self.assertNotIn(merge, "\n".join(lines))
                    if known:
                        self.assertEqual(lines[0], f"=== commit {head_sha}")
                    else:
                        self.assertEqual(lines[0], parts.UNKNOWN_COMMIT)
                        self.assertNotIn(head_sha, "\n".join(lines))
            # An ordinary worktree with no asked commit prints its own HEAD.
            subprocess.run([*GIT, "checkout", "-q", first], cwd=repo, check=True)
            out = io.StringIO()
            with mock.patch.object(parts, "ROOT", repo), mock.patch.dict(os.environ, {"GITHUB_SHA": ""}, clear=False), \
                    contextlib.redirect_stdout(out):
                parts.say_identity()
            self.assertEqual(out.getvalue().splitlines()[0], f"=== commit {first}")

    def test_the_log_of_a_part_begins_with_its_name(self):
        # memory, tasks and yards have the same names of steps. Without this line the release takes one for another.
        for part in parts.PARTS:
            out = io.StringIO()
            with mock.patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}), \
                    mock.patch.object(parts, "run_steps", return_value=[]) as ran, contextlib.redirect_stdout(out):
                self.assertEqual(parts.main(["run", part]), 0)
            ran.assert_called_once()
            lines = out.getvalue().splitlines()
            self.assertEqual([m[1] for line in lines if (m := gate_ci.PART_BEGINS_RE.match(line))], [part])
            self.assertEqual(lines[0], f"Part {part} of ci.yml begins.")
            self.assert_identity_lines(lines[1:])


SEARCH = r"(?:sudo )?(?:e?grep|pgrep|find|ls|systemctl|gh)\b"
HIDING = [re.compile(form) for form in (
    # `if grep BAD log; then exit 1; fi` goes on when grep could not read the log. `if ! grep GOOD log` does not.
    rf"^(?:el)?if (?!! |\[|test )(?:.*\| )?{SEARCH}[^;]*(?:;|$)",
    rf"{SEARCH}[^;]*&& (?:\{{ .*)?(?:exit|return) [1-9]",
    rf"(?:^|&& |\|\| |; |['\"{{(] ?)! (?:[^;|]*\| )?{SEARCH}",
    # The exit code of a command inside "$(...)" is lost here, and one that failed says nothing.
    r"(?:\btest|\[) (?:! )?-z \"?\$\(",
    r"^(?:el)?if (?:test|\[\[?) -n \"?\$\(",
    r"\| ?wc\b[^\"]*\)\" (?:==?|-eq) [\"']?0",
)]
# The program itself, which a user has: there a failed look does not make a test green. Its own tests judge it.
NOT_CHECKS = ("packaging/install.sh", "src/merge_in_yard.sh", "src/test/clean_in_yard.sh")


def hiding(text):
    """The lines that take a command that failed for one that found nothing."""
    # A condition begins a line of its own.
    lines = [" ".join(line.split()) for line in text.replace("\\\n", " ").splitlines()]
    return [line for line in lines if not line.startswith("#") and any(form.search(line) for form in HIDING)]


class Inherited(unittest.TestCase):
    NAMES = [f"Part {part} (ubuntu-24.04)" for part in parts.PARTS] + ["Format, clippy, test, and deny (ubuntu-24.04)"]

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.top = Path(folder.name)
        self.git("init", "-q", "-b", "main", "--template=")
        self.commit("one")
        self.git("switch", "-q", "-c", "work")
        self.tested = self.commit("two")
        self.git("switch", "-q", "main")
        self.git("merge", "-q", "--no-ff", "-m", "merge", "work")

    def git(self, *words):
        alone = {"GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1", "PATH": os.environ["PATH"]}
        return subprocess.run(["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0", "-c", "user.name=a", "-c", "user.email=a@example.invalid",
                               *words], cwd=self.top, env=alone, stdout=subprocess.PIPE, text=True, check=True).stdout.strip()

    def commit(self, text):
        (self.top / "file").write_text(text, encoding="utf-8")
        self.git("add", "file")
        self.git("commit", "-q", "-m", text)
        return self.git("rev-parse", "HEAD")

    def jobs(self, system="ubuntu-24.04", conclusion="success"):
        return [{"name": name.replace("ubuntu-24.04", system), "conclusion": conclusion, "head_sha": self.tested} for name in self.NAMES]

    def answer(self, run=None, jobs=None, event="push", fails=None, more=None, unseen=0):
        """What `inherit` says when GitHub knows this run with these jobs."""
        runs = [] if run is None else [{"id": 7, "event": "workflow_dispatch", "status": "completed", "conclusion": "success",
                                        "head_sha": self.tested, **run}]
        jobs = self.jobs() if jobs is None else jobs
        runs = [{"run_started_at": "2026-01-01T00:00:00Z", **one} for one in runs + (more or [])]

        def ask(path):
            if fails and fails in path:
                raise OSError("no answer")
            if path.startswith("actions/workflows/parts.yml/runs?"):
                self.assertIn(f"&head_sha={self.tested}&", path)
                return {"workflow_runs": runs, "total_count": len(runs) + unseen}
            number = int(re.fullmatch(r"actions/runs/(\d+)/jobs\?filter=latest&per_page=100", path)[1])
            its = next((one["jobs"] for one in runs if one["id"] == number and "jobs" in one), jobs)
            return {"jobs": its, "total_count": len(its)}
        with mock.patch.object(parts, "ask", ask), mock.patch.dict(os.environ, {"GITHUB_EVENT_NAME": event}):
            return parts.inherit(self.top)[0]

    def test_a_merge_inherits_only_a_green_run_of_all_parts_on_the_system_of_main(self):
        self.assertIs(self.answer({}), True)
        self.assertIs(self.answer(), False, "no run at all")
        for run in ({"conclusion": "failure"}, {"conclusion": "cancelled"}, {"conclusion": None, "status": "in_progress"},
                    {"event": "push"}, {"head_sha": "0" * 40}):
            self.assertIs(self.answer(run), False, run)
        good = [{"name": name, "conclusion": "success", "head_sha": self.tested} for name in self.NAMES]
        other = [{**job, "name": job["name"].replace("24.04", "26.04")} for job in good]
        self.assertIs(self.answer({}, other), False, "a run on the other release")
        self.assertIs(self.answer({}, []), False)
        for i, job in enumerate(good):
            rest = good[:i] + good[i + 1:]
            for bad in (rest, [*rest, {**job, "conclusion": "skipped"}], [*rest, {**job, "conclusion": "failure"}],
                        [*rest, {**job, "head_sha": "0" * 40}], [*good, {**job, "conclusion": "failure"}]):
                self.assertIs(self.answer({}, bad), False, (job["name"], len(bad)))
        # GitHub does not answer, or says something else.
        for fails in ("runs?", "jobs?"):
            self.assertIs(self.answer({}, fails=fails), False, fails)
        self.assertIs(self.answer({}, [{}]), False)
        self.assertIs(self.answer({}, event="workflow_dispatch"), False)

    def test_the_newest_run_on_the_system_of_main_decides(self):
        def other(jobs, when="2026-01-02T00:00:00Z", **run):
            return {"id": 8, "event": "workflow_dispatch", "status": "completed", "conclusion": "failure", "head_sha": self.tested,
                    "run_started_at": when, "jobs": jobs, **run}
        for newer in (other(self.jobs(conclusion="failure")), other(self.jobs(conclusion=None), status="in_progress", conclusion=None),
                      other([]), other([{"name": "Are the tests needed?", "conclusion": "failure", "head_sha": self.tested}])):
            self.assertIs(self.answer({}, more=[newer]), False, newer)
            self.assertIs(self.answer({}, more=[{**newer, "run_started_at": "2025-12-31T00:00:00Z"}]), True, "an older one says nothing")
        # Two that began in the same second: which one is newer is not clear, so both must have passed, in any order.
        same = "2026-01-01T00:00:00Z"
        good, red = other(self.jobs(), same, conclusion="success"), other(self.jobs(conclusion="failure"), same, id=9)
        for its, green in (([good, red], False), ([red, good], False), ([good, {**good, "id": 9}], True),
                           ([good, other(self.jobs("ubuntu-26.04", "failure"), same, id=9)], True), ([good, {**red, "run_started_at": "2025-12-31T00:00:00Z"}], True)):
            self.assertIs(self.answer(more=its), green, its)
        # A run on the other release says nothing about this one.
        self.assertIs(self.answer({}, more=[other(self.jobs("ubuntu-26.04", "failure"))]), True)
        self.assertIs(self.answer({}, unseen=1), False, "GitHub knows more runs than it has told")

    def test_other_files_or_no_merge_inherit_nothing(self):
        (self.top / "file").write_text("three", encoding="utf-8")
        self.git("commit", "-q", "-a", "--amend", "-m", "a merge with a change")
        self.assertIs(self.answer({}), False)
        self.git("reset", "-q", "--hard", "work")
        self.assertIs(self.answer({}), False, "no second parent")

    def test_the_answer_reaches_the_next_job(self):
        for said in (True, False):
            out = self.top / f"out-{said}"
            with mock.patch.dict(os.environ, {"GITHUB_OUTPUT": str(out)}), contextlib.redirect_stdout(io.StringIO()), \
                    mock.patch.object(parts, "inherit", return_value=(said, "why")):
                self.assertEqual(parts.main(["inherit"]), 0)
            self.assertEqual(out.read_text(encoding="utf-8"), f"unneeded={str(said).lower()}\n")


class LiveRun(unittest.TestCase):
    def test_tags_that_could_not_be_read_are_not_the_same(self):
        script = (parts.ROOT / "tests/github_live/run.sh").read_text(encoding="utf-8")
        lines = [line for line in script.splitlines() if re.search(r"\btags(_after)?=|no new tag", line)]
        self.assertGreater(len(lines), 1)
        stand_in = '''
            check() { shift; "$@"; }
            refs() { local n; n=$(cat count); echo $((n + 1)) >count; set -- $ANSWERS; shift "$n"; [ "$1" != fails ] || return 2; echo "${1#none}"; }
            echo 0 >count
            '''
        for answers, same in [("none none", True), ("a a", True), ("none a", False), ("none fails", False), ("fails none", False),
                              ("fails fails", False), ("a fails", False)]:
            with tempfile.TemporaryDirectory() as folder:
                ran = subprocess.run(["bash", "-uo", "pipefail", "-c", "\n".join([stand_in, *lines])], cwd=folder,
                                     env={**os.environ, "ANSWERS": answers}, capture_output=True, text=True)
            self.assertEqual(ran.returncode == 0, same, (answers, ran.stderr))


class NothingFound(unittest.TestCase):
    NONE = parts.ROOT / "tests/ci/none.sh"

    def test_only_a_command_that_ran_and_found_nothing_is_green(self):
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "log").write_text("one\nSKIPPED two\n", encoding="utf-8")
            (Path(folder) / "empty").mkdir()
            (Path(folder) / "line").mkdir()
            (Path(folder) / "line/\n").touch()
            for green, *command in [
                (True, "grep", "three", "log"), (False, "grep", "SKIPPED", "log"), (False, "grep", "-q", "SKIPPED", "log"),
                (False, "grep", "SKIPPED", "no-log"), (False, "grep", "-qs", "SKIPPED", "no-log"), (False, "grep", "(", "-E", "log"),
                (True, "pgrep", "-a", "no-such-name"), (False, "pgrep", "-a", "("), (False, "pgrep", "."),
                (True, "ls", "-A", "empty"), (False, "ls", "-A", "."), (False, "ls", "-A", "gone"),
                (True, "find", "empty", "-name", "x"), (False, "find", "gone", "-name", "x"),
                (False, "printf", "\\n"), (False, "printf", "\\0"), (False, "ls", "-A", "line"),
                (True, "true"), (False, "false"), (False, "no-such-program"), (False, "sh", "-c", "kill -9 $$"), (False,),
            ]:
                ran = subprocess.run(["bash", self.NONE, *command], cwd=folder, capture_output=True, text=True)
                self.assertEqual(ran.returncode == 0, green, (command, ran))
                if command == ["grep", "SKIPPED", "log"]:
                    self.assertIn("SKIPPED two", ran.stdout)
            # Bash cannot write the output, or nobody can measure it. That is no answer, whatever code comes with it.
            lost = 'rm -f -- "$(readlink /proc/$$/fd/1)"'
            for before, green, *command in [
                ("set -C", False, "grep", "SKIPPED", "log"), ("set -C", True, "grep", "three", "log"), ("set -C", False, "pgrep", "."),
                (":", False, "sh", "-c", lost), (":", False, "sh", "-c", f"echo x; {lost}"),
                # The super-user may write into a file that is closed for everybody. Then the search has run.
                ("umask 277", False, "grep", "SKIPPED", "log"), ("umask 277", os.geteuid() == 0, "grep", "three", "log"),
                ("umask 777", os.geteuid() == 0, "true"),
            ]:
                for how in ('exec bash $([[ $- != *C* ]] || echo -C) "$@"', 'file=$1; shift; . "$file"; none "$@"',
                            'set -e; file=$1; shift; . "$file"; none "$@"'):
                    ran = subprocess.run(["bash", "-c", f"{before}; {how}", "_", self.NONE, *command], cwd=folder, capture_output=True, text=True)
                    self.assertEqual(ran.returncode == 0, green, (before, how, command, ran))
            # Its file does not stay, also when nobody can read it.
            stand_in = 'mktemp() { : >"$HERE" && echo "$HERE"; }; cat() { return 1; }; set -e; . "$1"; none echo x'
            here = Path(folder) / "out"
            ran = subprocess.run(["bash", "-c", stand_in, "_", self.NONE], env={**os.environ, "HERE": str(here)}, capture_output=True, text=True)
            self.assertEqual((ran.returncode, ran.stdout, here.exists()), (1, "Not nothing, exit code 0: echo x\n", False))
            # As a function too, also where `set -e` does not count.
            for words, code in [("true", 0), ("false", 1), ("echo x", 1)]:
                script = f'. "$1"; if none {words}; then exit 0; else exit 1; fi'
                self.assertEqual(subprocess.run(["bash", "-c", script, "_", self.NONE], capture_output=True).returncode, code)

    def test_no_check_takes_a_command_that_failed_for_nothing_found(self):
        for bad in ("if grep SKIPPED log; then exit 1; fi", "if pgrep -a 'a|b'; then", "elif x | grep -vE y; then",
                    "if systemctl is-active x; then exit 1; fi", "grep x log && exit 1", "! grep x log", "a && ! find . -name x",
                    "bash -c '! grep x log'", 'test -z "$(ls -A x)"', '[ -z "$(git status --porcelain)" ] || exit 1',
                    '[[ -z $(x) ]]', 'if test -n "$(x)"; then exit 1; fi', 'test "$(x | wc -l)" = 0', '[ "$(x|wc -l)" -eq 0 ]'):
            self.assertEqual(len(hiding(bad)), 1, bad)
        for good in ("if ! grep -q yes log; then exit 1; fi", "bash tests/ci/none.sh grep x log", 'test -z "$left"',
                     'test "$(x | wc -l)" = 21', '[[ -n "$(x)" ]]', "# if grep x log; then", "if [ -e x ]; then"):
            self.assertEqual(hiding(good), [], good)
        found = []
        for file in sorted((parts.ROOT / ".github/workflows").iterdir()):
            for job in yaml.safe_load(file.read_text(encoding="utf-8"))["jobs"].values():
                # What only prints after a red step judges nothing.
                found += [(file.name, step.get("name"), line) for step in job.get("steps", []) if step.get("if") != "failure()"
                          for line in hiding(step.get("run", ""))]
        git = ["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0", "ls-files", "-z", "*.sh"]
        scripts = subprocess.run(git, cwd=parts.ROOT, stdout=subprocess.PIPE, text=True, check=True).stdout.split("\0")[:-1]
        self.assertTrue({"tests/bwrap.sh", "packaging/archive.sh", *NOT_CHECKS} <= set(scripts), scripts)
        for file in set(scripts) - set(NOT_CHECKS):
            found += [(file, line) for line in hiding((parts.ROOT / file).read_text(encoding="utf-8"))]
        self.assertEqual(found, [], "use tests/ci/none.sh, or keep the exit code")

    def test_the_packages_get_a_time_limit_and_one_second_try(self):
        [step] = [one for one in STEPS if one["name"] == "Install the packages"]
        self.assertEqual(step["run"].count("timeout -k 10 300 "), 1)
        script = step["run"].replace("timeout -k 10 300 ", "timeout -k 1 1 ")

        def tried(*ends):
            """How often apt-get was asked to install, and whether the step was green. Each end is for one try."""
            with tempfile.TemporaryDirectory() as folder:
                programs = {"sudo": 'exec "$@"', "dpkg": "true", "dpkg-query": "true", "apt-get": f"""
                    [ "$1" = install ] || exit 0
                    echo >>{folder}/tries
                    case $(sed -n "$(wc -l <{folder}/tries)p" {folder}/ends) in fine) ;; red) exit 100 ;; *) sleep 60 ;; esac"""}
                for name, text in programs.items():
                    file = Path(folder, name)
                    file.write_text(f"#!/bin/bash\n{text}\n", encoding="utf-8")
                    file.chmod(0o755)
                Path(folder, "ends").write_text("".join(f"{end}\n" for end in ends), encoding="utf-8")
                done = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script], stdin=subprocess.DEVNULL,
                                      stdout=subprocess.DEVNULL, env={"PATH": f"{folder}:/usr/bin:/bin"}, timeout=30)
                return len(Path(folder, "tries").read_text(encoding="utf-8")), done.returncode == 0
        self.assertEqual(tried("fine"), (1, True))
        self.assertEqual(tried("hangs", "fine"), (2, True))
        self.assertEqual(tried("red", "fine"), (2, True))
        self.assertEqual(tried("red", "red", "fine"), (2, False))
        self.assertEqual(tried("hangs", "hangs", "fine"), (2, False))

    def test_ci_keeps_source_lines_in_smaller_test_binaries(self):
        self.assertEqual(ENV.get("CARGO_PROFILE_TEST_DEBUG"), "line-tables-only")

    def test_the_shared_probe_is_built_once_before_the_tests(self):
        [step] = [one for one in STEPS if one["name"] == "Build everything once"]
        self.assertIn(
            "rustc --edition=2024 -C target-feature=+crt-static tests/helpers/probe.rs -o target/ci-probe",
            step["run"],
        )
        self.assertIn('echo "SANDYARD_TEST_PROBE=$PWD/target/ci-probe" >>"$GITHUB_ENV"', step["run"])
        helper = (parts.ROOT / "tests/helpers/mod.rs").read_text(encoding="utf-8")
        self.assertIn('std::env::var_os("SANDYARD_TEST_PROBE")', helper)
        for part, its in parts.plan(STEPS).items():
            names = [one["name"] for one in its]
            later = [one for one in its if parts.TESTS.search(one.get("run", ""))]
            self.assertTrue(later, part)
            self.assertLess(names.index("Build everything once"), names.index(later[0]["name"]), part)

    def test_a_step_without_its_log_is_red(self):
        def red(run):
            # Silent, because who runs this file may look for SKIPPED in its output.
            with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stdout(io.StringIO()):
                return parts.run_steps({}, [{"name": "it", "run": f"exec >/dev/null 2>&1; log={folder}/log\n{run}"}], Path(folder))
        line = parts.SKIPPED.strip().replace("target/log", '"$log"')
        self.assertEqual(red(f"echo fine >\"$log\"\n{line}"), [])
        self.assertEqual(red(f"echo SKIPPED >\"$log\"\n{line}"), ["it"])
        self.assertEqual(red(line), ["it"])


if __name__ == "__main__":
    unittest.main()
