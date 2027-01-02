import contextlib
import io
import json
import os
import re
import signal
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

    def test_the_tests_of_update_run_behind_the_test_files_in_one_part(self):
        [whole] = [step["run"] for step in STEPS if step["name"] == parts.YARDS]
        all_files = "".join(parts.COMMAND.findall(whole))
        self.assertNotIn(" --test update ", f"{all_files} ")
        # Those that run alone are tests of the file, and a missing one would be red in ci.yml too.
        alone = re.search(r"^alone=\(\n(.*?)\n\)$", whole, re.M | re.S)[1].split()
        update = (parts.ROOT / "tests/update.rs").read_text(encoding="utf-8")
        tests = re.findall(r"^#\[test\]\n(?:#\[.*\n)*fn (\w+)\(", update, re.M)
        self.assertEqual(len(alone), 5)
        self.assertLessEqual(set(alone), set(tests))
        has = [part for part, its in parts.plan(STEPS).items() if any("--test update " in s.get("run", "") for s in its)]
        self.assertEqual(has, [parts.TAIL])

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
            self.assertIn(len(changed), (1, 2), part)
            for line in changed:
                self.assertRegex(line, parts.COMMAND)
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
        self.assertEqual(set(flow[True]), {"pull_request", "push", "workflow_dispatch"})
        self.assertEqual((flow[True]["pull_request"], flow[True]["push"]), ({"branches": ["main"]}, {"branches": ["main"]}))
        choice = flow[True]["workflow_dispatch"]["inputs"]["system"]
        self.assertEqual((choice["type"], choice["options"], choice["default"]),
                         ("choice", ["ubuntu-24.04", "ubuntu-26.04"], "ubuntu-24.04"))
        self.assertEqual(whole[True], {"workflow_dispatch": None})

    def test_no_workflow_gives_the_code_of_a_stranger_a_right(self):
        for file in sorted((parts.ROOT / ".github/workflows").iterdir()):
            text = file.read_text(encoding="utf-8")
            flow = yaml.safe_load(text)
            self.assertLessEqual(set(flow[True]), {"pull_request", "push", "workflow_dispatch"}, file.name)
            self.assertEqual(flow["permissions"], {"contents": "read"}, file.name)
            # Nobody has put a secret there yet, and none may come without a look at this. The words of a stranger,
            # like a title or the name of a branch, must not become part of a command either.
            self.assertNotRegex(text, r"\bsecrets\b\s*[.\[:]", file.name)
            for name, job in flow["jobs"].items():
                self.assertNotIn("secrets", job, name)
                if "permissions" in job:
                    self.assertEqual((file.name, name), ("parts.yml", "before"))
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
        self.assertEqual(lines[1], f"=== system {ident} {version}")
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
                found += [(file.name, step.get("name"), line) for step in job["steps"] if step.get("if") != "failure()"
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

    def test_the_python_runner_runs_every_test_and_refuses_failures_and_skips(self):
        [step] = [one for one in STEPS if one["name"] == "Test the release script"]
        for expected in (
            "tests/ci/run_python_tests.py",
            "tests/release/test_release.py",
            "tests/release/test_evidence.py",
            "tests/release/test_first_try.py",
            "tests/release/test_measure.py",
            "tests/ci/test_parts.py",
        ):
            self.assertIn(expected, step["run"])
        runner = parts.ROOT / "tests/ci/run_python_tests.py"
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            good = base / "test_good.py"
            good.write_text(
                "import unittest\n"
                "class A(unittest.TestCase):\n"
                "    def test_one(self): self.assertEqual(1 + 1, 2)\n"
                "    def test_two(self): print('noisy stdout')\n"
                "class B(unittest.TestCase):\n"
                "    def test_three(self): self.assertTrue(True)\n",
                encoding="utf-8",
            )
            bad = base / "test_bad.py"
            bad.write_text(
                "import unittest\n"
                "class C(unittest.TestCase):\n"
                "    def test_ok(self): pass\n"
                "    def test_fail(self): self.fail('boom')\n",
                encoding="utf-8",
            )
            skipped = base / "test_skip.py"
            skipped.write_text(
                "import unittest\n"
                "class D(unittest.TestCase):\n"
                "    def test_skip(self): self.skipTest('nope')\n",
                encoding="utf-8",
            )
            ran = subprocess.run(
                [sys.executable, "-B", str(runner), "--workers", "2", str(good)],
                capture_output=True, text=True,
            )
            self.assertEqual(ran.returncode, 0, ran.stderr)
            self.assertIn("Ran 3 of 3 Python tests", ran.stdout)
            ran_bad = subprocess.run(
                [sys.executable, "-B", str(runner), "--workers", "2", str(good), str(bad)],
                capture_output=True, text=True,
            )
            self.assertNotEqual(ran_bad.returncode, 0)
            # Even with a failing test, all other tests still ran.
            self.assertIn("Ran 4 of 5 Python tests", ran_bad.stdout)
            ran_skip = subprocess.run(
                [sys.executable, "-B", str(runner), "--workers", "2", str(skipped)],
                capture_output=True, text=True,
            )
            self.assertNotEqual(ran_skip.returncode, 0)
            self.assertIn("Ran 0 of 1 Python tests", ran_skip.stdout)

    def test_the_model_trial_build_reuses_target_and_restores_normal_binaries(self):
        [whole] = [step["run"] for step in STEPS if step["name"] == parts.YARDS]
        self.assertNotIn("--target-dir target/trial", whole)
        self.assertIn("cargo test --locked --features model-trial --no-run --lib --test model_run --test model_attack", whole)
        self.assertIn("mv -f target/normal-bins/sandyard target/debug/sandyard", whole)
        self.assertIn("mv -f target/normal-bins/sandyard-wall target/debug/sandyard-wall", whole)
        self.assertIn("cmp target/debug/sandyard-wall /usr/lib/sandyard/sandyard-wall", whole)
        has = [part for part, its in parts.plan(STEPS).items() if any("--features model-trial" in s.get("run", "") for s in its)]
        self.assertEqual(has, [parts.TAIL])

    def test_the_model_trial_tests_run_beside_the_installed_wall_helper(self):
        """The trial build makes a helper of its own, and a start refuses one that is not the installed one."""
        [whole] = [step["run"] for step in STEPS if step["name"] == parts.YARDS]
        begin = whole.index("(\n", whole.index("# Build the model-trial test targets"))
        block = whole[begin:whole.index("\n)\n", begin) + 3]
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        debug = root / "target/debug"
        debug.mkdir(parents=True)
        (root / "tests").symlink_to(parts.ROOT / "tests")
        # Each of these programs says what it is. The trial build puts others there, as links to its own files.
        says = "#!/bin/sh\necho '{}'\n"
        for name in ("sandyard", "sandyard-wall"):
            (debug / name).write_text(says.format(f"normal {name}"), encoding="utf-8")
            (root / f"trial-{name}").write_text(says.format(f"trial {name}, trial build)"), encoding="utf-8")
        found = []
        for name, kind in (("model_run", "test"), ("model_attack", "test"), ("sandyard", "lib")):
            (root / name).write_text(f"#!/bin/sh\necho {kind} {name}: $(target/debug/sandyard) and $(target/debug/sandyard-wall)\n"
                                     "echo 1 passed\n", encoding="utf-8")
            found.append(json.dumps({"reason": "compiler-artifact", "target": {"name": name, "kind": [kind]},
                                     "executable": str(root / name)}))
        (root / "meta").write_text("\n".join(found) + "\n", encoding="utf-8")
        for file in (*debug.iterdir(), *root.glob("trial-*"), *(root / name for name in ("model_run", "model_attack", "sandyard"))):
            file.chmod(0o755)
        fake = ('cargo() { for name in sandyard sandyard-wall; do ln -f "trial-$name" "target/debug/$name"; done; cat meta; }\n')
        done = subprocess.run(["/bin/bash", "-c", "set -euo pipefail\n" + fake + block], cwd=root, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        for said in ("test model_run", "test model_attack", "lib sandyard"):
            self.assertIn(f"{said}: trial sandyard, trial build) and normal sandyard-wall\n", done.stdout)
        for name in ("sandyard", "sandyard-wall"):
            self.assertEqual((debug / name).read_text(encoding="utf-8"), says.format(f"normal {name}"))
            # What cargo has built stays as it was.
            self.assertIn("trial build", (root / f"trial-{name}").read_text(encoding="utf-8"))

    def test_the_cargo_runner_covers_every_target_and_refuses_unknown_names(self):
        import run_cargo_tests
        [step] = [one for one in STEPS if one["name"] == "Run tests"]
        self.assertIn("tests/ci/run_cargo_tests.py --exclude install terminal model_attack --alone service", step["run"])
        # A trial may run a part; the workflow runs everything.
        self.assertNotIn("--only", step["run"])
        sample = ["install", "terminal", "model_attack", "heavy", "service", "push_guard", "alpha", "beta", "gamma"]
        solo, parallel, covered = run_cargo_tests.build_plan(
            sample, ["install", "terminal", "model_attack"], ["heavy", "service"], threads=2
        )
        self.assertEqual(set(covered), {"heavy", "service", "push_guard", "alpha", "beta", "gamma"})
        self.assertEqual(len(covered), 6)
        self.assertEqual([label for label, _ in solo], ["lib", "bins-benches-examples", "heavy", "service"])
        # Known slow target starts first in its own task, fast targets are batched.
        self.assertEqual(parallel[0][0], "push_guard")
        self.assertEqual(parallel[1][0], "alpha,beta,gamma")
        with self.assertRaisesRegex(SystemExit, "excluded test target not found"):
            run_cargo_tests.build_plan(sample, ["missing"], ["heavy"])
        with self.assertRaisesRegex(SystemExit, "alone test target not found"):
            run_cargo_tests.build_plan(sample, ["install"], ["missing"])
        seen = []

        def fake_run(label, cmd, *_args, **_kwargs):
            seen.append(label)
            code = 101 if label == "push_guard" else 0
            return run_cargo_tests.Ran(label, code, 0.01, f"out {label}\n", [], [])

        with tempfile.TemporaryDirectory() as tmp:
            # "heavy" says in its source that it runs alone, and the workflow does not name it. The control:
            # the same line further down, or in other words, does not count.
            sources = {
                "heavy": f"//! Uses every processor.\n{run_cargo_tests.ALONE_MARK}\n\nfn main() {{}}\n",
                "alpha": "//! The complete checks may run this file alone.\n",
                "beta": "\n" * run_cargo_tests.MARK_LINES + run_cargo_tests.ALONE_MARK + "\n",
            }
            targets = []
            for name in sample:
                path = Path(tmp, f"{name}.rs")
                path.write_text(sources.get(name, "fn main() {}\n"), encoding="utf-8")
                targets.append((name, str(path)))
            self.assertEqual(run_cargo_tests.marked_alone(targets), ["heavy"])
            out = io.StringIO()
            with mock.patch.object(run_cargo_tests, "metadata_tests", return_value=targets), \
                    mock.patch.object(run_cargo_tests, "run_one", side_effect=fake_run), \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                code = run_cargo_tests.main(["--exclude", "install", "terminal", "model_attack", "--alone", "service", "--workers", "2"])
        self.assertEqual(code, 1)
        self.assertEqual(set(seen), {"push_guard", "alpha,beta,gamma", "lib", "bins-benches-examples", "service", "heavy"})



def bounded(cmd, seconds, **kwargs):
    """Runs cmd in a session of its own. After `seconds` the whole session is ended, and the result says so."""
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                            start_new_session=True, **kwargs)
    try:
        out, _ = proc.communicate(timeout=seconds)
        return proc.returncode, out, False
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid, signal.SIGKILL)
        out, _ = proc.communicate()
        return proc.returncode, out, True


def gone(pid_file):
    """Every process named in pid_file has ended. The control: the file names at least one. One that is
    still there is ended here, as the test has started it."""
    pids = [int(word) for word in Path(pid_file).read_text(encoding="utf-8").split()]
    left = []
    for pid in pids:
        try:
            os.kill(pid, signal.SIGKILL)
            left.append(pid)
        except ProcessLookupError:
            pass
    return bool(pids) and not left


# A stand-in for libtest: four tests in the order of their names, as libtest starts them.
FAKE_TEST_PROGRAM = """#!/usr/bin/env python3
import json, os, resource, signal, subprocess, sys, time
kind = os.path.basename(sys.argv[0])
kind = json.loads(os.environ.get("FAKE_KINDS", "{}")).get(kind.rsplit("-", 1)[0], kind)
tests = ["a_first", "b_second", "c_third", "d_fourth"]
if "--list" in sys.argv:
    for test in tests:
        print(f"{test}: test")
    print()
    print(f"{len(tests)} tests, 0 benchmarks")
    sys.exit(0)
print(f"\\nrunning {len(tests)} tests", flush=True)
if kind == "noisy":
    sys.stdout.write("o" * (1 << 20))
    sys.stderr.write("e" * (1 << 20))
    print(flush=True)
if kind in ("hangs", "crashes"):
    print("test a_first ... ok", flush=True)
    if kind == "hangs":
        child = subprocess.Popen(["/bin/sleep", "3600"])
        with open(os.environ["FAKE_PIDS"], "a") as pids:
            pids.write(f"{os.getpid()} {child.pid}\\n")
        time.sleep(3600)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.kill(os.getpid(), signal.SIGABRT)
for test in tests:
    print(f"test {test} ... ok")
print(f"\\ntest result: ok. {len(tests)} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s", flush=True)
"""

# A stand-in for cargo: metadata names the targets of FAKE_TARGETS, and test runs their programs one after the other.
FAKE_CARGO = """#!/usr/bin/env python3
import json, os, subprocess, sys
root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
names = os.environ["FAKE_TARGETS"].split()
args = sys.argv[1:]
if args[0] == "metadata":
    targets = [{"name": n, "kind": ["test"], "src_path": os.path.join(root, "tests", n + ".rs")} for n in names]
    print(json.dumps({"packages": [{"targets": targets}]}))
    sys.exit(0)
if os.environ.get("FAKE_BUILD_HANGS"):
    # A build that never ends, before the first program.
    child = subprocess.Popen(["/bin/sleep", "3600"])
    with open(os.environ["FAKE_PIDS"], "a") as pids:
        pids.write(f"{os.getpid()} {child.pid}\\n")
    child.wait()
split = args.index("--")
ours, theirs = args[1:split], args[split + 1:]
programs = [ours[i + 1] for i, word in enumerate(ours) if word == "--test"]
programs += [word[2:] for word in ours if word in ("--lib", "--bins")]
# Lines of a real log by target, in place of the plain ones. The program is where the line says.
real = json.loads(os.environ.get("FAKE_LINES", "{}"))
failed = False
for name in programs:
    program = os.path.join(root, "programs", name)
    if name in real:
        line = real[name]
        program = os.path.join(root, line[line.rindex("(") + 1 : line.rindex(")")])
        sys.stderr.write(line + "\\n")
    else:
        sys.stderr.write(f"     Running tests/{name}.rs ({program})\\n")
    sys.stderr.flush()
    if subprocess.call([program, *theirs]) != 0:
        sys.stderr.write(f"error: test failed, to rerun pass `--test {name}`\\n")
        failed = True
sys.exit(101 if failed else 0)
"""


class RunnersEnd(unittest.TestCase):
    """A test that writes a lot, hangs or crashes stops neither runner. The log names the program and the
    tests that had begun, and nothing of it is left running."""

    RUNNERS = Path(__file__).resolve().parent

    def python_files(self, tmp, **bodies):
        files = []
        for name, body in bodies.items():
            path = Path(tmp, f"test_{name}.py")
            path.write_text("import os, signal, sys, time, unittest\n\n\nclass A(unittest.TestCase):\n" + body, encoding="utf-8")
            files.append(str(path))
        return files

    def test_the_python_runner_reads_a_test_that_writes_a_lot(self):
        with tempfile.TemporaryDirectory() as tmp:
            files = self.python_files(tmp, noisy=(
                "    def test_noisy(self):\n"
                "        sys.stderr.write('e' * (1 << 20))\n"
                "        sys.stdout.write('o' * (1 << 20))\n"
                "    def test_quiet(self):\n"
                "        pass\n"
            ))
            code, out, late = bounded([sys.executable, "-B", str(self.RUNNERS / "run_python_tests.py"), "--workers", "1", *files], 60)
        self.assertFalse(late, out[-2000:])
        self.assertEqual(code, 0, out[-2000:])
        self.assertIn("Ran 2 of 2 Python tests", out)

    def test_the_python_runner_ends_a_test_that_hangs_at_its_limit_and_names_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            # In a folder of its own, which goes only after every process that it names.
            pids = Path(self.enterContext(tempfile.TemporaryDirectory()), "pids")
            pids.write_text("", encoding="utf-8")
            self.addCleanup(gone, pids)
            files = self.python_files(tmp, hangs=(
                "    def test_a_hangs(self):\n"
                f"        open({str(pids)!r}, 'a').write(f'{{os.getpid()}}\\n')\n"
                "        time.sleep(3600)\n"
                "    def test_b_after(self):\n"
                "        pass\n"
            ))
            runner = str(self.RUNNERS / "run_python_tests.py")
            code, out, late = bounded([sys.executable, "-B", runner, "--workers", "1", "--limit", "2", *files], 60)
            self.assertFalse(late, out[-2000:])
            self.assertEqual(code, 1, out[-2000:])
            self.assertRegex(out, r"TIME LIMIT: \S*test_hangs\.py A\.test_a_hangs ran longer than 2 s")
            self.assertIn("Ran 1 of 2 Python tests", out)
            self.assertTrue(gone(pids), pids.read_text(encoding="utf-8"))

    def test_the_python_runner_names_a_test_that_crashes_and_runs_the_others(self):
        with tempfile.TemporaryDirectory() as tmp:
            files = self.python_files(tmp, crashes=(
                "    def test_a_crashes(self):\n"
                "        os.kill(os.getpid(), signal.SIGKILL)\n"
                "    def test_b_after(self):\n"
                "        pass\n"
                "    def test_c_after(self):\n"
                "        pass\n"
            ))
            runner = str(self.RUNNERS / "run_python_tests.py")
            code, out, late = bounded([sys.executable, "-B", runner, "--workers", "1", *files], 60)
        self.assertFalse(late, out[-2000:])
        self.assertEqual(code, 1, out[-2000:])
        self.assertRegex(out, r"ENDED WITHOUT A RESULT: \S*test_crashes\.py A\.test_a_crashes \(signal 9, ")
        self.assertIn("Ran 2 of 3 Python tests", out)

    def test_the_cargo_runner_reads_ends_and_names_each_program(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for folder in ("bin", "programs", "tests", "logs"):
                (root / folder).mkdir()
            names = ["plain", "noisy", "hangs", "crashes", "later"]
            for name in [*names, "lib", "bins"]:
                program = root / "programs" / name
                program.write_text(FAKE_TEST_PROGRAM, encoding="utf-8")
                program.chmod(0o755)
                (root / "tests" / f"{name}.rs").write_text("fn main() {}\n", encoding="utf-8")
            cargo = root / "bin" / "cargo"
            cargo.write_text(FAKE_CARGO, encoding="utf-8")
            cargo.chmod(0o755)
            # In a folder of its own, which goes only after every process that it names.
            pids = Path(self.enterContext(tempfile.TemporaryDirectory()), "pids")
            pids.write_text("", encoding="utf-8")
            self.addCleanup(gone, pids)
            env = dict(os.environ, PATH=f"{root / 'bin'}:{os.environ['PATH']}", FAKE_TARGETS=" ".join(names), FAKE_PIDS=str(pids))
            runner = str(self.RUNNERS / "run_cargo_tests.py")
            words = [sys.executable, "-B", runner, "--workers", "2", "--limit", "3", "--log-dir", str(root / "logs")]
            code, out, late = bounded(words, 90, cwd=root, env=env)
            self.assertFalse(late, out[-3000:])
            self.assertEqual(code, 1, out[-3000:])
            # With two tests at a time, a_first has ended, b_second and c_third had begun, and d_fourth waited.
            for kind, said in (("hangs", "TIME LIMIT"), ("crashes", "ENDED WITHOUT A RESULT")):
                [line] = [line for line in out.splitlines() if line.startswith(f"{said}: ")]
                self.assertIn(str(root / "programs" / kind), line)
                self.assertTrue(line.endswith("Tests that had begun and not ended: b_second, c_third."), line)
            self.assertIn("o" * (1 << 20), out)
            # The programs that did not stop, also the one after the program that hung, have run to their end.
            self.assertEqual(out.count("test result: ok. 4 passed"), 5, out[-3000:])
            self.assertTrue(gone(pids), pids.read_text(encoding="utf-8"))
    def fake_cargo(self, names, **extra):
        """A folder with a stand-in for cargo and test programs of `names`, lib and bins, and the words and
        the settings that start the runner there."""
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for folder in ("bin", "programs", "tests", "logs"):
            (root / folder).mkdir()
        lines = json.loads(extra.get("FAKE_LINES", "{}"))
        for name in [*names, "lib", "bins"]:
            line = lines.get(name)
            place = line[line.rindex("(") + 1 : line.rindex(")")] if line else f"programs/{name}"
            program = root / place
            program.parent.mkdir(parents=True, exist_ok=True)
            program.write_text(FAKE_TEST_PROGRAM, encoding="utf-8")
            program.chmod(0o755)
            (root / "tests" / f"{name}.rs").write_text("fn main() {}\n", encoding="utf-8")
        cargo = root / "bin" / "cargo"
        cargo.write_text(FAKE_CARGO, encoding="utf-8")
        cargo.chmod(0o755)
        pids = Path(self.enterContext(tempfile.TemporaryDirectory()), "pids")
        pids.write_text("", encoding="utf-8")
        self.addCleanup(gone, pids)
        env = dict(os.environ, PATH=f"{root / 'bin'}:{os.environ['PATH']}", FAKE_TARGETS=" ".join(names),
                   FAKE_PIDS=str(pids), **extra)
        words = [sys.executable, "-B", str(self.RUNNERS / "run_cargo_tests.py"), "--workers", "2",
                 "--log-dir", str(root / "logs")]
        return root, env, words, pids

    def test_the_cargo_runner_reads_the_coloured_lines_of_cargo(self):
        # Copied unchanged from the log of "Run tests" on Ubuntu 24.04, where CARGO_TERM_COLOR is always.
        lines = {
            "setup": "\x1b[1m\x1b[92m     Running\x1b[0m tests/setup.rs (target/debug/build/sandyard/4f5e15c84b59f9c5/out/setup-4f5e15c84b59f9c5)",
            "install": "\x1b[1m\x1b[92m     Running\x1b[0m tests/install.rs (target/debug/build/sandyard/54e5cc37bfbf4772/out/install-54e5cc37bfbf4772)",
            "docs": "\x1b[1m\x1b[92m     Running\x1b[0m tests/docs.rs (target/debug/build/sandyard/8797ea3598085f74/out/docs-8797ea3598085f74)",
            "lib": "\x1b[1m\x1b[92m     Running\x1b[0m unittests src/lib.rs (target/debug/build/sandyard/089e7f4ad0faa506/out/sandyard-089e7f4ad0faa506)",
        }
        kinds = {"setup": "crashes", "install": "hangs"}
        root, env, words, pids = self.fake_cargo(["setup", "install", "docs"], FAKE_LINES=json.dumps(lines),
                                                 FAKE_KINDS=json.dumps(kinds))
        code, out, late = bounded([*words, "--limit", "3", "--build-limit", "60"], 90, cwd=root, env=env)
        self.assertFalse(late, out[-3000:])
        self.assertEqual(code, 1, out[-3000:])
        for kind, said, program in (("hangs", "TIME LIMIT", "install-54e5cc37bfbf4772"),
                                    ("crashes", "ENDED WITHOUT A RESULT", "setup-4f5e15c84b59f9c5")):
            [line] = [line for line in out.splitlines() if line.startswith(f"{said}: ")]
            self.assertIn(f"target/debug/build/sandyard/", line)
            self.assertIn(program, line)
            self.assertTrue(line.endswith("Tests that had begun and not ended: b_second, c_third."), line)
        self.assertNotIn("No test program had begun", out)
        # docs, lib and bins passed; setup ran in a new task after install had hung.
        self.assertEqual(out.count("test result: ok. 4 passed"), 3, out[-3000:])
        self.assertIn("run again in a new task: setup", out)
        self.assertTrue(gone(pids), pids.read_text(encoding="utf-8"))

    def test_the_cargo_runner_ends_when_the_build_hangs_and_names_what_did_not_run(self):
        names = ["alpha", "beta", "gamma", "push_guard"]
        root, env, words, pids = self.fake_cargo(names, FAKE_BUILD_HANGS="1")
        code, out, late = bounded([*words, "--limit", "60", "--build-limit", "1"], 60, cwd=root, env=env)
        self.assertFalse(late, out[-3000:])
        self.assertEqual(code, 1, out[-3000:])
        # Each task once: push_guard alone, the three others together, lib and bins.
        self.assertEqual(out.count("was built for longer than 1 s"), 4, out[-3000:])
        did_not_run = [line for line in out.splitlines() if line.startswith("DID NOT RUN: ")]
        self.assertEqual(sorted(did_not_run), sorted([
            "DID NOT RUN: alpha, beta, gamma", "DID NOT RUN: push_guard",
            "DID NOT RUN: lib", "DID NOT RUN: bins-benches-examples"]), out[-3000:])
        self.assertTrue(gone(pids), pids.read_text(encoding="utf-8"))

    def test_the_cargo_runner_runs_again_only_fewer_targets(self):
        import run_cargo_tests
        cmd = run_cargo_tests.group_cmd(["alpha", "beta", "gamma"], 2)
        for started, again in (([], []), (["alpha"], ["beta", "gamma"]), (["other"], []),
                               (["alpha", "beta", "gamma"], [])):
            programs = [f"target/debug/deps/{name}-0123456789abcdef" for name in started]
            self.assertEqual(run_cargo_tests.not_begun(cmd, programs), again, started)


class UpdateCount(unittest.TestCase):
    """A red count after the tests of tests/update.rs is noted. The step goes on, so that it hides none of the
    tests behind it, and it ends red."""

    def test_a_red_count_hides_no_test_behind_it_and_ends_the_step_red(self):
        [run] = [step["run"] for step in STEPS if step["name"] == parts.YARDS]
        begin, behind = run.index("# Each test of tests/update.rs has"), run.index("# Build the model-trial test targets")
        # In the place of the tests behind the count stands one line. Then the end of the step follows.
        last = run.index("\n", run.index("rehearse.py", behind)) + 1
        block = run[begin:behind] + "echo went on\n" + run[last:run.index(parts.TAIL_ENDS, last)]
        names = re.findall(r"^  (\w+)$", run[run.index("alone=("):run.index("others=()")], re.M)
        self.assertEqual(len(names), 5)
        alone = "".join(f"    {name}\n" for name in names)
        good, red = "test result: ok. {} passed; 0 failed; {} ignored;", "test result: FAILED. {} passed; 1 failed; {} ignored;"
        for what, first, second, there, right in (
                ("green", alone + good.format(5, 0), good.format(8, 1), 14, True),
                ("one red beside others", alone + good.format(5, 0), red.format(7, 1), 14, False),
                ("one red alone", alone.replace(names[2], "another") + red.format(4, 0), good.format(8, 1), 14, False),
                ("one is lost", alone + good.format(5, 0), good.format(8, 1), 15, False),
                ("nothing said", "", "", 14, False)):
            with self.subTest(what):
                root = Path(self.enterContext(tempfile.TemporaryDirectory()))
                (root / "target").mkdir()
                (root / "tests").symlink_to(parts.ROOT / "tests")
                (root / "first").write_text(first + "\n", encoding="utf-8")
                (root / "second").write_text(second + "\n", encoding="utf-8")
                (root / "list").write_text("a: test\n" * there, encoding="utf-8")
                # As in the test machine: a red `cargo test` is noted there and does not end the step.
                fake = 'cargo() { case " $* " in *" --list "*) cat list ;; *" --skip "*) cat second ;; *) cat first ;; esac; }\n'
                code, out, late = bounded(["/bin/bash", "-c", "set -euo pipefail\n" + fake + block], 30, cwd=root)
                self.assertFalse(late, out)
                self.assertIn("went on\n", out)
                self.assertEqual(code == 0, right, out)
                self.assertEqual("RED: " not in out, right, out)
                self.assertNotIn("syntax error", out)


PRESETS = "The tests of the presets"


class PresetsEnd(unittest.TestCase):
    """The step of the presets runs the three files side by side. One that hangs or fails is named with its
    output and makes the step red, and the others still run to their end."""

    def test_a_preset_that_hangs_or_fails_is_named_and_the_others_run(self):
        [run] = [step["run"] for step in STEPS if step["name"] == PRESETS]
        begin = run.index("# Each preset has its own program")
        end = run.index('test "$failed" = 0\n') + len('test "$failed" = 0\n')
        block = run[begin:end]
        # The limits of the step, short for the test. Without them the preset that hangs ends the test below.
        short = block.replace("limit=1200\n", "limit=2\n").replace("--kill-after=30", "--kill-after=2")
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root / "bin").mkdir()
        (root / "target").mkdir()
        pids = Path(self.enterContext(tempfile.TemporaryDirectory()), "pids")
        pids.write_text("", encoding="utf-8")
        self.addCleanup(gone, pids)
        cargo = root / "bin" / "cargo"
        cargo.write_text(
            "#!/bin/bash\n"
            'preset="$3"\n'
            'echo "running tests of $preset"\n'
            'case "$preset" in\n'
            '  claude) echo "test claude_works ... ok"; exit 0 ;;\n'
            '  codex) /bin/sleep 3600 & echo "$$ $!" >> "$FAKE_PIDS"; wait ;;\n'
            '  grok) echo "offline grok ok"; echo "test grok_fails ... FAILED"; exit 101 ;;\n'
            "esac\n",
            encoding="utf-8",
        )
        cargo.chmod(0o755)
        env = dict(os.environ, PATH=f"{root / 'bin'}:{os.environ['PATH']}", FAKE_PIDS=str(pids))
        code, out, late = bounded(["/bin/bash", "-c", "set -euo pipefail\n" + short], 60, cwd=root, env=env)
        self.assertFalse(late, out[-3000:])
        self.assertNotEqual(code, 0, out)
        for preset in ("claude", "codex", "grok"):
            self.assertIn(f"running tests of {preset}", out)
        self.assertIn("test claude_works ... ok", out)
        self.assertIn("offline grok ok", out)
        self.assertRegex(out, r"TIME LIMIT: tests/codex\.rs ran longer than 2 s")
        self.assertRegex(out, r"=== tests/grok\.rs ended with exit code 101")
        self.assertRegex(out, r"=== tests/claude\.rs ended with exit code 0")
        self.assertIn("offline grok ok", (root / "target/log").read_text(encoding="utf-8"))
        self.assertTrue(gone(pids), pids.read_text(encoding="utf-8"))
        self.assertNotEqual(short, block)


if __name__ == "__main__":
    unittest.main()
