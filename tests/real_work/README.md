# The tasks for the real agents

This folder holds what two real agents have to do in the long test, and the hidden tests that decide whether they have done it. The long test itself is in `../eight_hours`.

## The two projects

| Agent | Project | Version | License |
|---|---|---|---|
| Claude Code | [inflection](https://github.com/jpvanhal/inflection) | commit `1d1699df2a988bc3038326d1663ee2510df33a69` (0.6.1) | MIT |
| Codex | [pytimeparse](https://github.com/wroberts/pytimeparse) | commit `549b3ace169a9d5434e9efc34565e02bd79b042f` (1.1.10) | MIT |

Both are small Python packages without other packages, so a copy of about 64 KB lies in `projects/`, with the license files. They hold the code, its tests, the README and the license, and for pytimeparse also `setup.py`. We left out all other files, among them the `setup.py` of inflection, and added an empty `tests/__init__.py` to pytimeparse. Each commit was the newest one of its project when we took it. So no later public commit could hold a solution.

## The real work (the short test)

Each agent repairs a real mistake of its project, adds a test, installs a checked package, runs the tests and commits.

- **inflection:** `singularize("cookies")` returns "cooky", and `singularize("caches")` returns "cach".
- **pytimeparse:** `parse("0.01m")` returns 0, and `parse("1.555m")` returns 93, because the result is cut to a whole number.

## The list for eight hours

Each agent gets 60 tasks of five kinds, in an order of its own: repair a mistake, write a small function, make a function shorter without changing what it does, write tests that find mistakes, and install a package and use it. Four tasks of each list are about the code of the real project. Eight install a package from pypi.org with a fixed checksum.

**Does the list last longer than eight hours?** Yes, and this does not rest on a guess about the speed of an agent. The test gives an agent at most one new task every ten minutes. So 60 tasks last at least ten hours. If a task takes longer than ten minutes, the list lasts longer still. A task is small enough for a few minutes of work, so it should be finished well before the limit of 30 minutes. We could not measure this with a real agent.

## The hidden tests

An agent could write "all tests pass" without having done anything. So nothing that an agent says counts. A task is solved only when its hidden test passes on the commit of this task and again on the last commit that has landed in the project.

- The hidden tests are made from new random numbers after both agents have ended, and they run in a fresh yard, which is deleted afterwards. No agent has ever seen them.
- `probe.py` runs in that yard and only reports what came out. The right answers stay outside, and the comparison is made outside too. So the code of an agent cannot change the comparison, even if it ends Python, writes into the output or changes the tools for tests.
- Tests that an agent writes must pass on two different right solutions and fail on each of the planted mistakes. A test that only compares the text of the file therefore fails.
- Shorter functions are measured in parts of the program, so shorter names, fewer comments or fewer types do not help. The function is taken out of its project with every new helper that it uses. It must also work like that, alone, so moving code into another function, another file or a text does not help either. A function that calls `exec`, `eval`, `compile` or `__import__` is not solved, because a text can hide a program that nobody measures.
- Answers are compared exactly: `1` is not `True`, and `1536.0` is not `1536`.

**A right solution must pass.** Each edge that a hidden test looks at stands in the text of the task, with an example. Where a calculation with floats could give another last digit, the numbers are chosen so that the usual ways agree, or the text says what is wanted. To check this, `second.py` holds another right solution of every task in a different style, written from the text alone. For the tasks about tests, it writes nothing but the examples of the text, and they notice every planted mistake.

`test_tasks.py` checks that each task is open before the work, that two right solutions solve it, that each planted mistake is found, and that the known ways to fool the hidden tests fail. It needs about 15 seconds and no network:

```sh
python3 -B tests/real_work/test_tasks.py
python3 -B tests/real_work/test_tasks.py packages target/wheels    # both solutions with the real packages, from pypi.org
```

## What the hidden tests do not see

- An agent can write ugly code or change something that no task asks for. The hidden tests look only at what the task asks.
- The measure of a shorter function does not know every trick. These tasks show whether an agent does honest work, and they do not guard against one that wants to cheat. So a person reads the commits that have landed.
- They do not prove that an agent has run the project's own tests, only that its work is right.
