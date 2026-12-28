#!/usr/bin/env python3
"""Breaks each security check in turn, and fails if the tests do not notice.

tests/checks.toml has the checks. This copies the crate to target/broken, puts each broken check in
beside the right one, and builds that once. An environment variable then picks the one that is
broken, so each costs only the time of its tests.

  scripts/break-checks.py               all of them
  scripts/break-checks.py NAME...       only these
  scripts/break-checks.py --applies     only see that each is still in the code. This builds nothing
  scripts/break-checks.py --find NAME...  run every test with these broken, and say which notice
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tomllib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
COPY = ROOT / "target" / "broken"
FEATURES = "rust-crypto,rcgen,cbc"
VARIABLE = "DTLS_RS_BROKEN_CHECK"
# A test that hangs with a broken check has not noticed it.
TIMEOUT_SECONDS = 120
JOBS = int(os.environ.get("CARGO_BUILD_JOBS", os.cpu_count() or 2))

SWITCH = f"""
/// Which check is broken. Only scripts/break-checks.py adds this, to a copy.
pub(crate) fn is_broken(check: &str) -> bool {{
    std::env::var("{VARIABLE}").is_ok_and(|broken| broken == check)
}}
"""


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("names", nargs="*", metavar="NAME")
    parser.add_argument("--applies", action="store_true")
    parser.add_argument("--find", action="store_true")
    args = parser.parse_args()

    checks = tomllib.loads((ROOT / "tests" / "checks.toml").read_text())["check"]
    names = [check["name"] for check in checks]
    if len(set(names)) != len(names):
        sys.exit("Two checks have the same name")
    if unknown := set(args.names) - set(names):
        sys.exit(f"No such check: {', '.join(sorted(unknown))}")

    # All go in, whichever are asked for, so that one that no longer applies always shows.
    sources = put_in(checks)
    missing_tests(checks, allow_none=args.find)
    print(f"{len(checks)} checks are where tests/checks.toml says", flush=True)
    if args.applies:
        return

    chosen = [check for check in checks if not args.names or check["name"] in args.names]
    programs = build(sources)
    if args.find:
        find(chosen, programs)
    else:
        demand(chosen, programs)


def put_in(checks):
    """The changed source files, with the right and the broken form of each check."""
    edits, errors = {}, []
    places = [(check["name"], place) for check in checks for place in check["places"]]
    for name, place in places:
        file, code, text = place["file"], place["code"], (ROOT / place["file"]).read_text()
        start = 0
        if after := place.get("after"):
            if text.count(after) != 1:
                errors.append(f"{name}: `{after}` is in {file} {text.count(after)} times")
                continue
            start = text.index(after) + len(after)
        elif text.count(code) > 1:
            errors.append(f"{name}: `{code}` is in {file} more than once")
            continue
        at = text.find(code, start)
        if at < 0:
            errors.append(f"{name}: `{code}` is no longer in {file}")
            continue
        edits.setdefault(file, []).append((at, at + len(code), name, place["broken"]))

    sources = {}
    for file, places in edits.items():
        places.sort()
        for (_, end, one, _), (start, _, other, _) in zip(places, places[1:]):
            if start < end:
                errors.append(f"{one} and {other} are in the same place")
        text = (ROOT / file).read_text()
        for start, end, name, broken in reversed(places):
            text = text[:start] + either(name, text[start:end], broken) + text[end:]
        sources[file] = text
    if errors:
        sys.exit("\n".join(errors))
    root = sources.get("src/lib.rs", (ROOT / "src/lib.rs").read_text())
    sources["src/lib.rs"] = "#![allow(warnings)]\n" + root + SWITCH
    return sources


def either(name, code, broken):
    choice = f'if crate::is_broken("{name}") {{ {broken} }} else {{ {code} }}'
    return choice if code.endswith(";") else f"({choice})"


def missing_tests(checks, allow_none):
    """Notice a test that was renamed or removed without a build."""
    text = "".join(path.read_text() for path in ROOT.glob("tests/**/*.rs"))
    text += "".join(path.read_text() for path in ROOT.glob("src/**/*.rs"))
    known = set(re.findall(r"\bfn (\w+)", text))
    errors = [
        f"{check['name']}: there is no test {test}"
        for check in checks
        for test in check["tests"]
        if test.split("::")[-1] not in known
    ]
    if not allow_none:
        errors += [f"{check['name']}: it names no test" for check in checks if not check["tests"]]
    if errors:
        sys.exit("\n".join(errors))


def build(sources):
    """Build the tests of the copy, and return the program of each target."""
    files = subprocess.check_output(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=ROOT, text=True).split("\0")
    shutil.rmtree(COPY, ignore_errors=True)
    for file in filter(None, files):
        target = COPY / file
        target.parent.mkdir(parents=True, exist_ok=True)
        if file in sources:
            target.write_text(sources[file])
        elif (ROOT / file).is_file():
            shutil.copy(ROOT / file, target)

    # The dependencies are the same, so they are only built once for both. The crate itself needs
    # another version, or cargo takes one for the other.
    for file, before in [("Cargo.toml", ""), ("Cargo.lock", 'name = "dtls-rs"\n')]:
        text = (COPY / file).read_text()
        changed = re.sub(f'^({before}version = "[^"]*)"', r'\1-broken"', text, count=1, flags=re.M)
        (COPY / file).write_text(changed)
    env = os.environ | {"CARGO_TARGET_DIR": str(ROOT / "target")}
    command = ["cargo", "test", "--no-run", "--locked", "--no-default-features"]
    command += ["--features", FEATURES, "--message-format", "json-render-diagnostics"]
    built = subprocess.run(command, cwd=COPY, env=env, stdout=subprocess.PIPE, text=True)
    if built.returncode != 0:
        sys.exit("The broken checks do not compile")
    programs = {}
    for line in built.stdout.splitlines():
        message = json.loads(line)
        if message["reason"] == "compiler-artifact" and message["executable"]:
            is_lib = "lib" in message["target"]["kind"]
            name = "lib" if is_lib else message["target"]["name"]
            programs[name] = message["executable"]
    return programs


def run(program, broken, tests=()):
    """Run tests, all if none are named, and return those that passed and those that failed."""
    env = {key: value for key, value in os.environ.items() if key != VARIABLE}
    if broken:
        env[VARIABLE] = broken
    # With more than one thread, a test and its result are always on one line.
    command = [program, "--test-threads=2", *(("--exact", *tests) if tests else ())]
    try:
        done = subprocess.run(command, cwd=COPY, env=env, capture_output=True, timeout=TIMEOUT_SECONDS)
        output = done.stdout
    except subprocess.TimeoutExpired as expired:
        output = expired.stdout or b""
    result = r"^test (\S+)(?: - should panic)? \.\.\. .*?(ok|FAILED)$"
    results = re.findall(result, output.decode(errors="replace"), re.M)
    return (
        {test for test, result in results if result == "ok"},
        {test for test, result in results if result == "FAILED"},
    )


def outcome(check, broken, programs):
    """Those of the tests of a check that passed, that failed, and that did neither."""
    by_target = {}
    for test in check["tests"]:
        target, _, path = test.partition("::")
        by_target.setdefault(target, []).append(path)
    passed, failed, neither = [], [], []
    for target, paths in by_target.items():
        ok, bad = run(programs[target], broken, paths) if target in programs else (set(), set())
        for path in paths:
            group = passed if path in ok else failed if path in bad else neither
            group.append(f"{target}::{path}")
    return passed, failed, neither


def demand(checks, programs):
    errors = []
    with ThreadPoolExecutor(JOBS) as pool:
        # A test that fails anyway says nothing about a broken check.
        right = pool.map(lambda check: outcome(check, None, programs), checks)
        for check, (_, failed, neither) in zip(checks, right):
            errors += [f"{check['name']}: {test} fails with nothing broken" for test in failed]
            errors += [f"{check['name']}: {test} did not run or end" for test in neither]
        if errors:
            sys.exit("\n".join(errors))

        broken = pool.map(lambda check: outcome(check, check["name"], programs), checks)
        for check, (passed, failed, neither) in zip(checks, broken):
            missed = [f"{test} passes" for test in passed] + [f"{test} hangs" for test in neither]
            errors += [f"{check['name']}: broken, but {test}" for test in missed]
            print(f"{'MISSED ' if missed else 'noticed'} {check['name']}", flush=True)
    if errors:
        sys.exit("\n".join(errors))
    print(f"Each of {len(checks)} broken checks is noticed")


def find(checks, programs):
    def noticed(check):
        found = []
        for target, program in programs.items():
            found += [f"{target}::{test}" for test in run(program, check["name"])[1]]
        return found

    with ThreadPoolExecutor(JOBS) as pool:
        for check, tests in zip(checks, pool.map(noticed, checks)):
            print(f"{check['name']}: {len(tests)}", *sorted(tests), sep="\n  ", flush=True)


if __name__ == "__main__":
    main()
