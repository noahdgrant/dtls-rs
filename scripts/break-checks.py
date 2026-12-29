#!/usr/bin/env python3
"""Breaks each security check in turn, and fails if the tests do not notice.

tests/checks.toml has the ways to break them. `NAME` takes a check away, and `NAME/WEAKER` leaves a
weaker one. This copies the crate to target/broken, puts each broken form in beside the right one,
and builds that once for each provider. An environment variable then picks the one that is broken,
so each costs only the time of its tests.

  scripts/break-checks.py               all of them
  scripts/break-checks.py NAME...       only these, with their weaker forms
  scripts/break-checks.py --applies     only see that each is still in the code. This builds nothing
  scripts/break-checks.py --tests       only see that their tests run, with what check.sh has built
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
# The same as in check.sh, so that --tests has nothing to build.
FEATURES = {"rust-crypto": "rust-crypto,rcgen,cbc", "aws-lc-rs": "aws-lc-rs,rcgen"}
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
    parser.add_argument("--tests", action="store_true")
    parser.add_argument("--find", action="store_true")
    args = parser.parse_args()

    breaks = tomllib.loads((ROOT / "tests" / "checks.toml").read_text()).get("check", [])
    names = [one["name"] for one in breaks]
    checks = {name for name in names if "/" not in name}
    if not breaks:
        sys.exit("tests/checks.toml has no checks")
    if len(set(names)) != len(names):
        sys.exit("Two have the same name")
    if alone := [name for name in names if name.split("/")[0] not in checks]:
        sys.exit(f"Weaker than what: {', '.join(alone)}")
    if unknown := set(args.names) - set(names):
        sys.exit(f"No such check: {', '.join(sorted(unknown))}")

    # All go in, whichever are asked for, so that one that no longer applies always shows.
    sources = put_in(breaks)
    missing_tests(breaks, allow_none=args.find)
    if args.tests:
        tests_run(breaks)
    count = f"{len(checks)} checks, with {len(breaks)} ways to break them,"
    print(f"{count} are where tests/checks.toml says", flush=True)
    if args.applies or args.tests:
        return

    asked = lambda name: name in args.names or name.split("/")[0] in args.names
    chosen = [one for one in breaks if not args.names or asked(one["name"])]
    write_copy(sources)
    programs = {provider: build(COPY, provider) for provider in providers(chosen)}
    if args.find:
        find(chosen, programs)
    else:
        demand(chosen, programs)


def provider_of(one):
    return one.get("provider", "rust-crypto")


def providers(breaks):
    return sorted({provider_of(one) for one in breaks})


def put_in(breaks):
    """The changed source files, with the right and the broken forms of each check."""
    edits, errors = {}, []
    places = [(one["name"], place) for one in breaks for place in one["places"]]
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
        # One place can be broken in several ways.
        ways = edits.setdefault(file, {}).setdefault((at, at + len(code)), [])
        ways.append((name, place["broken"]))

    sources = {}
    for file, places in edits.items():
        places = sorted(places.items())
        for ((_, end), ways), ((start, _), others) in zip(places, places[1:]):
            if start < end:
                errors.append(f"{ways[0][0]} and {others[0][0]} overlap in {file}")
        text = (ROOT / file).read_text()
        for (start, end), ways in reversed(places):
            text = text[:start] + either(ways, text[start:end]) + text[end:]
        sources[file] = text
    if errors:
        sys.exit("\n".join(errors))
    root = sources.get("src/lib.rs", (ROOT / "src/lib.rs").read_text())
    sources["src/lib.rs"] = "#![allow(warnings)]\n" + root + SWITCH
    return sources


def either(ways, code):
    choices = [f'if crate::is_broken("{name}") {{ {broken} }} else ' for name, broken in ways]
    choice = "".join(choices) + f"{{ {code} }}"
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


def tests_run(breaks):
    """Notice a test that is in another module, that is ignored, or that a feature turns off."""
    errors = []
    for provider in providers(breaks):
        programs = build(ROOT, provider)
        tests = {name: listed(program) for name, program in programs.items()}
        for one in breaks:
            for test in one["tests"] if provider_of(one) == provider else []:
                target, _, path = test.partition("::")
                if path not in tests.get(target, ()):
                    errors.append(f"{one['name']}: {test} does not run with {provider}")
    if errors:
        sys.exit("\n".join(errors))


def listed(program):
    """The tests of a program that are not ignored."""

    def tests(*more):
        command = [program, "--list", "--format", "terse", *more]
        output = subprocess.check_output(command, cwd=ROOT, text=True)
        return set(re.findall(r"^(\S+): test$", output, re.M))

    return tests() - tests("--ignored")


def write_copy(sources):
    listing = ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"]
    files = subprocess.check_output(listing, cwd=ROOT, text=True).split("\0")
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
        # Those with a path are too, where they are.
        changed = changed.replace('path = "tests/c-peers"', f'path = "{ROOT / "tests" / "c-peers"}"')
        (COPY / file).write_text(changed)


def build(crate, provider):
    """Build the tests of the crate or of its copy, and return the program of each target."""
    env = os.environ | {"CARGO_TARGET_DIR": str(ROOT / "target")}
    command = ["cargo", "test", "--no-run", "--locked", "--no-default-features"]
    command += ["--features", FEATURES[provider], "--message-format", "json-render-diagnostics"]
    built = subprocess.run(command, cwd=crate, env=env, stdout=subprocess.PIPE, text=True)
    if built.returncode != 0:
        sys.exit("This does not compile")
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
    programs, by_target = programs[provider_of(check)], {}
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
    print(f"Each of {len(checks)} ways to break a check is noticed")


def find(checks, programs):
    def noticed(check):
        found = []
        for target, program in programs[provider_of(check)].items():
            found += [f"{target}::{test}" for test in run(program, check["name"])[1]]
        return found

    with ThreadPoolExecutor(JOBS) as pool:
        for check, tests in zip(checks, pool.map(noticed, checks)):
            print(f"{check['name']}: {len(tests)}", *sorted(tests), sep="\n  ", flush=True)


if __name__ == "__main__":
    main()
