#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright The Zephyr Project Contributors
# SPDX-License-Identifier: Apache-2.0
"""Tests of single stack modules, built with the compiler of the computer.

Usage: python3 tests/stack_units/run.py [name...]        (CC overrides it)

Each test_<name>.c starts with a comment naming the sources it is linked with
and the role it is built for:

    /* SOURCES: zdo/zdp_server.c common/zbi_le.c
     * ROLE: router */

Every function that neither the test nor its sources define is linked as a stub
that returns 0. Data that they refer to must be defined by the test. The tests
run with AddressSanitizer and UndefinedBehaviorSanitizer. Zephyr is replaced
by the few declarations under stubs/.
"""
import os
import pathlib
import re
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
CC = os.environ.get("CC", "cc")

DIRS = """. include platform/zephyr os common common/includes af aps bdb/includes gp ota ss mac
mac/includes nwk nwk/includes zdo zbapi zcl""".split()
ROLES = {
    "ed": "-DEND_DEVICE=1 -DZB_ED_ROLE=1",
    "router": "-DROUTER=1 -DZB_ROUTER_ROLE=1",
    "coordinator": "-DCOORDINATOR=1 -DZB_COORDINATOR_ROLE=1",
}
BASE = """-std=gnu99 -fms-extensions -g -O1 -w -fsanitize=address,undefined
-fno-sanitize-recover=all -DNV_ENABLE=1 -DSECURITY_ENABLE=1
-DZCL_REPORTING_TABLE_NUM=4""".split()

UNDEFINED = (
    re.compile(r'^\s+"_(\w+)", referenced from', re.M),      # Apple ld
    re.compile(r"undefined reference to [`'](\w+)'"),        # GNU ld
)


def run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True)


def is_function(name):
    """A header declares it, directly or behind a macro, with a parameter list."""
    rx = re.compile(r"\b%s\)?\s*\(" % name)
    return any(rx.search(h.read_text(errors="replace")) for h in ROOT.rglob("*.h"))


def build(test, work):
    head = test.read_text().split("*/", 1)[0]
    sources = re.search(r"SOURCES:([^\n]*(?:\n \*  [^\n]*)*)", head).group(1)
    sources = [ROOT / s for s in sources.replace("*", " ").split()]
    # Frame access is linked into every test: a stub would read nothing.
    # The pool timers too: a stub would not start them.
    for common in ("common/zbi_le.c", "common/zb_timer.c"):
        if ROOT / common not in sources:
            sources.append(ROOT / common)
    role = re.search(r"ROLE:\s*(\w+)", head).group(1)

    flags = BASE + ROLES[role].split() + ["-I" + str(HERE / "stubs"), "-I" + str(HERE)]
    flags += ["-I" + str(ROOT / d) for d in DIRS]
    flags += ["-include", "zephyr/kernel.h", "-include", "tl_common.h"]
    objs = []
    for src in sources + [test]:
        obj = work / (src.stem + ".o")
        r = run([CC, *flags, "-c", str(src), "-o", str(obj)])
        if r.returncode:
            return None, r.stderr
        objs.append(str(obj))

    exe = work / test.stem
    link = [CC, "-fsanitize=address,undefined", *objs, "-o", str(exe)]
    r = run(link)
    if r.returncode:
        names = sorted({n for rx in UNDEFINED for n in rx.findall(r.stderr)})
        data = [n for n in names if not is_function(n)]
        if not names or data:
            return None, "the test must define: " + " ".join(data) if data else r.stderr
        stubs = work / "stubs.c"
        stubs.write_text("".join("long %s() { return 0; }\n" % n for n in names))
        r = run([CC, "-w", "-c", str(stubs), "-o", str(work / "stubs.o")])
        if r.returncode:
            return None, r.stderr
        r = run(link + [str(work / "stubs.o")])
        if r.returncode:
            return None, r.stderr
    return exe, ""


def main():
    names = sys.argv[1:]
    failed = 0
    for test in sorted(HERE.glob("test_*.c")):
        name = test.stem[len("test_"):]
        if names and name not in names:
            continue
        with tempfile.TemporaryDirectory(prefix="zb-unit.") as tmp:
            exe, error = build(test, pathlib.Path(tmp))
            if exe is not None:
                r = run([str(exe)])
                error = r.stdout + r.stderr if r.returncode else ""
        print("%-5s %s" % ("FAIL" if error else "ok", name))
        if error:
            print(error.rstrip())
            failed += 1
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
