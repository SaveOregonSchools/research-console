"""Run the offline suite in a throwaway working directory, without a listener."""

import argparse
import os
import sys
import tempfile
import unittest
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import url2pathname

PROJECT = Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    checks = parser.add_mutually_exclusive_group()
    checks.add_argument("--walkthrough", action="store_true",
                        help="Run only the narrated A1/A2 offline investigation.")
    parser.add_argument("--durations", type=int, metavar="N",
                        help="Show the N slowest tests after the run (Python 3.12+, 0 for all).")
    options = parser.parse_args()
    timing = {}
    if options.durations is not None:
        if options.durations < 0 or sys.version_info < (3, 12):
            parser.error("--durations requires a nonnegative count and Python 3.12 or later")
        timing["durations"] = options.durations
    if not sys.flags.isolated or sys.prefix == sys.base_prefix:
        raise SystemExit("Use the dedicated virtual environment with python -I -B check.py")
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(PROJECT))
    original = Path.cwd()
    with tempfile.TemporaryDirectory(prefix=".rc-check-", dir=PROJECT) as temp:
        root = Path(temp).resolve()
        os.chdir(root)
        tempfile.tempdir = str(root)

        def enforce(event, args):
            if event.startswith(("socket.", "subprocess.")) or event in {"os.system", "os.startfile"}:
                raise PermissionError(f"Offline test boundary blocked {event}")
            if event == "sqlite3.connect" and args[0] != ":memory:":
                location = os.fsdecode(args[0])
                if location.lower().startswith("file:"):
                    parts = urlsplit(location)
                    location = url2pathname(parts.path)
                    if parts.netloc or parts.fragment or not Path(location).is_absolute():
                        raise PermissionError("SQLite requires a local absolute file URI")
                if Path(location).anchor.startswith(("//", "\\\\")) or not Path(location).resolve().is_relative_to(root):
                    raise PermissionError("SQLite must stay inside the disposable workspace")
            if event == "open" and isinstance(args[0], (str, bytes)):
                if args[2] & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC):
                    if not Path(os.fsdecode(args[0])).resolve().is_relative_to(root):
                        raise PermissionError("Test write outside disposable workspace")

        sys.addaudithook(enforce)
        try:
            from research_console import access

            access.LOCAL_ROOT = root / "fixture"
            pattern = "test_walkthrough.py" if options.walkthrough else "test_*.py"
            tests = str(PROJECT / "tests")
            suite = unittest.defaultTestLoader.discover(tests, pattern=pattern)
            if not suite.countTestCases():
                raise SystemExit("No tests discovered")
            result = unittest.TextTestRunner(verbosity=2, **timing).run(suite)
            return int(not result.wasSuccessful())
        finally:
            os.chdir(original)


if __name__ == "__main__":
    raise SystemExit(main())
