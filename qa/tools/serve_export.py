"""Serve the API from a `git archive` export instead of the editable install in backend/.venv.

    backend/.venv/bin/python qa/tools/serve_export.py <export>/backend
"""

import importlib
import runpy
import sys


def main() -> None:
    root = sys.argv.pop(1)
    sys.meta_path[:] = [f for f in sys.meta_path if "editable" not in repr(f).lower()]
    sys.path.insert(0, root)
    dectovar = importlib.import_module("dectovar")
    assert dectovar.__file__ and dectovar.__file__.startswith(root), dectovar.__file__
    print("serving dectovar from", dectovar.__file__, flush=True)
    runpy.run_module("dectovar.serve", run_name="__main__")


if __name__ == "__main__":
    main()
