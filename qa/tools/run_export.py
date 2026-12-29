"""Run a module from a `git archive` export instead of the editable install in backend/.venv.

    backend/.venv/bin/python qa/tools/run_export.py <export>/backend dectovar.sensor pcap file.pcap
    backend/.venv/bin/python qa/tools/run_export.py <export>/backend qa/limits/sweep.py <commit>
"""

import importlib
import runpy
import sys


def main() -> None:
    root, module = sys.argv[1], sys.argv[2]
    sys.argv = [module, *sys.argv[3:]]
    sys.meta_path[:] = [f for f in sys.meta_path if "editable" not in repr(f).lower()]
    sys.path.insert(0, root)
    dectovar = importlib.import_module("dectovar")
    assert dectovar.__file__ and dectovar.__file__.startswith(root), dectovar.__file__
    if module.endswith(".py"):  # a script path, e.g. qa/limits/sweep.py
        runpy.run_path(module, run_name="__main__")
    else:
        runpy.run_module(module, run_name="__main__", alter_sys=True)


if __name__ == "__main__":
    main()
