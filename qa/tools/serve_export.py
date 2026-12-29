import runpy, sys
root = sys.argv.pop(1)
sys.meta_path[:] = [f for f in sys.meta_path if "editable" not in type(f).__module__.lower() and "editable" not in repr(f).lower()]
sys.path.insert(0, root)
import dectovar
assert dectovar.__file__.startswith(root), dectovar.__file__
print("serving dectovar from", dectovar.__file__, flush=True)
runpy.run_module("dectovar.serve", run_name="__main__")
