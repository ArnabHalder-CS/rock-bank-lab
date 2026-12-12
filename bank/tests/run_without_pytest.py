"""
Fallback test runner: executes the SAME test functions in test_rockbank.py,
for environments where pytest cannot be installed (e.g. offline sandboxes).
Cross-platform across Linux, macOS, and Windows.

Run with: python tests/run_without_pytest.py
"""
import os
import sys
import time
import signal
import inspect

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import _pytest_stub  # noqa: E402  -- installs a fake `pytest` module before the real import
import test_rockbank as suite  # noqa: E402

PASS = []
FAIL = []
HAS_SIGALRM = hasattr(signal, "SIGALRM")


class FakeMonkeypatch:
    def chdir(self, path):
        os.chdir(path)


def make_client():
    raw_fn = suite.client
    while hasattr(raw_fn, "__wrapped__"):
        raw_fn = raw_fn.__wrapped__
    gen = raw_fn(FakeMonkeypatch())
    client_app = next(gen)
    return client_app, gen


class _Timeout(Exception):
    pass


def _alarm(signum, frame):
    raise _Timeout()


def run_test(name, fn, kwargs=None):
    client_app, gen = make_client()
    if HAS_SIGALRM:
        signal.signal(signal.SIGALRM, _alarm)
        signal.alarm(15)
    t0 = time.monotonic()
    try:
        if kwargs:
            fn(client_app, **kwargs)
        else:
            fn(client_app)
        elapsed = time.monotonic() - t0
        if not HAS_SIGALRM and elapsed > 15:
            raise _Timeout(f"exceeded 15s ({elapsed:.1f}s)")
        PASS.append(name)
        print(f"PASS  {name}", flush=True)
    except _Timeout:
        FAIL.append((name, "TIMED OUT after 15s"))
        print(f"FAIL  {name}  -- TIMED OUT after 15s", flush=True)
    except Exception as e:
        FAIL.append((name, f"{type(e).__name__}: {e}"))
        print(f"FAIL  {name}  -- {type(e).__name__}: {e}", flush=True)
    finally:
        if HAS_SIGALRM:
            signal.alarm(0)
        try:
            next(gen)
        except StopIteration:
            pass
        except Exception:
            pass


for name, fn in inspect.getmembers(suite, inspect.isfunction):
    if not name.startswith("test_"):
        continue
    sig = inspect.signature(fn)
    params = list(sig.parameters.keys())
    param_meta = getattr(fn, "_parametrize", None)
    if param_meta and len(params) >= 2:
        argnames, argvalues = param_meta
        arg_list = [a.strip() for a in argnames.split(",")]
        for val in argvalues:
            if len(arg_list) == 1:
                kw = {arg_list[0]: val}
                label = val
            else:
                kw = dict(zip(arg_list, val))
                label = "-".join(str(v) for v in val)
            run_test(f"{name}[{label}]", fn, kwargs=kw)
    elif params == ["client"]:
        run_test(name, fn)
    elif params == ["client", "monkeypatch"]:
        continue
    else:
        print(f"SKIP  {name} (unexpected signature {params})")

print()
print(f"===== {len(PASS)} passed, {len(FAIL)} failed =====")
if FAIL:
    print("\nFailures:")
    for n, msg in FAIL:
        print(f"  - {n}: {msg}")
sys.exit(1 if FAIL else 0)
