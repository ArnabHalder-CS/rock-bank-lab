"""
Minimal stand-in for the bits of `pytest` that test_rockbank.py uses, so the
real test file can be imported and its test functions executed even when
pytest itself can't be installed (no network access to PyPI in this sandbox).
This is NOT a pytest reimplementation -- it only unblocks import and lets the
underlying test functions run; it provides none of pytest's actual test
discovery, fixture-scoping, or reporting machinery.
"""
import sys
import types


def fixture(fn):
    return fn  # identity: no __wrapped__ chain, nothing to unwrap


class _Mark:
    @staticmethod
    def parametrize(argnames, argvalues):
        def decorator(fn):
            fn._parametrize = (argnames, argvalues)
            return fn
        return decorator


mod = types.ModuleType("pytest")
mod.fixture = fixture
mod.mark = _Mark()
sys.modules["pytest"] = mod
