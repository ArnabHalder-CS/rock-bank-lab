"""
Unified cloud WSGI entrypoint for ROCK BANK LAB (Koyeb + Neon PostgreSQL).

Mounts:
  /        -> Student Academy & Instagram-style Community/DM Platform (`platform/app.py`)
  /bank    -> Intentionally Vulnerable Banking Lab in Cloud Sandbox mode (`bank/app.py`)

Single process, single port, shared via Werkzeug DispatcherMiddleware.
"""
import importlib.util
import os
import sys

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PLATFORM_DIR = os.path.join(BASE_DIR, "platform")
BANK_DIR = os.path.join(BASE_DIR, "bank")

# Cloud-safe defaults (can be overridden by Render/Koyeb environment variables)
os.environ.setdefault("ROCKBANK_CLOUD_SANDBOX", "1")
os.environ.setdefault("BANK_PUBLIC_URL", "/bank")
os.environ.setdefault("BANK_HOME", BANK_DIR)

_tmp_root = "/tmp" if os.name != "nt" else BANK_DIR
os.environ.setdefault("BANK_DB", os.path.join(_tmp_root, "rockbank_cloud.db"))
os.environ.setdefault("BANK_UPLOAD_DIR", os.path.join(_tmp_root, "rockbank_uploads"))

if PLATFORM_DIR not in sys.path:
    sys.path.insert(0, PLATFORM_DIR)
if BANK_DIR not in sys.path:
    sys.path.append(BANK_DIR)


def _load_flask_app(module_name: str, file_path: str):
    spec = importlib.util.spec_from_file_location(module_name, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Could not load module from {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    spec.loader.exec_module(mod)
    return mod.app


from werkzeug.middleware.dispatcher import DispatcherMiddleware  # noqa: E402
from werkzeug.middleware.proxy_fix import ProxyFix  # noqa: E402

platform_app = _load_flask_app("rockbank_platform_app", os.path.join(PLATFORM_DIR, "app.py"))
shared_salt = (
    os.environ.get("ROCKBANK_FLAG_SALT")
    or os.environ.get("PLATFORM_SECRET_KEY")
    or platform_app.config.get("SECRET_KEY")
    or "rockbank-cloud-range"
)
os.environ["ROCKBANK_FLAG_SALT"] = str(shared_salt)
if "objectives" in sys.modules and hasattr(sys.modules["objectives"], "refresh_flags"):
    sys.modules["objectives"].refresh_flags(str(shared_salt))

bank_app = _load_flask_app("rockbank_bank_app", os.path.join(BANK_DIR, "app.py"))
if "rockbank_bank_app" in sys.modules and hasattr(sys.modules["rockbank_bank_app"], "refresh_flags"):
    sys.modules["rockbank_bank_app"].refresh_flags(str(shared_salt))
    if hasattr(sys.modules["rockbank_bank_app"], "ensure_support_files"):
        sys.modules["rockbank_bank_app"].ensure_support_files()
bank_app.wsgi_app = ProxyFix(bank_app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)

application = DispatcherMiddleware(
    platform_app,
    {
        "/bank": bank_app,
    },
)
app = application

if __name__ == "__main__":
    from werkzeug.serving import run_simple

    host = os.environ.get("HOST", "0.0.0.0")
    port = int(os.environ.get("PORT", "8080"))
    run_simple(host, port, application, threaded=True)
