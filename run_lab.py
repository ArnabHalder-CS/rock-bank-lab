"""
Unified launcher for ROCK BANK LAB 2.0.

Starts:
  1. ROCK Bank Target (`bank/app.py`, default port 5000)
  2. Student Academy & Instructor Platform (`platform/app.py`, default port 5001)
  3. Unified Reverse Proxy Gateway (`gateway.py`, default port 8080)

Usage:
  python run_lab.py                  # Launch all three services
  python run_lab.py --open           # Launch and open http://127.0.0.1:8080 in browser
  python run_lab.py --init-only      # Initialize databases & secret cleanly, then exit
  python run_lab.py --reset-bank     # Reset bank DB/files and exit
  python run_lab.py --reset-platform # Reset platform DB and exit
"""
import json
import os
import signal
import subprocess
import sys
import time
import urllib.request
import webbrowser

ROOT = os.path.dirname(os.path.abspath(__file__))
BANK_DIR = os.path.join(ROOT, "bank")
PLATFORM_DIR = os.path.join(ROOT, "platform")
PID_FILE = os.path.join(ROOT, ".rockbank.pids")


def load_dotenv_file(path: str):
    if not os.path.exists(path):
        return
    with open(path, "r", encoding="utf-8") as fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip()
            if len(val) >= 2 and ((val[0] == val[-1] == '"') or (val[0] == val[-1] == "'")):
                val = val[1:-1]
            if key and key not in os.environ:
                os.environ[key] = val


def run_cmd(target_dir: str, script: str, label: str):
    proc = subprocess.run([sys.executable, "-c", script], cwd=target_dir, check=True)
    print(f"[ok] {label} complete (exit {proc.returncode}).")


def wait_for_gateway(url: str, procs: list, timeout_sec: float = 20.0) -> bool:
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        if any(p.poll() is not None for p in procs):
            return False
        try:
            with urllib.request.urlopen(f"{url}/gateway/health", timeout=1.5) as resp:
                if resp.status == 200:
                    data = json.loads(resp.read().decode("utf-8"))
                    if data.get("bank_reachable") and data.get("platform_reachable"):
                        return True
        except Exception:
            pass
        time.sleep(0.35)
    return False


def write_pids(pids: dict):
    try:
        with open(PID_FILE, "w", encoding="utf-8") as fh:
            json.dump(pids, fh)
    except OSError:
        pass


def remove_pids():
    try:
        if os.path.exists(PID_FILE):
            os.remove(PID_FILE)
    except OSError:
        pass


def main():
    load_dotenv_file(os.path.join(ROOT, ".env"))
    args = sys.argv[1:]

    if "--reset-bank" in args:
        run_cmd(BANK_DIR, "import app; app.reset_everything()", "ROCK Bank reset")
        if "--no-start" in args or len(args) == 1:
            return
    if "--reset-platform" in args:
        run_cmd(PLATFORM_DIR, "import app; app.reset_platform_db()", "Academy Platform reset")
        if "--no-start" in args or len(args) == 1:
            return
    if "--init-only" in args:
        run_cmd(BANK_DIR, "import app; app.ensure_schema_and_seed()", "ROCK Bank DB init")
        run_cmd(PLATFORM_DIR, "import app; app.ensure_schema_and_seed()", "Academy Platform DB & secret init")
        return

    host = os.environ.get("HOST", "127.0.0.1")
    bank_port = os.environ.get("BANK_PORT", "5000")
    platform_port = os.environ.get("PLATFORM_PORT", "5001")
    gateway_port = os.environ.get("GATEWAY_PORT", "8080")
    flag_salt = (
        os.environ.get("ROCKBANK_FLAG_SALT")
        or os.environ.get("PLATFORM_SECRET_KEY")
        or "rockbank-local-dev-range"
    )

    bank_env = os.environ.copy()
    bank_env["HOST"] = host
    bank_env["PORT"] = bank_port
    bank_env["ROCKBANK_FLAG_SALT"] = flag_salt

    platform_env = os.environ.copy()
    platform_env["HOST"] = host
    platform_env["PORT"] = platform_port
    platform_env["GATEWAY_PORT"] = gateway_port
    platform_env["ROCKBANK_FLAG_SALT"] = flag_salt
    platform_env.setdefault("BANK_URL", f"http://{host}:{bank_port}")

    gw_env = os.environ.copy()
    gw_env["HOST"] = host
    gw_env["GATEWAY_PORT"] = gateway_port
    gw_env["BANK_UPSTREAM"] = f"http://{host}:{bank_port}"
    gw_env["PLATFORM_UPSTREAM"] = f"http://{host}:{platform_port}"

    gateway_url = f"http://{host}:{gateway_port}"
    print("============================================================")
    print("  ROCK BANK LAB 2.0 — Isolated Cybersecurity Training Suite")
    print("============================================================")
    print(f"  Unified Entry Point : {gateway_url}")
    print(f"  Academy Service     : http://{host}:{platform_port}")
    print(f"  Banking Lab Target  : http://{host}:{bank_port} (or http://bank.localhost:{gateway_port})")
    print("  Press Ctrl+C (or run stop script) to shut down all services.\n")

    p_bank = subprocess.Popen([sys.executable, "app.py"], cwd=BANK_DIR, env=bank_env)
    p_plat = subprocess.Popen([sys.executable, "app.py"], cwd=PLATFORM_DIR, env=platform_env)
    p_gw = subprocess.Popen([sys.executable, "gateway.py"], cwd=ROOT, env=gw_env)

    procs = [p_gw, p_plat, p_bank]
    write_pids({
        "launcher_pid": os.getpid(),
        "bank_pid": p_bank.pid,
        "platform_pid": p_plat.pid,
        "gateway_pid": p_gw.pid,
    })

    def shutdown(signum=None, frame=None):
        for p in procs:
            if p.poll() is None:
                p.terminate()
        for p in procs:
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
        remove_pids()
        sys.exit(0)

    signal.signal(signal.SIGINT, shutdown)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, shutdown)

    ready = wait_for_gateway(gateway_url, procs)
    if ready:
        print(f"[ready] ROCK BANK LAB is online at {gateway_url}")
        if "--open" in args:
            webbrowser.open(gateway_url)
    else:
        print("[warn] One or more services failed readiness check; shutting down.")
        shutdown()

    try:
        while True:
            if any(p.poll() is not None for p in procs):
                print("One of the services exited unexpectedly; shutting down.")
                shutdown()
            time.sleep(0.5)
    except KeyboardInterrupt:
        shutdown()


if __name__ == "__main__":
    main()
