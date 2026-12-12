# macOS Setup Guide — ROCK BANK LAB v2.0.0

> **Verification Notice:** Native macOS setup scripts (`install_macos.sh`, `start_macos.sh`, `stop_macos.sh`, `reset_macos.sh`) are packaged using standard Python 3.10+ venv and macOS-compatible bash. Live execution has not yet been tested on a macOS Intel or Apple Silicon host.

## Prerequisites
- macOS 13+ (Intel x86_64 or Apple Silicon M-series)
- Python 3.10+ (`brew install python@3.12`)
- Xcode Command Line Tools (`xcode-select --install`) if compiling native wheels such as `lxml`

## Installation & Launch
```bash
chmod +x install_macos.sh start_macos.sh stop_macos.sh reset_macos.sh
./install_macos.sh
./start_macos.sh
```

Then open `http://127.0.0.1:8080`.

## Stopping & Resetting
- Stop: `./stop_macos.sh` or `Ctrl+C`
- Reset Bank Target Only: `./reset_macos.sh`
- Full Factory Reset: `./reset_macos.sh --full`
