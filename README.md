# ROCK BANK LAB — Public Website (v2.0.0)

Standalone, responsive public-facing product website for **ROCK BANK LAB** (`20 Vulnerabilities. One Banking Environment. Unlimited Learning.`), integrated with verified v2.0.0 release metadata (`release.json`) and downloadable artifacts in `downloads/`.

This project runs independently from the intentionally vulnerable banking application and student assessment platform.

## Run Locally (Port `4173`)

```bash
cd rock-bank-lab-website
python serve_website.py
```

Open `http://127.0.0.1:4173` in any modern browser. Using port `4173` avoids any port conflict with the local ROCK BANK LAB training gateway (`127.0.0.1:8080`, `5000`, `5001`).
