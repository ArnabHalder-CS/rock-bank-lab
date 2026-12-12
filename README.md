# BE A MASTERMIND — ROCK BANK LAB (Public Website)

<p align="center">
  <img src="assets/img/hero-showcase.png" alt="BE A MASTERMIND — ROCK BANK LAB v2.0.0 Public Website" width="760" />
</p>

<p align="center">
  <strong>Official Product Showcase, Download Portal &amp; Documentation Hub • v2.0.0</strong><br />
  <em>20 Vulnerabilities • One Banking Environment • Unlimited Learning</em>
</p>

<p align="center">
  <a href="https://github.com/ArnabHalder-CS/rock-bank-lab/tree/main"><img src="https://img.shields.io/badge/Platform_Branch-main-crimson?style=for-the-badge&logo=github" alt="Platform Branch" /></a>
  <a href="https://github.com/ArnabHalder-CS/rock-bank-lab/releases/tag/v2.0.0"><img src="https://img.shields.io/badge/Release-v2.0.0-e11d48?style=for-the-badge&logo=github" alt="Release v2.0.0" /></a>
  <a href="release.json"><img src="https://img.shields.io/badge/Manifest-release.json-8b5cf6?style=for-the-badge" alt="Release Manifest" /></a>
  <a href="#run-locally-port-4173"><img src="https://img.shields.io/badge/Local_Port-4173_Isolated-4ade80?style=for-the-badge" alt="Port 4173 Isolated" /></a>
  <a href="https://github.com/ArnabHalder-CS/rock-bank-lab/blob/main/LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue?style=for-the-badge" alt="License: MIT" /></a>
</p>

---

## Overview

This `website` branch hosts the standalone public website for **BE A MASTERMIND**, featuring **ROCK BANK LAB v2.0.0**. It is completely separated from the intentionally vulnerable banking backend and local assessment platform so visitors can safely explore objectives, read documentation, verify SHA-256 digests, and download release packages from GitHub Releases.

Key capabilities included in the portal:

1. **Product Showcase & Orbital Lab Architecture** — Visualizes how `gateway.py` (`127.0.0.1:8080`) separates the Student Academy (`:5001`) from the isolated ROCK Bank target (`:5000`).
2. **Interactive 20-Objective Curriculum Explorer** — Filterable breakdown across **Foundation (`01–05`)**, **Practitioner (`06–10`)**, **Advanced (`11–15`)**, and **Expert (`16–20`)** without exposing flags or exploit walkthroughs.
3. **Manifest-Driven Download Centre (`release.json`)** — Dynamically wires **Windows**, **Linux**, **Docker Compose**, and **macOS** download cards plus SHA-256 verification modals directly to [GitHub Releases `v2.0.0`](https://github.com/ArnabHalder-CS/rock-bank-lab/releases/tag/v2.0.0).
4. **Documentation & Legal Compliance Pages** — Dedicated installation PDFs (`downloads/docs/`), [Release Notes](docs/release-notes.html), [Terms](legal/terms.html), [Privacy Policy](legal/privacy.html), [Disclaimer](legal/disclaimer.html), and [Lab Safety Policy](legal/lab-safety.html).

> **Main Training Platform Code:** See the [`main`](https://github.com/ArnabHalder-CS/rock-bank-lab/tree/main) branch for the full ROCK BANK LAB v2.0.0 source code and setup scripts.

---

## Live Release Assets Wired (`v2.0.0`)

| Platform | GitHub Release Asset | Setup PDF | Verification |
| :--- | :--- | :--- | :--- |
| **Windows 10 / 11** | [`ROCK-BANK-LAB-v2.0.0-windows.zip`](https://github.com/ArnabHalder-CS/rock-bank-lab/releases/download/v2.0.0/ROCK-BANK-LAB-v2.0.0-windows.zip) | [Windows Guide PDF](downloads/docs/ROCK-BANK-LAB-v2.0.0-Windows-Setup-Guide.pdf) | Verified Release + SHA-256 Modal |
| **Linux (Ubuntu / Kali)** | [`ROCK-BANK-LAB-v2.0.0-linux.tar.gz`](https://github.com/ArnabHalder-CS/rock-bank-lab/releases/download/v2.0.0/ROCK-BANK-LAB-v2.0.0-linux.tar.gz) | [Linux Guide PDF](downloads/docs/ROCK-BANK-LAB-v2.0.0-Linux-Setup-Guide.pdf) | Archive Ready + SHA-256 Modal |
| **Docker / Compose** | [`ROCK-BANK-LAB-v2.0.0-docker.zip`](https://github.com/ArnabHalder-CS/rock-bank-lab/releases/download/v2.0.0/ROCK-BANK-LAB-v2.0.0-docker.zip) | [Docker Guide PDF](downloads/docs/ROCK-BANK-LAB-v2.0.0-Docker-Setup-Guide.pdf) | Archive Ready + SHA-256 Modal |
| **macOS (Intel & Silicon)** | [`ROCK-BANK-LAB-v2.0.0-macos.zip`](https://github.com/ArnabHalder-CS/rock-bank-lab/releases/download/v2.0.0/ROCK-BANK-LAB-v2.0.0-macos.zip) | [macOS Guide PDF](downloads/docs/ROCK-BANK-LAB-v2.0.0-macOS-Setup-Guide.pdf) | Archive Ready + SHA-256 Modal |

Full checksum manifest: [`SHA256SUMS.txt`](https://github.com/ArnabHalder-CS/rock-bank-lab/releases/download/v2.0.0/SHA256SUMS.txt).

---

## Website Structure

| Path | Role |
| :--- | :--- |
| `index.html` | Responsive long-form public landing page (9 sections + accessible modal + mobile drawer) |
| `release.json` | Single source of truth connecting downloads, file sizes, SHA-256 checksums, and setup PDFs |
| `assets/css/` | Black, Crimson & Steel design tokens (`tokens.css`), layout styles (`styles.css`), legal pages (`legal.css`) |
| `assets/js/` | Objective curriculum catalog (`data.js`) and manifest hydration / SHA-256 modal logic (`main.js`) |
| `downloads/docs/` | Seven verified student PDF guides (`Installation`, `Windows`, `Linux`, `Docker`, `macOS`, `Commands`, `Troubleshooting`) |
| `docs/release-notes.html` | Formatted v2.0.0 public release notes |
| `legal/` | Standalone Terms, Privacy, Disclaimer, and Lab Safety Policy pages |
| `serve_website.py` | Local static preview server bound cleanly to port `4173` |

---

## Run Locally (Port `4173`)

```bash
git clone -b website https://github.com/ArnabHalder-CS/rock-bank-lab.git rock-bank-lab-website
cd rock-bank-lab-website
python serve_website.py
```

Open **`http://127.0.0.1:4173`** in your browser. Running on port `4173` prevents any port collision with the local ROCK BANK LAB platform (`8080`, `5000`, `5001`).

### Publishing with GitHub Pages

1. Open **Repository Settings → Pages**.
2. Set **Source** to **Deploy from a branch**.
3. Select branch **`website`** and folder **`/ (root)`**, then click **Save**.

---

## Security & Responsible Use Notice

- **Static & Isolated:** This branch contains zero backend databases, API secrets, instructor answer keys, or vulnerable banking code.
- **Educational Simulation Only:** ROCK BANK LAB is strictly for authorized localhost security practice. Never expose the training lab to public networks.

---

## License

Released under the [MIT License](https://github.com/ArnabHalder-CS/rock-bank-lab/blob/main/LICENSE).
