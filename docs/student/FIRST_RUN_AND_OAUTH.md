# First-Run Guide & Optional Google OAuth Setup

## 1. Unified Entry Point
Start the training suite (`start_lab.bat` on Windows or `./start_lab.sh` on Linux) and open:

- **Academy Dashboard (Unified Entry):** `http://127.0.0.1:8080`

Sign in with a newly registered student account (recommended) or the starter demo account (`student.demo` / `Student@2026!`).

## 2. Launching the Vulnerable Banking Lab
1. From the Academy Dashboard, click **Launch Attack Box**.
2. Review the 20 objectives and starter synthetic bank credentials.
3. Click **Launch ROCK Bank** (`http://127.0.0.1:5000`) or **Via Gateway** (`http://bank.localhost:8080`).
4. The Banking Lab runs on a separate browser origin so intentional XSS or session exercises inside the bank cannot compromise your Academy session.

## 3. Optional Google OAuth 2.0 Configuration
Offline username/password registration and login work immediately with zero cloud setup. If you want **Continue with Google** enabled locally:

1. Create an **OAuth 2.0 Web Application** client in Google Cloud Console.
2. Add the authorized redirect URI matching your unified gateway:
   ```text
   http://127.0.0.1:8080/auth/google/callback
   ```
3. Copy `.env.example` to `.env` in the `rockbank-platform` root (if not already created) and set:
   ```env
   GOOGLE_CLIENT_ID=your-client-id.apps.googleusercontent.com
   GOOGLE_CLIENT_SECRET=your-client-secret
   GOOGLE_REDIRECT_URI=http://127.0.0.1:8080/auth/google/callback
   ```
4. Restart the lab (`stop_lab.bat` then `start_lab.bat`).
5. Never commit, share, or package `.env` files containing real client secrets.
