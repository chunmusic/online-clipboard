# Online Clipboard — Prior Art Research & Security Architecture

## 1. Benchmark of Existing Online Clipboard Web Apps

Before building Online Clipboard, we evaluated leading online clipboards, zero-knowledge pastebins, and ephemeral secret-sharing tools:

| Tool | Model | Strengths | Weaknesses / Risks |
| :--- | :--- | :--- | :--- |
| **PrivateBin** | Zero-knowledge browser AES-256-GCM (`#key` in URL fragment) | Server never sees plaintext or key; burn-after-read; optional passphrase; open-source | Long URLs are awkward to type between PCs; no built-in QR by default |
| **Bitwarden Send** | Client-side E2EE | Polished UX, max-view limits, expiry, manual delete | Requires an account to create a send; no QR code |
| **Privnote / OneTimeSecret** | Burn-after-read secrets | Very simple UX, no login | Historically server-side plaintext processing; vulnerable to link-preview bots if `GET` burns |
| **cl1p.net** | Custom URL slugs (`cl1p.net/my-word`) | Extremely fast PC-to-PC transfer; auto-destruct option | Plaintext server storage; easy-to-guess custom slugs leak data |
| **copypaste.sh / PIN tools** | Short retrieval codes / QR | Frictionless cross-device typing without messaging yourself a link | Low-entropy 4-digit codes are trivially brute-forced without lockouts; often plaintext |
| **Magic-Wormhole** | Short human codes + SPAKE2 E2EE | Strong E2EE with short codes and immediate brute-force lockout | Requires installing CLI or dedicated client on both PCs |

## 2. How Online Clipboard Combines the Best of All Worlds

1. **Zero-Knowledge Browser Encryption (PrivateBin model)**
   - All encryption/decryption uses standard Web Crypto **`AES-256-GCM`** with a fresh 96-bit random IV per clip and protocol-bound Additional Authenticated Data (`online-clipboard-v1`).
   - **Secure Link mode:** Generates a 256-bit random key stored strictly in the URL `#fragment` (browsers never send URL fragments to the server). Optional passphrase derives a combined key via `PBKDF2-SHA256` (310,000 iterations + 128-bit random salt).
   - **Quick 6-Digit Code mode:** Generates a 6-digit numeric code (`123-456`, 1,000,000 combinations, unbiased rejection sampling). Only a one-way `SHA-256` domain-separated lookup hash reaches the server; decryption derives the key locally via `PBKDF2-SHA256` (310,000 iterations) from the code (+ optional passphrase). Protected against online brute-force by strict per-IP rate limiting (8 lookups/min) and 3-strike 5-minute lockout (`429 Retry-After`). Default read policy is reusable until expiry (15 min default), with optional **Burn after 1 read** for one-time secrets.
2. **Offline SVG QR Code**
   - Rendered client-side with zero external CDN requests so a second device can scan immediately without leaking URLs to third-party QR APIs.
3. **Link-Preview Bot Immunity**
   - `GET /c/:id` only serves the static HTML shell.
   - `GET /api/clips/:id/meta` is strictly read-only and never burns a clip.
   - Consumption requires an explicit `POST /api/clips/:id/claim` with custom header `X-Clipboard-Claim: 1` (auto-claimed for 6-digit codes and reusable links; explicit click confirmation for one-time burn-after-read links so link-preview bots cannot consume them).
4. **Atomic Burn-After-Read & Max-Views**
   - Implemented inside a SQLite `BEGIN IMMEDIATE` transaction so concurrent requests cannot race to read a single-use clip twice.
5. **Defense-in-Depth Hardening**
   - Strict CSP (`default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'`), `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Cache-Control: no-store` on API responses.
   - Plaintext rendered exclusively via `.textContent` / `<textarea readonly>` (zero `innerHTML` sinks).
   - Parameterized SQL statements only; timing-safe `deleteToken` verification via `crypto.timingSafeEqual`.
   - Streaming request body size cap (`413 Payload Too Large`), sliding-window IP rate limiting, and progressive failed-lookup cooldown (`429 Retry-After`).
