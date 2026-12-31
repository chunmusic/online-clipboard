# Online Clipboard (Vue 3 + Node.js + Docker + Helm)

Copy text, code snippets, URLs, or credentials over the internet from one PC to another with browser-side **AES-256-GCM** encryption and fast **6-digit numeric codes** (`123-456`) or **encrypted links + QR**.

See [docs/research-and-architecture.md](./docs/research-and-architecture.md) for the prior-art benchmark (PrivateBin, Bitwarden Send, Privnote, OneTimeSecret, cl1p.net, copypaste.sh, Magic-Wormhole) and threat model.

## Architecture
- **Frontend (`frontend/`):** Vue 3 (`<script setup>` Composition API) compiled with Vite (`frontend/vite.config.js`) into static assets (`dist/`) — zero `v-html`, zero runtime `eval`, zero inline scripts/styles, zero external CDN calls.
- **Backend (`backend/`):** Zero-runtime-dependency Node.js `>=22` HTTP/HTTPS server (`backend/server.js`) using built-in `node:sqlite` (`WAL` + `PRAGMA secure_delete = ON`) and shared Web Crypto `backend/crypto-core.js`.
- **Containerization:** Multi-stage `Dockerfile` (`node:22-alpine`), non-root `USER node`, read-only rootfs compatible, zero `node_modules` in the runtime image, plus `docker-compose.yml`.
- **Kubernetes:** Production Helm chart under `charts/online-clipboard/` with hardened Pod/Container `securityContext`, PVC persistence, TLS Ingress, and zero-egress `NetworkPolicy`.

## Local Development & Build

```bash
npm install
npm run build
npm start
# Open http://127.0.0.1:3000
```

### LAN / Remote HTTPS Mode
Browser Web Crypto (`crypto.subtle`) requires **HTTPS** (or `localhost`). To serve natively with TLS (plus optional HTTP→HTTPS redirect):

```bash
HOST=192.168.1.171 PORT=3443 HTTP_REDIRECT_PORT=3000 \
  TLS_CERT=./certs/lan-cert.pem TLS_KEY=./certs/lan-key.pem \
  ENABLE_HSTS=0 npm start
```

## Docker & Docker Compose

```bash
docker build -t online-clipboard:1.1.0 .
docker compose up -d
```

## Kubernetes (Helm Chart)

```bash
helm lint --strict ./charts/online-clipboard
helm upgrade --install online-clipboard ./charts/online-clipboard \
  --namespace online-clipboard --create-namespace \
  --set image.repository=your-registry/online-clipboard \
  --set image.tag=1.1.0 \
  --set ingress.enabled=true \
  --set ingress.hosts[0].host=clipboard.example.com
```

## Testing & Security Verification

```bash
npm run build
npm test
helm lint --strict ./charts/online-clipboard
```
