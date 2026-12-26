# SentinelScan — Automated Network Vulnerability Scanner
**Course:** CSE 4531 • Computer Security  
**Team:** Wasiur Rahman Sakib (0112230747), Md. Annan (0112221280)

> **Authorized Scope Notice:** SentinelScan is strictly non-intrusive and enforces an automatic scope guardrail (`backend/app/scope_guard.py`) limiting scans exclusively to authorized, lab-owned targets (`localhost`, `127.0.0.1`, local VMs, Docker containers, and RFC 1918 private networks). Public internet IPs and external domains are blocked by design.

---

## 4-Stage Pipeline Architecture

1. **Reconnaissance (`backend/app/recon.py`)**
   - Multi-threaded TCP port probing via `concurrent.futures.ThreadPoolExecutor`.
   - Runtime detection of Scapy half-open TCP SYN capability (checks Scapy, Npcap, admin privileges, and loopback constraints) with automatic fallback to standard TCP `socket.connect_ex()` on Windows/unprivileged environments.
2. **Fingerprinting (`backend/app/fingerprint.py`)**
   - Passive banner grabbing (`socket.recv()`) for SSH, FTP, SMTP, etc.
   - HTTP header extraction (`HEAD /` with `GET /` fallback) parsing `Server:` and `X-Powered-By:` headers via compiled regexes.
   - **False-Positive Guard:** When a service hides its version number (e.g., `Server: nginx`), SentinelScan explicitly skips CVE correlation and flags the service as version-hidden instead of generating noisy false positives.
3. **CVE Analysis Engine (`backend/app/cve_engine.py` + `backend/app/database.py`)**
   - Queries **NIST NVD REST API v2.0** for exact `(product, version)` matches.
   - Backed by a persistent **local SQLite cache** (`backend/sentinelscan.db`, `(service_name, version) -> cves_json`, 7-day TTL) to eliminate redundant API calls, mitigate NVD rate limits, and provide millisecond repeat lookups.
4. **Risk Scoring & Reporting (`backend/app/report_export.py` + `frontend/`)**
   - Prioritizes findings strictly by **CVSS score (0.0–10.0)** across Critical, High, Medium, and Low severity tiers.
   - Unified **React + Tailwind + Recharts** dashboard with severity charts, per-port risk breakdown, SQLite cache inspector, scan history, and downloadable **JSON** & **PDF** audit logs.

---

## Quick Start (3 Terminals or One-Click Script)

### Option 1: One-Click Demo Launcher (Windows PowerShell)
```powershell
.\start-demo.ps1
```
Then open **http://127.0.0.1:5173** in your browser.

### Option 2: Manual Start
1. **Start the Authorized Lab Demo Target (ports 18021, 18022, 18080, 18081, 18082 on `127.0.0.1`):**
   ```powershell
   backend\.venv\Scripts\python.exe demo_target\lab_services.py
   ```
2. **Start the FastAPI Scanner Backend (`127.0.0.1:8000`):**
   ```powershell
   cd backend
   .\.venv\Scripts\python.exe run.py
   ```
3. **Start the React Dashboard (`127.0.0.1:5173`):**
   ```powershell
   cd frontend
   npm run dev
   ```

*(Optional)* To raise the NIST NVD API rate limit from 5 requests/30s to 50 requests/30s, set `$env:NVD_API_KEY="your-key"` before starting the backend.

---

## Live Demo Flow (Project Update — Dec 27, 2026)

1. **Show Scope Guardrail:** Try entering an external public IP (e.g., `8.8.8.8`) → SentinelScan blocks it with HTTP 403 (`ScopeViolationError`), proving strict lab-only compliance.
2. **Cold Scan (Live NIST NVD Lookup):** Click **Lab Demo Target (5 Services)** → **Start Scan**.
   - Show the **4-Stage Telemetry** bar (including the automatic Windows Scapy SYN → TCP Socket fallback notice).
   - Point out **Port 18081 (`nginx`)**: version hidden → **False-Positive Guard** skips CVE lookup cleanly.
   - Point out **Ports 18021 (`vsftpd 2.3.4`), 18022 (`OpenSSH 7.2p2`), 18080 (`Apache 2.4.49`), 18082 (`PHP 7.3.1`)**: live NVD CVEs fetched, scored, and ranked descending by CVSS.
3. **Warm Scan (SQLite Cache Acceleration):** Click **Start Scan** a second time.
   - Notice Stage 3 drops from seconds to **~1–5 ms** with green **SQLite Cache** badges on every service and CVE!
   - Inspect the **Local SQLite CVE Cache** panel at the bottom (and optionally click **Clear Cache** to prove it's live).
4. **Audit Export:** Click **Export JSON** and **Export PDF** in the top bar to show executive audit log generation.

---

## Project Progress vs. Pending Roadmap

### Completed for Update Milestone
- [x] Authorized lab-only scope validator (loopback + RFC 1918 guard)
- [x] Stage 1: Multi-threaded port scanner (`ThreadPoolExecutor`) with Scapy SYN capability detection & automatic Windows TCP socket fallback
- [x] Stage 2: Passive banner grabber (`socket.recv`) + HTTP `HEAD`/`GET` header parser + missing-version false-positive suppression
- [x] Stage 3: Live NIST NVD REST API v2.0 integration + SQLite local CVE cache & scan history persistence
- [x] Stage 4: CVSS-ranked React Risk Dashboard with Recharts visualizations + JSON & PDF audit report exports
- [x] Localhost Lab Target Simulator (`demo_target/lab_services.py`) for deterministic live demos

### Pending for Final Submission
- [ ] Dockerized lab environment (`docker-compose.yml`) with real containerized services (e.g., isolated DVWA/OpenSSH/Apache containers)
- [ ] Optional TLS/SSL certificate & cipher suite inspection for HTTPS ports (`443`/`8443`)
- [ ] Live WebSocket/SSE streaming progress updates during large port-range scans
- [ ] CPE 2.3 exact-match filtering refinement and remediation advice mapping per CVE category
- [ ] Automated unit & integration test suite (`pytest`) and final benchmark evaluation report
