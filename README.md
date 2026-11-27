# Sentinel-SOC: Autonomous AI Security Triage Agent

Autonomous Security Operations Center (SOC) triage agent built from scratch using Python's standard library (`http.server`, `sqlite3`, `urllib.request`) and Vanilla JavaScript—zero heavy third-party frameworks.

## Architecture & Agent Workflow

```text
[Dashboard / REST Client]
        │  POST /api/analyze (X-API-Key + JSON)
        ▼
[soc_server.py] ──► Auth (compare_digest) + Sliding-Window Rate Limiter
        │
        ▼
[agent_brain.py] ──► Prompt Injection Isolation (<log_mentah>) + Tool-Calling Loop
        │
        ├──► cek_status_ip()  ──► Query SQLite blacklist
        ├──► blokir_ip()      ──► Validate IPv4/IPv6 & insert into blocked_ips
        └──► simpan_insiden() ──► Validate severity allowlist & log triage report