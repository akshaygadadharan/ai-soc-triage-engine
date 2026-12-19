# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `main` | Yes |

## Reporting a Vulnerability

If you discover a prompt-injection bypass, authentication issue, or other security vulnerability in this project:

1. **Do not** open a public issue with exploit details against a live deployment.
2. Report it privately via GitHub Security Advisories (**Security -> Advisories -> Report a vulnerability**) on this repository.
3. Include a minimal reproduction payload (e.g., sanitized alert JSON) and expected vs. actual `TriageDecision` output.

## Production Deployment Checklist

- **Never commit `.env` or `*.db` files** (both are excluded via `.gitignore`).
- **Set `TRIAGE_WEBHOOK_TOKEN`** in `.env` so `POST /webhook/wazuh` and `GET /decisions` require `Authorization: Bearer <token>` or `X-API-Key: <token>`.
- **Terminate TLS** behind a reverse proxy (Nginx, Caddy, or Traefik) and bind `TRIAGE_HOST=127.0.0.1` so the Python server is never directly exposed to untrusted networks.
- **Scope API keys** (`VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`, `DFIR_IRIS_API_KEY`, `LLM_API_KEY`) to read-only / minimum required permissions.
