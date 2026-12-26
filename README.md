# GoMonitor

GoMonitor is a distributed website and API monitoring service. Go runs the API, scheduler, result processor, and independently scalable Redis Stream workers. PostgreSQL stores account and monitoring data; Redis coordinates work.

## Run locally

Requirements: Docker Desktop. Start the stack with `docker compose up --build`, then open <http://localhost:5173>, create an account, and add a monitor. The API health endpoint is <http://localhost:8080/healthz>.

The Compose stack starts PostgreSQL, Redis, schema migration, API, scheduler, result processor, a worker, and the Vite frontend. To add worker capacity, scale the worker service and assign unique `WORKER_ID` values in deployment configuration. Set a strong `JWT_SECRET` and production database credentials before deployment.

## Service commands

The Go binary accepts `api`, `scheduler`, `worker`, `processor`, and `migrate` commands. Configure `DATABASE_URL`, `REDIS_ADDR`, and `JWT_SECRET` with environment variables. Workers read from the `monitoring:jobs` Redis Stream group and publish results to `monitoring:results`; the processor deduplicates by job ID before saving results.

## Current scope

Implemented: account registration and login, monitor management, scheduled HTTP checks, result persistence, uptime summaries, incident history, dashboard details, profile name/email editing, and a read-only public directory of popular sites checked every three minutes. The public directory search can run a one-time check for an unlisted domain without adding a personal monitor. Telegram and email delivery, public status-page administration, password reset, and WebSockets remain future work. Before internet deployment, use production secrets, TLS, a reverse proxy, and a deployment migration step.

## Reset local accounts

To remove all local accounts and their dependent monitors, check results, incidents, settings, and status pages, run:

```powershell
docker compose exec -T postgres psql -U gomonitor -d gomonitor -c "TRUNCATE TABLE users CASCADE;"
```

## Google sign-in

Google sign-in uses the OAuth authorization-code flow and requests only `openid email profile`. To enable it locally:

1. Create a Web application OAuth client in Google Cloud.
2. Add `http://localhost:5173/api/v1/auth/google/callback` as an authorized redirect URI.
3. Copy `.env.example` to `.env` and fill in `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET`.
4. If the consent screen is in testing mode, add your Google account as a test user.
5. Recreate the services with `docker compose up -d --build api migrate web`.

The backend checks OAuth state, requires Google's email to be verified, links by verified email when appropriate, and exchanges a short-lived one-time code for a GoMonitor session.

## Authentication and deployment security

Browser sessions use an eight-hour, `HttpOnly`, `SameSite=Lax` cookie. Each session has a unique ID stored in Redis, so logout revokes that session and reused or expired session IDs are rejected. Google OAuth state is checked and its exchange code can be redeemed once. Authentication endpoints are rate limited; authenticated writes require the configured browser `Origin`. The API also sets security headers, avoids caching authenticated responses, and uses server timeouts. Monitoring workers reject private, loopback, link-local, and carrier-grade NAT destinations to reduce SSRF risk.

For internet deployment, put the frontend and `/api` behind one HTTPS origin (or carefully configure same-site cookies), set `APP_ENV=production`, set `COOKIE_SECURE=true`, set `CORS_ORIGIN` to the exact public origin, and provide a unique `JWT_SECRET` with at least 32 characters. Keep PostgreSQL and Redis private; configure non-default database credentials and managed backups. Put TLS and frontend security headers (including Content-Security-Policy) on the reverse proxy or frontend host. Never use `.env.example` values as production secrets. The Compose file is a local-development stack, not a complete production deployment manifest.

This hardening does not yet include email verification, password reset, MFA, account/session management UI, or a full audit log. Add and review those before treating GoMonitor as a public multi-tenant SaaS.
