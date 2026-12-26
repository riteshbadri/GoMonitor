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

For internet deployment, use the EC2 Compose file below. It serves the built frontend and `/api` from one HTTPS origin. Never use `.env.example` secrets in production.

## Deploy on one EC2 instance

This deployment uses ports 80/443 for the app, a persistent PostgreSQL data volume, and private PostgreSQL/Redis networking. PostgreSQL uses a self-signed certificate with `verify-full` on the Compose network. HTTPS uses a publicly trusted, short-lived Let's Encrypt IP certificate; it expires after about six days and renews automatically through Certbot. Keep the instance public IPv4 stable while using the certificate.

### 1. Launch and secure the instance

In the AWS console, choose an Ubuntu LTS EC2 instance eligible under the offers shown for your account and region. Before launching, check the current EC2, EBS storage, and public IPv4 prices and your account's remaining free allowance in AWS Billing. Do not proceed if the displayed cost is not acceptable. Use a small instance with enough memory for PostgreSQL, Redis, and the Go services.

Create a security group with inbound TCP 22 restricted to your current public IP (`your-ip/32`), and TCP 80 and 443 from `0.0.0.0/0` (and `::/0` only if IPv6 is configured). Do not add inbound rules for 5432 or 6379. Attach a key pair and keep the private key private.

### 2. Install Docker and transfer the project

SSH into the instance, then install Docker Engine and the Compose plugin using Docker's current Ubuntu instructions. Add your login user to the `docker` group, sign out and back in, and confirm `docker compose version` works.

Clone the repository into a directory such as `~/gomonitor` (or transfer the project there), then:

```bash
cd ~/gomonitor
cp .env.example .env
chmod 600 .env
```

Edit `.env` and set `PUBLIC_IP` to the instance's public IPv4. Generate independent secrets, for example with `openssl rand -hex 32` for `JWT_SECRET`, `POSTGRES_PASSWORD`, and `REDIS_PASSWORD`; use at least 32, 32, and 24 characters respectively. Hex output is safe in the database URL. Keep `.env` only on the server.

### 3. Create the private PostgreSQL TLS certificate

From the repository root on EC2:

```bash
mkdir -p deploy/certs/postgres
openssl req -x509 -newkey rsa:3072 -sha256 -days 3650 -nodes \
  -keyout deploy/certs/postgres/server.key \
  -out deploy/certs/postgres/server.crt \
  -subj '/CN=postgres' -addext 'subjectAltName=DNS:postgres'
chmod 600 deploy/certs/postgres/server.key
chmod 644 deploy/certs/postgres/server.crt
sudo chown 70:70 deploy/certs/postgres/server.key deploy/certs/postgres/server.crt
```

The self-signed server certificate is also the CA file used by the app clients. The ownership change lets the PostgreSQL Alpine container (UID 70) read its key. The private key stays on the instance and is mounted read-only into the services that need it.

### 4. Issue the public HTTPS certificate and start the stack

First start only PostgreSQL and Redis. Then request the IP certificate with Certbot's standalone HTTP challenge (port 80 must be reachable from the internet):

```bash
docker compose -f docker-compose.ec2.yml up -d postgres redis
docker compose -f docker-compose.ec2.yml run --rm --no-deps -p 80:80 \
  --entrypoint certbot certbot-renew certonly --non-interactive \
  --agree-tos --register-unsafely-without-email --preferred-profile shortlived \
  --standalone --ip-address YOUR_PUBLIC_IPV4
```

Replace `YOUR_PUBLIC_IPV4` with the same value as `PUBLIC_IP`. Then build and start all services:

```bash
docker compose -f docker-compose.ec2.yml up -d --build
docker compose -f docker-compose.ec2.yml ps -a
```

The migration runs before the API and background services. After the app is healthy, switch Certbot's saved renewal method to the app's HTTP challenge directory and verify it against the staging server:

```bash
docker compose -f docker-compose.ec2.yml exec certbot-renew certbot reconfigure \
  --cert-name YOUR_PUBLIC_IPV4 --preferred-profile shortlived \
  --webroot --webroot-path /var/www/acme --ip-address YOUR_PUBLIC_IPV4
```

The renewal service checks every 12 hours. The Go API reloads the certificate from disk for new TLS connections, so it does not need a restart after renewal. Certbot IP certificates are short-lived; keep the renewal service running and check its logs regularly.

### 5. Verify and operate

Open `https://YOUR_PUBLIC_IPV4` from another device. Confirm the browser shows a trusted certificate, register an account, log in, and add a monitor. Check `/healthz` at the same origin. For Google sign-in, configure the OAuth client's callback as `https://YOUR_PUBLIC_IPV4/api/v1/auth/google/callback` and set the three `GOOGLE_*` values in `.env` before recreating services.

```bash
# Start / update
docker compose -f docker-compose.ec2.yml up -d --build
# Stop (named data volumes remain)
docker compose -f docker-compose.ec2.yml down
# Restart services
docker compose -f docker-compose.ec2.yml restart
# Follow service logs
docker compose -f docker-compose.ec2.yml logs -f app scheduler processor worker
# Check every container, including one-shot migration status
docker compose -f docker-compose.ec2.yml ps -a
```

PostgreSQL and Redis data persist in named volumes across container and instance restarts. `docker compose down -v` deletes those volumes; do not use it if you need the data.

This hardening does not yet include email verification, password reset, MFA, account/session management UI, or a full audit log. Add and review those before treating GoMonitor as a public multi-tenant SaaS.
