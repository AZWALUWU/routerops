# RouterOps

MikroTik RouterOS log analyzer and hardening-script generator. A React SPA served by a single Cloudflare Worker, with a Hono API and D1 for shareable audit reports.

![RouterOps home](docs/home.png)

## What it does

- **Analyze RouterOS logs.** Paste the output of `/log print` (up to 300 KB) and get a report:
  - totals: lines read, recognized lines, skipped lines, PPPoE failures, management login failures, firewall drops, unique source addresses
  - PPPoE failures grouped by account
  - failed management logins grouped by source IP, with the usernames tried
  - firewall-dropped sources, ranked
  - hourly timeline of the three event types (last 24 buckets)
  - ranked block candidates (auth failures weigh 10× a firewall hit)
  - short plain-English findings with severity, including a "no failures found" result for clean logs
- **Generate a hardening script.** Router name, WAN interface, LAN subnet, remote-management toggle, IP/CIDR blocklist and optional backup email produce a commented RouterOS v7 `.rsc` script:
  - disables telnet/FTP/plain HTTP/API legacy services, binds SSH and WinBox to the LAN subnet
  - turns off neighbour discovery
  - adds a `routerops-blocked` address list and input-chain rules (established/invalid, blocklist drop with logging, LAN management accept, throttled ICMP, optional throttled remote management, WAN drop with logging)
  - adds a daily 02:00 backup scheduler with an optional email copy
- **Share a report.** A saved audit gets a 10-character id and a `/a/<id>` link. Reports are kept for 30 days and swept opportunistically; saved audits are capped at 30 per IP per day.

![Analysis report](docs/analysis.png)
![Shared report](docs/shared.png)
![Hardening generator](docs/hardening.png)

## Stack

- React 19, Vite 8, Tailwind CSS v4, TypeScript (strict), Zod 4
- Hono on Cloudflare Workers, D1 (`routerops-db`)
- Static assets served by the same Worker (`assets.directory: ./dist`, SPA fallback, API handled first)

Everything fits on Cloudflare's free plan: one Worker, one small D1 database, no paid products, no server to run.

## API

| Method | Path | Notes |
| --- | --- | --- |
| `GET` | `/api/health` | `{ ok: true }` |
| `POST` | `/api/audits` | `{ log, title? }` → `201 { id, report }`. 30 saved audits/day per hashed IP; 30-day retention |
| `GET` | `/api/audits/:id` | `{ id, createdAt, report }`, or `404` when expired/unknown |
| `POST` | `/api/scripts` | `{ routerName, wanInterface, lanSubnet, allowRemoteManagement, blocklist[], backupEmail? }` → `{ script }` |

Log analysis and script generation are pure functions in `shared/` — no router connection, credentials, or network access needed. The app reports what the pasted log shows and never claims to know a router's live state.

## Local development

```bash
npm install
npx wrangler d1 migrations apply routerops-db --local   # creates .wrangler/state
npm run dev          # Vite on http://localhost:5173, proxies /api to 127.0.0.1:8787
npm run preview      # Worker + built assets on http://127.0.0.1:8787 (needs npm run build first)
```

For the production-like local server:

```bash
npm run build
npm run preview
```

## Tests

```bash
npm test
```

- `tests/logs.test.mjs` — parser unit tests against `shared/logs.ts` (Node type stripping, no bundler)
- `tests/script.test.mjs` — script generator unit tests
- `tests/integration.test.mjs` — spawns `wrangler dev` on a temporary port and a fresh D1 file, then tests validation, saving, sharing, retention fields, the 429 quota path and SPA routes over real HTTP

## Deploy

Deployed at <https://routerops.app-test2.workers.dev> (single Worker + `routerops-db` D1 database).

```bash
npx wrangler login
npm run db:migrate:remote   # applies migrations to the existing remote routerops-db
npm run deploy
```

Re-creating from scratch: `npx wrangler d1 create routerops-db`, put the printed `database_id` into `wrangler.jsonc`, then migrate and deploy.

## Limits and notes

- Paste only logs you are allowed to share; saved reports are visible to anyone who has the 10-character link until they expire. IP addresses are stored as truncated hashes for rate limiting only.
- Saved-audit quota is per IP per UTC day. Unsaved analysis is computed without writing to D1.
- The generator prints a script for review; it does not push config to a router. Import it from a console session you can recover.
- The current `wrangler.jsonc` already points at the `routerops-db` D1 database (`41506d56-312e-4be1-90e0-22e1f23bc0aa`).
- On some Indonesian ISPs (e.g. XL Axiata) `*.workers.dev` is DNS-blocked to a `blockpage.xlaxiata.id` record; switch the resolver or put the Worker on a custom domain to open it from those networks.
