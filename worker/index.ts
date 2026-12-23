import { Hono } from 'hono'
import { z } from 'zod'
import { analyzeLogs } from '../shared/logs'
import { generateScript } from '../shared/script'

type Bindings = { DB: D1Database }
const app = new Hono<{ Bindings: Bindings }>()

const DAILY_AUDIT_LIMIT = 30
const AUDIT_RETENTION_DAYS = 30
const MAX_LOG_BYTES = 300_000

const auditSchema = z.object({
  log: z.string().min(1).max(MAX_LOG_BYTES),
  title: z.string().max(80).optional(),
})

const ipOrCidr = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\/(?:3[0-2]|[12]?\d))?$/
const scriptSchema = z.object({
  routerName: z.string().trim().regex(/^[A-Za-z0-9 ._-]{1,32}$/),
  wanInterface: z.string().trim().regex(/^[A-Za-z0-9._-]{1,32}$/),
  lanSubnet: z.string().trim().regex(ipOrCidr),
  allowRemoteManagement: z.boolean(),
  blocklist: z.array(z.string().trim().regex(ipOrCidr)).max(50),
  backupEmail: z.string().trim().email().max(254).optional().or(z.literal('')),
})

const base36 = (bytes: Uint8Array) => [...bytes].map(b => (b % 36).toString(36)).join('')
const idFor = (length: number) => {
  const bytes = crypto.getRandomValues(new Uint8Array(length))
  return base36(bytes)
}

async function hashIp(ip: string) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`routerops:${ip}`))
  return [...new Uint8Array(digest)].slice(0, 8).map(b => b.toString(16).padStart(2, '0')).join('')
}

app.get('/api/health', c => c.json({ ok: true }))

app.post('/api/audits', async c => {
  const parsed = auditSchema.safeParse(await c.req.json().catch(() => null))
  if (!parsed.success) return c.json({ error: 'Paste a RouterOS log (max 300 KB) and keep the title under 80 characters.' }, 400)

  const ip = await hashIp(c.req.header('CF-Connecting-IP') ?? 'local')
  const day = new Date().toISOString().slice(0, 10)
  const quota = await c.env.DB.prepare(
    'INSERT INTO audit_quota (ip_hash, day, count) VALUES (?, ?, 1) ON CONFLICT(ip_hash, day) DO UPDATE SET count = count + 1 WHERE count < ? RETURNING count',
  ).bind(ip, day, DAILY_AUDIT_LIMIT).first<{ count: number }>()
  if (!quota) return c.json({ error: 'Daily limit for saved reports reached. Try again tomorrow or keep the report unsaved.' }, 429)

  const report = analyzeLogs(parsed.data.log, parsed.data.title)
  const id = idFor(10)
  const now = Date.now()
  await c.env.DB.batch([
    c.env.DB.prepare('INSERT INTO audits (id, title, report_json, created_at) VALUES (?, ?, ?, ?)').bind(id, report.title, JSON.stringify(report), now),
    c.env.DB.prepare('DELETE FROM audits WHERE created_at < ?').bind(now - AUDIT_RETENTION_DAYS * 86_400_000),
    c.env.DB.prepare('DELETE FROM audit_quota WHERE day < ?').bind(new Date(now - 2 * 86_400_000).toISOString().slice(0, 10)),
  ])
  return c.json({ id, report }, 201)
})

app.get('/api/audits/:id', async c => {
  const id = c.req.param('id')
  if (!/^[a-z0-9]{10}$/.test(id)) return c.json({ error: 'Report not found.' }, 404)
  const row = await c.env.DB.prepare('SELECT report_json, created_at FROM audits WHERE id = ?').bind(id).first<{ report_json: string; created_at: number }>()
  if (!row) return c.json({ error: 'Report not found or expired.' }, 404)
  return c.json({ id, createdAt: row.created_at, report: JSON.parse(row.report_json) })
})

app.post('/api/scripts', async c => {
  const parsed = scriptSchema.safeParse(await c.req.json().catch(() => null))
  if (!parsed.success) return c.json({ error: 'Check the fields: router name, WAN interface, LAN subnet, and IP/CIDR blocklist entries must be valid.' }, 400)
  const { backupEmail, ...rest } = parsed.data
  return c.json({ script: generateScript({ ...rest, backupEmail: backupEmail || undefined }) })
})

app.onError((error, c) => {
  console.error(error)
  return c.json({ error: 'Request failed. Please try again.' }, 500)
})

app.notFound(c => c.json({ error: 'Not found.' }, 404))

export default app
