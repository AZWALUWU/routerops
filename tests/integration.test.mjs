import assert from 'node:assert/strict'
import { spawn, spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, writeFileSync } from 'node:fs'
import { setTimeout as delay } from 'node:timers/promises'
import { SAMPLE_LOG } from '../shared/sample.ts'

const wrangler = 'node_modules/wrangler/bin/wrangler.js'
if (!existsSync('dist/index.html')) {
  mkdirSync('dist', { recursive: true })
  writeFileSync('dist/index.html', '<!doctype html><title>RouterOps</title>')
}

const migrate = spawnSync(process.execPath, [wrangler, 'd1', 'migrations', 'apply', 'routerops-db', '--local'], { stdio: 'inherit' })
assert.equal(migrate.status, 0, 'local D1 migrations apply')

const port = 8799 + Math.floor(Math.random() * 1000)
const child = spawn(process.execPath, [wrangler, 'dev', '--ip', '127.0.0.1', '--port', String(port)], { stdio: 'ignore' })
const base = `http://127.0.0.1:${port}`
const json = (body) => ({ method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) })

try {
  let ready = false
  for (let i = 0; i < 60; i++) {
    try { const r = await fetch(`${base}/api/health`); ready = r.ok; if (ready) break } catch { await delay(500) }
  }
  assert.ok(ready, 'Worker dev server starts')

  let response = await fetch(`${base}/api/scripts`, json({ routerName: 'noc-01', wanInterface: 'ether1', lanSubnet: '10.10.0.0/24', allowRemoteManagement: false, blocklist: ['203.0.113.9'] }))
  assert.equal(response.status, 200, await response.clone().text())
  const { script } = await response.json()
  assert.match(script, /add list=routerops-blocked address="203\.0\.113\.9"/)

  response = await fetch(`${base}/api/scripts`, json({ routerName: 'bad"name', wanInterface: 'ether1', lanSubnet: '10.10.0.0/24', allowRemoteManagement: false, blocklist: [] }))
  assert.equal(response.status, 400)
  response = await fetch(`${base}/api/scripts`, json({ routerName: 'ok', wanInterface: 'ether1', lanSubnet: 'not-a-subnet', allowRemoteManagement: false, blocklist: [] }))
  assert.equal(response.status, 400)
  response = await fetch(`${base}/api/scripts`, json({ routerName: 'ok', wanInterface: 'ether1', lanSubnet: '10.10.0.0/24', allowRemoteManagement: false, blocklist: ['1.2.3.4; /system reboot'] }))
  assert.equal(response.status, 400)

  response = await fetch(`${base}/api/audits`, json({ log: SAMPLE_LOG, title: 'Integration run' }))
  assert.equal(response.status, 201, await response.clone().text())
  const created = await response.json()
  assert.match(created.id, /^[a-z0-9]{10}$/)
  assert.equal(created.report.stats.authFailures, 5)
  assert.equal(created.report.title, 'Integration run')

  response = await fetch(`${base}/api/audits/${created.id}`)
  assert.equal(response.status, 200)
  const fetched = await response.json()
  assert.equal(fetched.report.stats.firewallDrops, 9)
  assert.ok(fetched.createdAt > 0)

  assert.equal((await fetch(`${base}/api/audits/zzzzzzzzzz`)).status, 404)
  response = await fetch(`${base}/api/audits`, json({ log: '', title: 'x' }))
  assert.equal(response.status, 400)

  response = await fetch(`${base}/`)
  assert.equal(response.status, 200)
  assert.match(await response.text(), /RouterOps/)
  response = await fetch(`${base}/a/${created.id}`)
  assert.equal(response.status, 200)

  console.log('RouterOps API integration checks passed')
} finally {
  child.kill()
}

