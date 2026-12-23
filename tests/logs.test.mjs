import assert from 'node:assert/strict'
import { analyzeLogs } from '../shared/logs.ts'
import { SAMPLE_LOG } from '../shared/sample.ts'

const report = analyzeLogs(SAMPLE_LOG, '  Sample review  ')
assert.equal(report.title, 'Sample review')
assert.deepEqual(report.stats, {
  lines: 26, parsed: 25, unrecognized: 1,
  pppoeFailures: 4, authFailures: 5, firewallDrops: 9, uniqueSources: 3,
})
assert.deepEqual(report.pppoeFailures, [
  { user: 'sari_net', failures: 2 },
  { user: 'andi_home', failures: 1 },
  { user: 'budi_warung', failures: 1 },
])
assert.deepEqual(report.authFailures.map(r => [r.ip, r.attempts]), [
  ['45.13.201.77', 3],
  ['185.220.101.4', 2],
])
assert.deepEqual(report.authFailures[0].users.sort(), ['admin', 'support'])
assert.deepEqual(report.firewallSources.map(r => [r.ip, r.hits]), [
  ['45.13.201.77', 5],
  ['185.220.101.4', 3],
  ['103.94.16.20', 1],
])
assert.deepEqual(report.blockCandidates, ['45.13.201.77', '185.220.101.4', '103.94.16.20'])
assert.equal(report.timeline.length, 2)
assert.deepEqual(report.timeline[0], { bucket: 'dec/23 08:00', pppoe: 2, auth: 5, firewall: 7 })
assert.deepEqual(report.timeline[1], { bucket: 'dec/23 09:00', pppoe: 2, auth: 0, firewall: 2 })
assert.ok(report.findings.some(f => f.severity === 'high' && /5 failed management logins/.test(f.title)))
assert.ok(report.findings.some(f => /4 PPPoE authentication failures/.test(f.title)))
assert.ok(report.findings.some(f => /9 packets dropped/.test(f.title)))

// ISO dates, IPv6 sources, and a log with no events.
const iso = analyzeLogs(`2026-12-23 09:00:00 firewall,info input: in:ether1, proto TCP (SYN), 2001:db8::9:51111->203.0.113.10:22, len 60
2026-12-23 09:05:00 pppoe,ppp,error pppoe-out1: <user1>: authentication failed: user not found
2026-12-23 09:06:00 system,error,critical login failure for user admin from 2001:db8::9 via ssh`)
assert.equal(iso.stats.parsed, 3)
assert.equal(iso.stats.firewallDrops, 1)
assert.equal(iso.stats.pppoeFailures, 1)
assert.equal(iso.stats.authFailures, 1)
assert.deepEqual(iso.firewallSources[0], { ip: '2001:db8::9', hits: 1 })
assert.deepEqual(iso.blockCandidates, ['2001:db8::9'])
assert.deepEqual(iso.timeline, [{ bucket: '2026-12-23 09:00', pppoe: 1, auth: 1, firewall: 1 }])

const empty = analyzeLogs('hello world\n\nnot a router log')
assert.equal(empty.stats.parsed, 0)
assert.equal(empty.stats.unrecognized, 2)
assert.equal(empty.findings[0].severity, 'info')
assert.equal(analyzeLogs('').stats.lines, 0)

// Many buckets are capped at the latest 24.
const long = Array.from({ length: 40 }, (_, h) => `dec/23 ${String(h % 24).padStart(2, '0')}:00:00 system,error,critical login failure for user admin from 10.0.0.${h} via ssh`).join('\n')
assert.equal(analyzeLogs(long).timeline.length, 24)

console.log('RouterOps log analysis checks passed')

