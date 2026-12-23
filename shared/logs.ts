export type Severity = 'high' | 'medium' | 'low' | 'info'

export type TimelinePoint = { bucket: string; pppoe: number; auth: number; firewall: number }

export type AuditReport = {
  version: 1
  title: string
  generatedAt: string
  stats: {
    lines: number
    parsed: number
    unrecognized: number
    pppoeFailures: number
    authFailures: number
    firewallDrops: number
    uniqueSources: number
  }
  pppoeFailures: { user: string; failures: number }[]
  authFailures: { ip: string; attempts: number; users: string[] }[]
  firewallSources: { ip: string; hits: number }[]
  timeline: TimelinePoint[]
  blockCandidates: string[]
  findings: { severity: Severity; title: string; detail: string }[]
}

const linePattern = /^((?:[A-Za-z]{3}\/\d{2}|\d{4}-\d{2}-\d{2})\s+)?(\d{2}:\d{2}:\d{2})\s+([a-z0-9-]+(?:,[a-z0-9-]+)*)\s+(.*)$/i
const pppoeLoginPattern = /<([^>]+)>\s+logged in(?:\s*,\s*([0-9a-fA-F:.]+))?/i
const pppoeFailPatterns = [
  /<([^>]+)>[:\s]+authentication failed(?:\s*[:\-]\s*(.*))?/i,
  /user\s+<([^>]+)>\s+authentication failed(?:\s*[:\-]\s*(.*))?/i,
  /authentication failed\s+for user\s+(\S+)/i,
]
const authFailPattern = /login failure for user (\S+) from ([0-9a-fA-F:.]+) via (\S+)/i
const firewallPattern = /proto\s+([A-Za-z0-9]+)(?:\s*\([^)]*\))?,\s*([0-9a-fA-F:.]+):(\d+)->([0-9a-fA-F:.]+):(\d+)/i

const increment = <K>(map: Map<K, number>, key: K, by = 1) => map.set(key, (map.get(key) ?? 0) + by)
const top = <K>(map: Map<K, number>, limit: number): [K, number][] =>
  [...map.entries()].sort((a, b) => b[1] - a[1] || String(a[0]).localeCompare(String(b[0]))).slice(0, limit)

export function analyzeLogs(raw: string, title = 'RouterOS log analysis'): AuditReport {
  const lines = raw.split(/\r?\n/).map(l => l.trim()).filter(Boolean)
  let parsed = 0
  let pppoeFailureCount = 0
  let authFailureCount = 0
  let firewallDropCount = 0

  const pppoeByUser = new Map<string, number>()
  const authByIp = new Map<string, number>()
  const authUsersByIp = new Map<string, Set<string>>()
  const firewallByIp = new Map<string, number>()
  const timeline = new Map<string, TimelinePoint>()

  const bucketFor = (datePart: string | undefined, time: string) => `${datePart?.trim() ?? 'log'} ${time.slice(0, 2)}:00`
  const point = (bucket: string) => {
    let p = timeline.get(bucket)
    if (!p) { p = { bucket, pppoe: 0, auth: 0, firewall: 0 }; timeline.set(bucket, p) }
    return p
  }

  for (const line of lines) {
    const match = line.match(linePattern)
    if (!match) continue
    parsed++
    const [, datePart, time, topicsRaw, msg] = match
    const topics = topicsRaw.toLowerCase()
    const bucket = bucketFor(datePart, time)

    if (topics.includes('ppp')) {
      if (pppoeLoginPattern.test(msg)) continue
      for (const pattern of pppoeFailPatterns) {
        const fail = msg.match(pattern)
        if (!fail) continue
        pppoeFailureCount++
        increment(pppoeByUser, fail[1])
        point(bucket).pppoe++
        break
      }
      continue
    }

    if (topics.includes('system')) {
      const fail = msg.match(authFailPattern)
      if (!fail) continue
      const [, user, ip] = fail
      authFailureCount++
      increment(authByIp, ip)
      const users = authUsersByIp.get(ip) ?? new Set<string>()
      users.add(user)
      authUsersByIp.set(ip, users)
      point(bucket).auth++
      continue
    }

    if (topics.includes('firewall')) {
      const hit = msg.match(firewallPattern)
      if (!hit) continue
      const [, , srcIp] = hit
      firewallDropCount++
      increment(firewallByIp, srcIp)
      point(bucket).firewall++
    }
  }

  const uniqueSources = new Set([...authByIp.keys(), ...firewallByIp.keys()]).size

  const scores = new Map<string, number>()
  for (const [ip, attempts] of authByIp) increment(scores, ip, attempts * 10)
  for (const [ip, hits] of firewallByIp) increment(scores, ip, hits)
  const blockCandidates = top(scores, 20).map(([ip]) => ip)

  const pppoeFailures = top(pppoeByUser, 10).map(([user, failures]) => ({ user, failures }))
  const authFailures = [...authByIp.entries()]
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .slice(0, 10)
    .map(([ip, attempts]) => ({ ip, attempts, users: [...(authUsersByIp.get(ip) ?? [])].slice(0, 5) }))
  const firewallSources = top(firewallByIp, 10).map(([ip, hits]) => ({ ip, hits }))

  const findings: AuditReport['findings'] = []
  if (authFailureCount > 0) {
    const worst = authFailures[0]
    findings.push({
      severity: 'high',
      title: `${authFailureCount} failed management login${authFailureCount === 1 ? '' : 's'}`,
      detail: `From ${authByIp.size} source address${authByIp.size === 1 ? '' : 'es'}. Busiest: ${worst.ip} (${worst.attempts}x, users: ${worst.users.join(', ')}). Restrict management services to your LAN and rate-limit the rest.`,
    })
  }
  if (authByIp.size > 0 && [...authByIp.values()].some(n => n >= 3)) {
    findings.push({
      severity: 'high',
      title: 'Repeated guessing from the same address',
      detail: 'At least one address tried several usernames or passwords. Add it to the routerops-blocked address list using the hardening script.',
    })
  }
  if (pppoeFailureCount > 0) {
    const worst = pppoeFailures[0]
    findings.push({
      severity: 'medium',
      title: `${pppoeFailureCount} PPPoE authentication failure${pppoeFailureCount === 1 ? '' : 's'}`,
      detail: `Top account: ${worst.user} (${worst.failures}x). Usually a wrong password, an expired plan, or a stuck session on the customer side — check the account before resetting the secret.`,
    })
  }
  if (firewallDropCount > 0) {
    findings.push({
      severity: 'medium',
      title: `${firewallDropCount} packets dropped by the firewall`,
      detail: `From ${firewallByIp.size} source address${firewallByIp.size === 1 ? '' : 'es'}. Top: ${firewallSources[0].ip} (${firewallSources[0].hits} hits). Add the top sources to routerops-blocked to quiet the logs.`,
    })
  }
  if (findings.length === 0) {
    findings.push({
      severity: 'info',
      title: parsed > 0 ? 'No failures or drops found' : 'No RouterOS log lines recognized',
      detail: parsed > 0
        ? 'Credentials worked and the firewall stayed quiet in this capture. Keep logging enabled on drop rules so the next review has data.'
        : 'Paste the output of /log print (or an exported .txt log). Each line needs a time, topics, and message, for example "dec/23 10:15:22 pppoe,ppp,error ...".',
    })
  }
  const unrecognized = lines.length - parsed
  if (unrecognized > 0 && parsed > 0) {
    findings.push({
      severity: 'low',
      title: `${unrecognized} line${unrecognized === 1 ? '' : 's'} skipped`,
      detail: 'Those lines are not in RouterOS log format (headers, blank separators, or exported text). They were ignored.',
    })
  }

  return {
    version: 1,
    title: title.trim().slice(0, 80) || 'RouterOS log analysis',
    generatedAt: new Date().toISOString(),
    stats: {
      lines: lines.length,
      parsed,
      unrecognized,
      pppoeFailures: pppoeFailureCount,
      authFailures: authFailureCount,
      firewallDrops: firewallDropCount,
      uniqueSources,
    },
    pppoeFailures,
    authFailures,
    firewallSources,
    timeline: [...timeline.values()].slice(-24),
    blockCandidates,
    findings,
  }
}
