import { useEffect, useState, type FormEvent, type MouseEvent, type ReactNode } from 'react'
import { analyzeLogs, type AuditReport, type Severity } from '../shared/logs'
import { SAMPLE_LOG } from '../shared/sample'

type Navigate = (to: string) => void

async function api<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, { headers: { 'content-type': 'application/json' }, ...init })
  const data = await res.json().catch(() => ({}))
  if (!res.ok) throw new Error((data as { error?: string }).error ?? 'Request failed. Please try again.')
  return data as T
}

function usePath() {
  const [path, setPath] = useState(() => window.location.pathname)
  useEffect(() => {
    const onPop = () => setPath(window.location.pathname)
    window.addEventListener('popstate', onPop)
    return () => window.removeEventListener('popstate', onPop)
  }, [])
  const navigate = (to: string) => {
    window.history.pushState({}, '', to)
    setPath(to)
    window.scrollTo(0, 0)
  }
  return [path, navigate] as const
}

function CopyButton({ text, label = 'Copy' }: { text: string; label?: string }) {
  const [copied, setCopied] = useState(false)
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text)
      setCopied(true)
      window.setTimeout(() => setCopied(false), 1800)
    } catch {
      setCopied(false)
    }
  }
  return (
    <button type="button" className="btn text-sm" onClick={copy}>
      {copied ? 'Copied' : label}
    </button>
  )
}

const severityStyle: Record<Severity, string> = {
  high: 'border-[#e3b3a7] bg-[#f7ded8] text-brick',
  medium: 'border-[#e6cb97] bg-[#f8e9cf] text-amber',
  low: 'border-[#bcd1c4] bg-[#e4ede7] text-forest',
  info: 'border-[#c9cfd4] bg-[#e9ecee] text-muted',
}

function Stat({ label, value, detail }: { label: string; value: string | number; detail?: string }) {
  return (
    <div className="card px-4 py-3.5">
      <div className="text-[.68rem] font-bold uppercase tracking-[.09em] text-muted">{label}</div>
      <div className="mt-1 font-mono text-[1.65rem] leading-none font-bold text-ink">{value}</div>
      {detail && <div className="mt-1.5 text-xs text-muted">{detail}</div>}
    </div>
  )
}

function DataTable({ head, rows, empty }: { head: string[]; rows: (string | number)[][]; empty: string }) {
  if (rows.length === 0) return <p className="rounded-lg border border-dashed border-line px-3 py-5 text-sm text-muted">{empty}</p>
  return (
    <div className="overflow-x-auto rounded-lg border border-line bg-white/50">
      <table className="w-full border-collapse text-left text-sm">
        <thead>
          <tr className="border-b border-line text-[.68rem] uppercase tracking-[.08em] text-muted">
            {head.map(h => <th key={h} className="px-3 py-2.5 font-bold whitespace-nowrap">{h}</th>)}
          </tr>
        </thead>
        <tbody>
          {rows.map((row, i) => (
            <tr key={i} className="border-b border-line/70 last:border-0">
              {row.map((cell, j) => (
                <td key={j} className={`px-3 py-2.5 align-top ${j === 0 ? 'font-mono text-[13px] font-semibold' : 'text-ink/90'}`}>{cell}</td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

function Timeline({ points }: { points: AuditReport['timeline'] }) {
  if (points.length === 0) return null
  const totals = points.map(p => p.pppoe + p.auth + p.firewall)
  const max = Math.max(1, ...totals)
  return (
    <div>
      <div className="flex h-36 items-end gap-1.5 overflow-x-auto border-b border-line pb-0">
        {points.map((p, i) => {
          const total = totals[i]
          return (
            <div key={p.bucket} className="flex h-full min-w-[22px] flex-1 flex-col justify-end gap-1" title={`${p.bucket} — PPPoE failures: ${p.pppoe}, login failures: ${p.auth}, firewall drops: ${p.firewall}`}>
              <div className="flex w-full flex-col justify-end overflow-hidden rounded-t-[3px]" style={{ height: `${Math.max(total === 0 ? 0 : 6, (total / max) * 100)}%` }} aria-hidden="true">
                {p.firewall > 0 && <div className="w-full bg-forest/35" style={{ flexGrow: p.firewall }} />}
                {p.auth > 0 && <div className="w-full bg-brick" style={{ flexGrow: p.auth }} />}
                {p.pppoe > 0 && <div className="w-full bg-amber" style={{ flexGrow: p.pppoe }} />}
              </div>
            </div>
          )
        })}
      </div>
      <div className="mt-1.5 flex gap-1.5 overflow-x-auto">
        {points.map(p => (
          <div key={p.bucket} className="min-w-[22px] flex-1 text-center font-mono text-[10px] text-muted">{p.bucket.slice(-8, -3)}</div>
        ))}
      </div>
      <div className="mt-3 flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted">
        <span className="inline-flex items-center gap-1.5"><i className="inline-block h-2.5 w-2.5 rounded-[2px] bg-amber" />PPPoE failures</span>
        <span className="inline-flex items-center gap-1.5"><i className="inline-block h-2.5 w-2.5 rounded-[2px] bg-brick" />Failed logins</span>
        <span className="inline-flex items-center gap-1.5"><i className="inline-block h-2.5 w-2.5 rounded-[2px] bg-forest/35" />Firewall drops</span>
      </div>
      <table className="sr-only">
        <caption>Events per hour</caption>
        <thead><tr><th>Hour</th><th>PPPoE failures</th><th>Failed logins</th><th>Firewall drops</th></tr></thead>
        <tbody>
          {points.map(p => <tr key={p.bucket}><td>{p.bucket}</td><td>{p.pppoe}</td><td>{p.auth}</td><td>{p.firewall}</td></tr>)}
        </tbody>
      </table>
    </div>
  )
}

function ReportView({ report, footer }: { report: AuditReport; footer?: ReactNode }) {
  const { stats } = report
  return (
    <div className="space-y-5">
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
        <Stat label="Lines parsed" value={stats.parsed} detail={`${stats.unrecognized} unrecognized of ${stats.lines} lines`} />
        <Stat label="PPPoE failures" value={stats.pppoeFailures} detail="Customer-side auth problems" />
        <Stat label="Failed logins" value={stats.authFailures} detail="Router management access" />
        <Stat label="Firewall drops" value={stats.firewallDrops} detail="Blocked inbound packets" />
        <Stat label="Source IPs" value={stats.uniqueSources} detail="Unique addresses seen" />
      </div>

      {stats.parsed === 0 && (
        <div className="rounded-lg border border-[#e6cb97] bg-[#f8e9cf] px-4 py-3 text-sm text-ink">
          No RouterOS lines were recognized. Paste the output of <code className="mono">/log print</code> — each line should look like <code className="mono">dec/23 08:20:05 pppoe,ppp,error ...</code>. Try “Load sample log” to see a working input.
        </div>
      )}

      <section className="card p-4 sm:p-5">
        <h3 className="mb-3 font-display text-xl font-bold tracking-tight">Findings</h3>
        <ul className="space-y-2.5">
          {report.findings.map((f, i) => (
            <li key={i} className="flex flex-col gap-1.5 rounded-lg border border-line bg-white/50 px-3.5 py-3 sm:flex-row sm:gap-3">
              <span className={`h-fit w-fit shrink-0 rounded-full border px-2 py-0.5 text-[.65rem] font-bold uppercase tracking-[.08em] ${severityStyle[f.severity]}`}>{f.severity}</span>
              <div>
                <div className="text-sm font-bold">{f.title}</div>
                <p className="mt-0.5 text-sm leading-relaxed text-muted">{f.detail}</p>
              </div>
            </li>
          ))}
        </ul>
      </section>

      <div className="grid gap-5 lg:grid-cols-2">
        <section className="card p-4 sm:p-5">
          <h3 className="mb-3 font-display text-xl font-bold tracking-tight">PPPoE failures by account</h3>
          <DataTable head={['Account', 'Failures']} rows={report.pppoeFailures.map(r => [r.user, r.failures])} empty="No PPPoE authentication failures in this capture." />
        </section>
        <section className="card p-4 sm:p-5">
          <h3 className="mb-3 font-display text-xl font-bold tracking-tight">Management login failures by source</h3>
          <DataTable head={['Source IP', 'Attempts', 'Usernames tried']} rows={report.authFailures.map(r => [r.ip, r.attempts, r.users.join(', ')])} empty="No failed management logins in this capture." />
        </section>
        <section className="card p-4 sm:p-5">
          <h3 className="mb-3 font-display text-xl font-bold tracking-tight">Firewall drops by source</h3>
          <DataTable head={['Source IP', 'Drops']} rows={report.firewallSources.map(r => [r.ip, r.hits])} empty="No firewall drop logs in this capture." />
        </section>
        <section className="card p-4 sm:p-5">
          <h3 className="mb-3 font-display text-xl font-bold tracking-tight">Activity by hour</h3>
          <Timeline points={report.timeline} />
        </section>
      </div>

      {report.blockCandidates.length > 0 && (
        <section className="card p-4 sm:p-5">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="font-display text-xl font-bold tracking-tight">Suggested blocklist</h3>
              <p className="text-sm text-muted">Busiest sources, ordered by failed logins then firewall drops. Paste into the Hardening tab.</p>
            </div>
            <CopyButton text={report.blockCandidates.join('\n')} label="Copy all" />
          </div>
          <div className="flex flex-wrap gap-2">
            {report.blockCandidates.map(ip => <code key={ip} className="mono rounded-md border border-line bg-white/60 px-2.5 py-1 text-[13px]">{ip}</code>)}
          </div>
        </section>
      )}

      {footer}
    </div>
  )
}

function AnalyzeIcon() {
  return <svg aria-hidden="true" viewBox="0 0 20 20" className="h-4 w-4" fill="none" stroke="currentColor" strokeWidth="1.8"><circle cx="9" cy="9" r="5.5" /><path d="m13.5 13.5 3.5 3.5" /></svg>
}

function Analyzer({ navigate: _navigate }: { navigate: Navigate }) {
  const [raw, setRaw] = useState('')
  const [title, setTitle] = useState('')
  const [report, setReport] = useState<AuditReport | null>(null)
  const [error, setError] = useState('')
  const [saving, setSaving] = useState(false)
  const [share, setShare] = useState<{ id: string; url: string } | null>(null)
  const [shareError, setShareError] = useState('')

  const analyze = (e: FormEvent) => {
    e.preventDefault()
    if (!raw.trim()) { setError('Paste a RouterOS log first, or load the sample log.'); return }
    setError('')
    setShare(null)
    setShareError('')
    setReport(analyzeLogs(raw, title))
  }

  const loadSample = () => {
    setRaw(SAMPLE_LOG)
    setTitle('Branch router 01 — morning review')
    setReport(null)
    setShare(null)
    setError('')
    setShareError('')
  }

  const createShare = async () => {
    if (!report || saving) return
    setSaving(true)
    setShareError('')
    try {
      const data = await api<{ id: string }>('/api/audits', { method: 'POST', body: JSON.stringify({ log: raw, title }) })
      setShare({ id: data.id, url: `${window.location.origin}/a/${data.id}` })
    } catch (err) {
      setShareError(err instanceof Error ? err.message : 'Could not create the share link.')
    } finally {
      setSaving(false)
    }
  }

  return (
    <div className="space-y-6">
      <section className="max-w-3xl">
        <p className="eyebrow mb-2">MikroTik operations toolkit</p>
        <h1 className="font-display text-[2.1rem] leading-[1.08] font-bold tracking-tight sm:text-5xl">Turn a noisy RouterOS log into a fix list.</h1>
        <p className="mt-4 max-w-2xl text-[1.03rem] leading-relaxed text-muted">
          Paste your <code className="mono rounded bg-ink/5 px-1.5 py-0.5 text-[.9em]">/log print</code> output. RouterOps separates customer PPPoE failures from management brute-force attempts and firewall noise, ranks the source IPs worth blocking, and hands you a hardening script for the router.
        </p>
      </section>

      <form onSubmit={analyze} className="card p-4 sm:p-5">
        <div className="grid gap-4 md:grid-cols-[minmax(0,1fr)_270px]">
          <div>
            <label htmlFor="log" className="label">RouterOS log</label>
            <textarea
              id="log"
              value={raw}
              onChange={e => setRaw(e.target.value)}
              spellCheck={false}
              placeholder={'dec/23 08:20:05 pppoe,ppp,error pppoe-out1: <budi>: authentication failed\ndec/23 08:20:19 system,error,critical login failure for user admin from 45.13.201.77 via ssh\n...'}
              className="input mono min-h-[260px] resize-y text-[13px] leading-relaxed"
            />
          </div>
          <div className="flex flex-col gap-3">
            <div>
              <label htmlFor="title" className="label">Report title <span className="font-normal normal-case tracking-normal">(optional)</span></label>
              <input id="title" value={title} onChange={e => setTitle(e.target.value)} maxLength={80} placeholder="Branch router 01 — Dec 23" className="input" />
            </div>
            <div className="rounded-lg border border-line bg-white/50 p-3.5 text-sm leading-relaxed text-muted">
              <p className="m-0">Analysis runs in your browser, so raw logs never leave this device. Only a share link you create stores a summary in D1 (kept 30 days).</p>
            </div>
            <div className="mt-auto flex flex-col gap-2">
              <button type="submit" className="btn btn-primary w-full"><AnalyzeIcon />Analyze logs</button>
              <button type="button" className="btn w-full" onClick={loadSample}>Load sample log</button>
              {(raw || report) && (
                <button type="button" className="btn w-full border-transparent bg-transparent text-muted" onClick={() => { setRaw(''); setTitle(''); setReport(null); setShare(null); setError(''); setShareError('') }}>Clear</button>
              )}
            </div>
          </div>
        </div>
        {error && <p role="alert" className="mt-3 text-sm font-semibold text-brick">{error}</p>}
      </form>

      {report && (
        <div className="fade-up space-y-5" aria-live="polite">
          <div className="flex flex-wrap items-end justify-between gap-3 border-b border-line pb-3">
            <div>
              <p className="eyebrow mb-1">Analysis result</p>
              <h2 className="m-0 font-display text-2xl font-bold tracking-tight">{report.title}</h2>
            </div>
            <span className="text-xs text-muted">Analyzed locally · {new Date(report.generatedAt).toUTCString()}</span>
          </div>

          <ReportView report={report} footer={
            <section className="card p-4 sm:p-5">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h3 className="font-display text-xl font-bold tracking-tight">Share this report</h3>
                  <p className="mt-0.5 text-sm text-muted">Public, read-only link — handy for a client or a ticket. Anyone with it can read the summary.</p>
                </div>
                {!share && <button type="button" className="btn btn-primary" onClick={createShare} disabled={saving}>{saving ? 'Creating link…' : 'Create share link'}</button>}
              </div>
              {shareError && <p role="alert" className="mt-3 text-sm font-semibold text-brick">{shareError}</p>}
              {share && (
                <div className="mt-4 flex flex-col gap-2 sm:flex-row sm:items-center">
                  <code className="mono flex-1 overflow-x-auto rounded-lg border border-line bg-white/70 px-3 py-2.5 text-[13px]">{share.url}</code>
                  <CopyButton text={share.url} label="Copy link" />
                </div>
              )}
            </section>
          } />
        </div>
      )}
    </div>
  )
}

type ScriptResponse = { script: string }

function Hardening({ navigate: _navigate }: { navigate: Navigate }) {
  const [routerName, setRouterName] = useState('router-padang-01')
  const [wanInterface, setWanInterface] = useState('ether1')
  const [lanSubnet, setLanSubnet] = useState('192.168.88.0/24')
  const [allowRemote, setAllowRemote] = useState(false)
  const [blocklist, setBlocklist] = useState('')
  const [backupEmail, setBackupEmail] = useState('')
  const [script, setScript] = useState('')
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)

  const generate = async (e: FormEvent) => {
    e.preventDefault()
    setLoading(true)
    setError('')
    try {
      const data = await api<ScriptResponse>('/api/scripts', {
        method: 'POST',
        body: JSON.stringify({
          routerName, wanInterface, lanSubnet, allowRemoteManagement: allowRemote,
          blocklist: blocklist.split(/[\s,;]+/).map(s => s.trim()).filter(Boolean),
          backupEmail,
        }),
      })
      setScript(data.script)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not generate the script.')
    } finally {
      setLoading(false)
    }
  }

  const download = () => {
    const blob = new Blob([script], { type: 'text/plain' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `${routerName.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || 'router'}-harden.rsc`
    a.click()
    URL.revokeObjectURL(url)
  }

  return (
    <div className="space-y-6">
      <section className="max-w-3xl">
        <p className="eyebrow mb-2">Hardening generator</p>
        <h1 className="font-display text-[2.1rem] leading-[1.08] font-bold tracking-tight sm:text-5xl">Close the router before the next scan.</h1>
        <p className="mt-4 max-w-2xl text-[1.03rem] leading-relaxed text-muted">
          Answer four questions and get a RouterOS v7 script you can review, import, and keep in version control: management bound to the LAN, blocklisted scanners dropped at the edge, WAN input denied, and a daily backup on a scheduler.
        </p>
      </section>

      <div className="grid gap-5 lg:grid-cols-[380px_minmax(0,1fr)]">
        <form onSubmit={generate} className="card h-fit p-4 sm:p-5">
          <fieldset className="space-y-4 border-0 p-0">
            <legend className="mb-3 font-display text-xl font-bold tracking-tight">Router profile</legend>
            <div>
              <label htmlFor="routerName" className="label">Router identity</label>
              <input id="routerName" className="input mono text-sm" value={routerName} onChange={e => setRouterName(e.target.value)} required maxLength={32} />
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label htmlFor="wan" className="label">WAN interface</label>
                <input id="wan" className="input mono text-sm" value={wanInterface} onChange={e => setWanInterface(e.target.value)} required maxLength={32} />
              </div>
              <div>
                <label htmlFor="lan" className="label">LAN subnet</label>
                <input id="lan" className="input mono text-sm" value={lanSubnet} onChange={e => setLanSubnet(e.target.value)} required />
              </div>
            </div>
            <div>
              <label htmlFor="email" className="label">Backup email <span className="font-normal normal-case tracking-normal">(optional)</span></label>
              <input id="email" type="email" className="input text-sm" placeholder="noc@example.com" value={backupEmail} onChange={e => setBackupEmail(e.target.value)} />
              <p className="mt-1.5 text-xs text-muted">The script appends an email step; your router’s <code className="mono">/tool e-mail</code> must be configured first.</p>
            </div>
            <div>
              <label htmlFor="blocklist" className="label">Blocklist <span className="font-normal normal-case tracking-normal">(one IP or CIDR per line)</span></label>
              <textarea id="blocklist" className="input mono min-h-[92px] resize-y text-[13px]" placeholder={'45.13.201.77\n185.220.101.4'} value={blocklist} onChange={e => setBlocklist(e.target.value)} spellCheck={false} />
            </div>
            <label className="flex cursor-pointer items-start gap-2.5 rounded-lg border border-line bg-white/50 p-3 text-sm">
              <input type="checkbox" className="mt-0.5 h-4 w-4 accent-[#0f5b45]" checked={allowRemote} onChange={e => setAllowRemote(e.target.checked)} />
              <span>
                <span className="font-semibold">Allow throttled remote management</span>
                <span className="block text-xs leading-relaxed text-muted">Keeps SSH, Winbox and API reachable from the WAN at 10 packets per 20 seconds. Leave off to allow management from {lanSubnet || 'the LAN'} only.</span>
              </span>
            </label>
          </fieldset>
          {error && <p role="alert" className="mt-3 text-sm font-semibold text-brick">{error}</p>}
          <button type="submit" className="btn btn-primary mt-4 w-full" disabled={loading}>{loading ? 'Generating…' : 'Generate hardening script'}</button>
          <ul className="mt-4 space-y-1.5 text-xs leading-relaxed text-muted">
            <li>· Disables telnet, ftp, www, api and api-ssl; binds ssh and winbox to your LAN.</li>
            <li>· Accepts established/related, drops invalid and blocklisted sources, throttles ICMP.</li>
            <li>· Drops all remaining WAN input with a log prefix so future logs stay useful.</li>
            <li>· Schedules a nightly backup and export at 02:00.</li>
          </ul>
        </form>

        <section id="script-output" className="min-w-0">
          {script ? (
            <div className="fade-up overflow-hidden rounded-[10px] border border-[#0a3f30] bg-[#0c1a15] shadow-[0_18px_40px_-24px_rgba(10,63,48,.7)]">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/10 px-4 py-2.5">
                <span className="mono text-xs text-[#9fc7b5]">{routerName}-harden.rsc · RouterOS v7</span>
                <div className="flex gap-2">
                  <button type="button" className="btn min-h-[38px] border-white/15 bg-white/5 px-3 text-sm text-[#eaf4ef] hover:bg-white/10 hover:border-white/25" onClick={download}>Download .rsc</button>
                  <CopyButton text={script} label="Copy script" />
                </div>
              </div>
              <pre className="mono max-h-[640px] overflow-auto p-4 text-[12.5px] leading-relaxed text-[#d9eadf]"><code>{script}</code></pre>
            </div>
          ) : (
            <div className="card flex h-full min-h-[300px] flex-col items-center justify-center p-8 text-center">
              <div className="mono mb-3 rounded-lg border border-line bg-white/60 px-3 py-1.5 text-xs text-muted">/import file-name=router-harden.rsc</div>
              <p className="max-w-sm text-sm leading-relaxed text-muted">Your script will appear here. Nothing is stored — the Worker builds it on the fly from the profile you enter.</p>
            </div>
          )}
          <p className="mt-3 text-xs leading-relaxed text-muted">Always keep an open console session while importing. The script adds rules at the top of <code className="mono">/ip firewall filter</code>; review existing accept-all rules before applying it to a production router.</p>
        </section>
      </div>
    </div>
  )
}

function SharedReport({ id, navigate }: { id: string; navigate: Navigate }) {
  const [data, setData] = useState<{ id: string; createdAt: number; report: AuditReport } | null>(null)
  const [error, setError] = useState('')

  useEffect(() => {
    let active = true
    setData(null)
    setError('')
    api<{ id: string; createdAt: number; report: AuditReport }>(`/api/audits/${id}`)
      .then(res => { if (active) setData(res) })
      .catch(err => { if (active) setError(err instanceof Error ? err.message : 'Report not found.') })
    return () => { active = false }
  }, [id])

  return (
    <div className="space-y-6">
      {error && (
        <div className="card mx-auto max-w-lg p-8 text-center">
          <p className="eyebrow mb-2">Shared report</p>
          <h1 className="font-display text-3xl font-bold">This link is not available</h1>
          <p className="mt-2 text-muted">{error} Reports are kept for 30 days.</p>
          <button type="button" className="btn btn-primary mt-5" onClick={() => navigate('/')}>Analyze a log instead</button>
        </div>
      )}
      {!data && !error && <p className="py-16 text-center text-muted" aria-live="polite">Loading report…</p>}
      {data && (
        <div className="fade-up space-y-5">
          <header className="flex flex-wrap items-end justify-between gap-3 border-b border-line pb-4">
            <div>
              <p className="eyebrow mb-1.5">Shared RouterOps report · <span className="mono normal-case tracking-normal">{data.id}</span></p>
              <h1 className="m-0 font-display text-3xl font-bold tracking-tight sm:text-4xl">{data.report.title}</h1>
              <p className="mt-2 text-sm text-muted">Captured {new Date(data.createdAt).toUTCString()} · read-only</p>
            </div>
            <button type="button" className="btn btn-primary" onClick={() => navigate('/')}>Analyze your own logs</button>
          </header>
          <ReportView report={data.report} />
          <p className="text-xs text-muted">This summary was generated from a RouterOS log and stored for 30 days. It may contain internal usernames and IP addresses.</p>
        </div>
      )}
    </div>
  )
}

function Footer() {
  return (
    <footer className="mt-16 border-t border-line">
      <div className="mx-auto flex max-w-6xl flex-col gap-2 px-4 py-6 text-xs text-muted sm:flex-row sm:items-center sm:justify-between sm:px-6">
        <p className="m-0">RouterOps — a portfolio project by Azwa Luwu. React, Hono, Cloudflare Workers + D1, free tier only.</p>
        <p className="m-0">No accounts. No cookies. Shared reports expire after 30 days.</p>
      </div>
    </footer>
  )
}

export function App() {
  const [path, navigate] = usePath()
  const sharedMatch = path.match(/^\/a\/([a-z0-9]{10})\/?$/)
  const tab: 'analyze' | 'hardening' = path.startsWith('/hardening') ? 'hardening' : 'analyze'

  const link = (to: string, e: MouseEvent) => {
    if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) return
    e.preventDefault()
    navigate(to)
  }

  return (
    <div className="flex min-h-screen flex-col">
      <a href="#main" className="sr-only focus:not-sr-only focus:absolute focus:left-4 focus:top-4 focus:z-50 focus:rounded-md focus:bg-forest focus:px-4 focus:py-2 focus:text-white">Skip to content</a>
      <header className="sticky top-0 z-20 border-b border-line bg-paper/90 backdrop-blur">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center gap-x-6 gap-y-2 px-4 py-3 sm:px-6">
          <a href="/" onClick={e => link('/', e)} className="flex items-center gap-2.5 no-underline">
            <span className="mono grid h-9 w-9 place-items-center rounded-lg bg-forest text-[15px] font-bold text-white" aria-hidden="true">R/</span>
            <span className="font-display text-[1.35rem] font-bold tracking-tight text-ink">RouterOps</span>
            <span className="hidden rounded-full border border-line px-2 py-0.5 text-[.65rem] font-bold uppercase tracking-[.09em] text-muted sm:inline">MikroTik</span>
          </a>
          <nav aria-label="Main" className="ml-auto flex items-center gap-1">
            <a href="/" onClick={e => link('/', e)} aria-current={tab === 'analyze' && !sharedMatch ? 'page' : undefined} className={`rounded-md px-3 py-2 text-sm font-semibold no-underline transition-colors ${tab === 'analyze' && !sharedMatch ? 'bg-forest/10 text-forest' : 'text-muted hover:bg-ink/5 hover:text-ink'}`}>Analyze logs</a>
            <a href="/hardening" onClick={e => link('/hardening', e)} aria-current={tab === 'hardening' ? 'page' : undefined} className={`rounded-md px-3 py-2 text-sm font-semibold no-underline transition-colors ${tab === 'hardening' ? 'bg-forest/10 text-forest' : 'text-muted hover:bg-ink/5 hover:text-ink'}`}>Hardening</a>
          </nav>
        </div>
      </header>

      <main id="main" className="mx-auto w-full max-w-6xl flex-1 px-4 py-8 sm:px-6 sm:py-11">
        {sharedMatch ? <SharedReport id={sharedMatch[1]} navigate={navigate} /> : tab === 'hardening' ? <Hardening navigate={navigate} /> : <Analyzer navigate={navigate} />}
      </main>
      <Footer />
    </div>
  )
}
