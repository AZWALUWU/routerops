export type HardenConfig = {
  routerName: string
  wanInterface: string
  lanSubnet: string
  allowRemoteManagement: boolean
  blocklist: string[]
  backupEmail?: string
}

const slug = (value: string) => value.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || 'router'
const quote = (value: string) => `"${value.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`

export function generateScript(config: HardenConfig): string {
  const name = slug(config.routerName)
  const lan = config.lanSubnet.trim()
  const wan = config.wanInterface.trim()
  const blocklist = [...new Set(config.blocklist.map(v => v.trim()).filter(Boolean))]
  const out: string[] = []

  out.push('# RouterOps hardening script (RouterOS v7)')
  out.push(`# Router: ${config.routerName.trim()} | WAN: ${wan} | LAN: ${lan}`)
  out.push('# Review every line, change names to match your router, then run:')
  out.push(`#   /import file-name=${name}-harden.rsc`)
  out.push('# Keep a console session open while testing so you do not lock yourself out.')
  out.push('')
  out.push('/system identity')
  out.push(`set name=${quote(config.routerName.trim())}`)
  out.push('')
  out.push('# Management services: off when unused, bound to the LAN when kept')
  out.push('/ip service')
  for (const service of ['telnet', 'ftp', 'www', 'api', 'api-ssl', 'www-ssl']) {
    out.push(`set ${service} disabled=yes`)
  }
  out.push(`set ssh address=${lan}`)
  out.push(`set winbox address=${lan}`)
  out.push('')
  out.push('# Hide the router from discovery on the WAN side')
  out.push('/ip neighbor discovery-settings')
  out.push('set discover-interface-list=none')
  out.push('')
  out.push('/ip firewall address-list')
  if (blocklist.length === 0) {
    out.push('# No blocklist entries supplied — add attacker IPs here, for example:')
    out.push('# add list=routerops-blocked address=203.0.113.9 comment="RouterOps: blocked source"')
  } else {
    for (const ip of blocklist) {
      out.push(`add list=routerops-blocked address=${quote(ip)} comment="RouterOps: blocked source"`)
    }
  }
  out.push('')
  out.push('/ip firewall filter')
  out.push('# Input chain — keep these rules above any existing accept-all rules')
  out.push('add chain=input action=accept connection-state=established,related comment="RouterOps: established/related"')
  out.push('add chain=input action=drop connection-state=invalid comment="RouterOps: invalid"')
  out.push('add chain=input action=drop src-address-list=routerops-blocked log=yes log-prefix="routerops-blocked:" comment="RouterOps: blocklisted sources"')
  out.push(`add chain=input action=accept src-address=${lan} comment="RouterOps: LAN management"`)
  out.push('add chain=input action=accept protocol=icmp limit=20,60:packet comment="RouterOps: ICMP throttled"')
  if (config.allowRemoteManagement) {
    out.push('# Only throttled management ports: 10 packets per 20 seconds, everything else falls through to drop')
    out.push('add chain=input action=accept protocol=tcp dst-port=22,8291,8728,8729 limit=10,20:packet comment="RouterOps: throttled remote management"')
  }
  out.push(`add chain=input action=drop in-interface=${wan} log=yes log-prefix="routerops-drop:" comment="RouterOps: drop remaining WAN input"`)
  out.push('')
  out.push('# Daily local backup; optional email copy needs /tool e-mail configured first')
  out.push('/system scheduler')
  const event = [
    '/system backup save name="routerops-backup"',
    '/export file="routerops-export"',
  ]
  if (config.backupEmail) {
    event.push(`/tool e-mail send to=${quote(config.backupEmail)} subject="RouterOS backup ${config.routerName.trim()}" body="Daily backup from RouterOps" file="routerops-export.rsc"`)
  }
  out.push(`add name="routerops-backup" interval=1d start-time=02:00:00 policy=read,write,policy,test,sensitive on-event=${quote(event.join('; '))} comment="RouterOps: daily backup"`)
  out.push('')
  return out.join('\n')
}
