import assert from 'node:assert/strict'
import { generateScript } from '../shared/script.ts'

const base = { routerName: 'Router Padang 01', wanInterface: 'ether1', lanSubnet: '192.168.88.0/24', allowRemoteManagement: false, blocklist: [] }
const script = generateScript(base)

assert.match(script, /^# RouterOps hardening script \(RouterOS v7\)/)
assert.match(script, /set name="Router Padang 01"/)
assert.match(script, /\/ip service\n(?:set [^\n]+\n)+set ssh address=192\.168\.88\.0\/24\nset winbox address=192\.168\.88\.0\/24/)
assert.match(script, /set telnet disabled=yes/)
assert.match(script, /add chain=input action=accept connection-state=established,related/)
assert.match(script, /add chain=input action=drop src-address-list=routerops-blocked log=yes log-prefix="routerops-blocked:"/)
assert.match(script, /add chain=input action=accept src-address=192\.168\.88\.0\/24/)
assert.match(script, /add chain=input action=drop in-interface=ether1 log=yes log-prefix="routerops-drop:"/)
assert.doesNotMatch(script, /throttled remote management/)
assert.doesNotMatch(script, /\/tool e-mail send/)
assert.match(script, /# add list=routerops-blocked address=203\.0\.113\.9/)
assert.match(script, /add name="routerops-backup" interval=1d start-time=02:00:00/)
assert.match(script, /\/system backup save name=\\"routerops-backup\\"; \/export file=\\"routerops-export\\"/)

const full = generateScript({
  ...base,
  allowRemoteManagement: true,
  blocklist: ['45.13.201.77', '45.13.201.77', ' 185.220.101.4 ', ''],
  backupEmail: 'noc@example.com',
})
assert.equal((full.match(/list=routerops-blocked address="45\.13\.201\.77"/g) ?? []).length, 1)
assert.match(full, /add list=routerops-blocked address="185\.220\.101\.4"/)
assert.match(full, /add chain=input action=accept protocol=tcp dst-port=22,8291,8728,8729 limit=10,20:packet/)
assert.match(full, /\/tool e-mail send to=\\"noc@example\.com\\" subject=\\"RouterOS backup Router Padang 01\\"/)
assert.ok(full.indexOf('routerops-blocked') < full.indexOf('in-interface=ether1'), 'blocklist rule sits above the WAN drop')
assert.doesNotMatch(generateScript({ ...base, routerName: '###' }), /###-harden/)

const nameCheck = generateScript({ ...base, routerName: '  My Router!!  ' })
assert.match(nameCheck, /#   \/import file-name=my-router-harden\.rsc/)

console.log('RouterOps script generator checks passed')
