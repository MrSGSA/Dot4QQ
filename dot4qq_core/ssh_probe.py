"""Fixed read-only probes sent through ordinary SSH; no remote installation."""
from __future__ import annotations

import base64
import shlex

OPERATIONS = frozenset({'connection.check', 'system.summary', 'disks.usage'})

POSIX_PROBE = r'''
import datetime,json,os,platform,shutil,socket,sys
p=json.load(sys.stdin)
op=p['operation']
assert op in ('connection.check','system.summary','disks.usage')
r={'schema_version':1,'operation':op,'sampled_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'hostname':socket.gethostname(),'platform':'linux'}
if op=='system.summary':
 r['system']={'release':platform.release(),'cpu_count':os.cpu_count() or 1}
if op=='disks.usage':
 r['disks']=[]
 for path in p['disk_paths']:
  try:
   d=shutil.disk_usage(path)
   r['disks'].append({'mount':path,'total_bytes':d.total,'free_bytes':d.free,'error':None})
  except OSError:
   r['disks'].append({'mount':path,'total_bytes':None,'free_bytes':None,'error':'unavailable'})
print(json.dumps(r,separators=(',',':')))
'''.strip()

WINDOWS_PROBE = r'''
$ErrorActionPreference='Stop'
[Console]::InputEncoding=[Text.UTF8Encoding]::new($false)
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
$p=[Console]::In.ReadToEnd() | ConvertFrom-Json
$op=$p.operation
if ($op -notin @('connection.check','system.summary','disks.usage')) {exit 2}
$r=@{schema_version=1;operation=$op;sampled_at=[DateTimeOffset]::UtcNow.ToString('o');hostname=[Environment]::MachineName;platform='windows'}
if ($op -eq 'system.summary') {
 $r.system=@{release=[Environment]::OSVersion.VersionString;cpu_count=[Environment]::ProcessorCount}
}
if ($op -eq 'disks.usage') {
 $r.disks=@(foreach ($path in $p.disk_paths) {
  try {
   $d=[IO.DriveInfo]::new([string]$path)
   if (-not $d.IsReady) {throw 'unavailable'}
   @{mount=[string]$path;total_bytes=$d.TotalSize;free_bytes=$d.AvailableFreeSpace;error=$null}
  } catch {
   @{mount=[string]$path;total_bytes=$null;free_bytes=$null;error='unavailable'}
  }
 })
}
$r | ConvertTo-Json -Depth 5 -Compress
'''.strip()


def remote_command(device):
    # Interpreter and shell are operator-owned inventory fields, never tool args.
    interpreter = device['interpreter']
    if device['platform'] == 'linux':
        return shlex.quote(interpreter) + ' -I -c ' + shlex.quote(POSIX_PROBE)
    encoded = base64.b64encode(WINDOWS_PROBE.encode('utf-16-le')).decode('ascii')
    prefix = ('& ' + "'" + interpreter.replace("'", "''") + "'"
              if device['login_shell'] == 'powershell' else '"' + interpreter + '"')
    return prefix + ' -NoLogo -NoProfile -NonInteractive -EncodedCommand ' + encoded
