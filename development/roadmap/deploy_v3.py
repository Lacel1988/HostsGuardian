"""v3-only adaptation of the RC.2 one-shot deployment sequence.

Historical deploy.py is not imported or modified. The previous guard/one-attempt
model is retained, schema migration/restore is removed. The bounded systemd
adapter has no activation CLI and denies OS operations without explicit arming
and Linux root. Isolated proofs are not real systemd/WPF integration acceptance.

Backend methods must enforce their supplied monotonic deadline themselves;
post-call deadline checks cannot interrupt a blocked OS command. This integration
requirement remains a production NO-GO until separately proven.
"""
from dataclasses import dataclass
import hashlib
import time
import signal
import os
import pathlib
import subprocess
import json
import stat
import itertools
_LEASE_GENERATIONS = itertools.count()

HISTORICAL_SHA256 = '35221c086d8627e44ac373d635ecb026c0646012d462bd96306815c2543a625e'
CANDIDATE = 'HG-2.3.1-hybrid-v3-candidate-20261104-9186a7fdeb92'
OLD_EXE = '/opt/hostsguardian/releases/HG-2.3.1-RC2-20261102-0b501e3e0439/engine/HostsGuardian.DnsEngine'
OLD_CWD = '/opt/hostsguardian/releases/c74c828e1e9a4680/engine'
NEW_CWD = '/opt/hostsguardian/releases/' + CANDIDATE + '/engine'
NEW_EXE = NEW_CWD + '/HostsGuardian.DnsEngine'
DROPIN = 'zzzzzz-hybrid-v3-candidate.conf'
DROP_BYTES = ('[Service]\nExecStart=\nExecStart=' + NEW_EXE + '\nWorkingDirectory=' + NEW_CWD + '\n').encode()
DROP_SHA256 = hashlib.sha256(DROP_BYTES).hexdigest()
PERSISTENT_FILES = frozenset((
    '/home/lacel/Documents/HostsGuardian-manual-de139856/state/policy.json',
    '/home/lacel/Documents/HostsGuardian-manual-de139856/state/policy.json.audit.jsonl',
    '/var/lib/hostsguardian/auth/users.json',
    '/home/lacel/Documents/HostsGuardian-manual-de139856/security/management-token',
    '/home/lacel/Documents/HostsGuardian-manual-de139856/security/server.pem',
    '/home/lacel/Documents/HostsGuardian-manual-de139856/security/server-key.pem'))
READINESS = frozenset(('binary_identity', 'dns_udp', 'dns_tcp', 'tls',
    'authenticated_api', 'policy_schema4', 'policy_revision', 'persistence',
    'filtering', 'validator', 'passive_l2', 'binding_readback',
    'binding_baseline_preserved', 'no_unexpected_restart'))
PREFLIGHT = frozenset(('candidate_manifest', 'old_release_manifest',
    'original_unit_chain', 'backup_integrity', 'disk_space', 'service_access',
    'writer_control', 'authenticated_readback', 'bounded_backend',
    'exclusive_attempt', 'separate_cutover_approval'))

class GateFailure(Exception): pass
class Interrupted(GateFailure): pass
class NotReady(GateFailure): pass

class AttemptLease:
    """One existing private-directory lock, held for the foreground operation.
    This creates no service or timer. Production acquisition is a later action;
    this task tests it exclusively in temporary fixture directories.
    """
    def __init__(self,path):self.path=pathlib.Path(path);self.fd=None;self.generation=None
    def __enter__(self):
        if self.fd is not None:raise GateFailure('Lease already acquired')
        p=self.path.parent;s=p.lstat()
        if not stat.S_ISDIR(s.st_mode) or p.is_symlink():raise GateFailure('Unsafe lease parent')
        if os.name=='posix' and (s.st_uid!=os.geteuid() or s.st_mode&0o077):
            raise GateFailure('Private lease parent required')
        fd=os.open(self.path,os.O_RDWR|os.O_CREAT|getattr(os,'O_NOFOLLOW',0),0o600)
        try:
            s=os.fstat(fd)
            if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1:raise GateFailure('Unsafe lease file')
            if os.name=='posix':
                if s.st_uid!=os.geteuid() or s.st_mode&0o077:raise GateFailure('Unsafe lease owner/mode')
                import fcntl
                fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            else:
                import msvcrt
                if s.st_size==0:os.write(fd,b'0')
                os.lseek(fd,0,0);msvcrt.locking(fd,msvcrt.LK_NBLCK,1)
            self.fd=fd
            self.generation=str(os.getpid())+':'+str(time.monotonic_ns())+':'+str(next(_LEASE_GENERATIONS))
            return self
        except BaseException:os.close(fd);raise
    def held(self):
        if self.fd is None:return False
        try:
            a=os.fstat(self.fd);b=self.path.lstat()
            return stat.S_ISREG(b.st_mode) and (a.st_dev,a.st_ino)==(b.st_dev,b.st_ino)
        except OSError:return False
    def __exit__(self,*args):
        if self.fd is not None:os.close(self.fd);self.fd=None
    def identity(self):
        if not self.held():return None
        s=os.fstat(self.fd)
        return str(s.st_dev)+':'+str(s.st_ino)+':'+self.generation

class EvidenceProvider:
    """Fresh, instance-bound evidence -> existing controller callbacks.

    snapshot is the read-only Linux collector. operator/readback/approval are
    explicit existing operator/WPF evidence inputs, NOT fabricated defaults.
    None means NOT VERIFIED. No password, credential or session value accepted.
    approved is a hash-pinned, reviewed baseline; it is not current evidence.
    """
    def __init__(self,approved,snapshot,lease,*,operator=lambda:None,
                 readback=lambda:None,approval=lambda:None,monotonic=time.monotonic):
        self.a=approved;self.snapshot=snapshot;self.lease=lease
        self.operator=operator;self.readback=readback;self.approval=approval;self.now=monotonic
        self.last=None
    def live(self,deadline):
        s=self.snapshot(deadline)
        stamp=s.get('monotonic')
        stopped=s.get('active')=='inactive' and s.get('pid')==0
        if (s.get('collector')!='linux-readonly-v1' or type(stamp) not in (int,float)
            or not 0<=self.now()-stamp<=5 or not s.get('bootId') or not (s.get('instanceId') or stopped)):
            raise GateFailure('Collector evidence stale or unsupported')
        self.last=s;return s
    def record(self,record,s,scope,max_age=60):
        if not isinstance(record,dict):return False
        # No secret material belongs to this bridge, even if the caller supplies it.
        if any(k.lower() in ('password','token','bearer','sessiontoken','session') for k in record):
            return False
        if type(record.get('observedMonotonic')) not in (int,float):return False
        if scope in ('writer-pause','cutover-approval'):
            identity=self.lease.identity()
            if not identity or record.get('leaseIdentity')!=identity:return False
        return (record.get('scope')==scope and record.get('candidate')==CANDIDATE
                and record.get('bootId')==s.get('bootId')
                and (scope=='writer-pause' or s.get('instanceId') and record.get('instanceId')==s.get('instanceId'))
                and 0<=self.now()-record.get('observedMonotonic',-1e99)<=max_age)
    def writer(self,deadline):
        s=self.live(deadline);r=self.operator()
        # Root inspection completeness alone cannot prove absence of future API
        # writes. The operator's current pause and external-writer control remain
        # separately mandatory and are never synthesized from stable hashes.
        if not self.record(r,s,'writer-pause',max_age=300) or s.get('writerInventoryComplete') is not True:
            return None
        return (s.get('writerInventoryComplete') is True
                and s.get('unapprovedWriters')==[]
                and self.record(r,s,'writer-pause',max_age=300)
                and r.get('allKnownWritersControlled') is True
                and r.get('writesPaused') is True and r.get('resumePermitted') is False)
    def auth(self,s):
        r=self.readback()
        return (self.record(r,s,'wpf-readback') and r.get('sessionConfirmed') is True
                and r.get('bindingsFresh') is True and r.get('httpSuccess') is True
                and type(r.get('bindingCount')) is int and r['bindingCount']>=0)
    def preflight(self,deadline):
        s=self.live(deadline);approval=self.approval()
        flags={name:None for name in PREFLIGHT}
        def matches(actual,expected):
            if not actual:return None
            if set(actual)!=set(expected) or any(v is not None and v!=expected[k] for k,v in actual.items()):return False
            if any(v is None for v in actual.values()):return None
            return actual==expected
        flags['candidate_manifest']=matches(s.get('candidateFiles'),self.a['candidateFiles'])
        flags['old_release_manifest']=matches(s.get('oldFiles'),self.a['oldFiles'])
        flags['original_unit_chain']=(matches(s.get('unitHashes'),self.a['unitHashes'])
            and s.get('unitPaths')==sorted(self.a['unitHashes'])
            and s.get('exe')==OLD_EXE and s.get('cwd')==OLD_CWD
            and s.get('needDaemonReload')=='no' and s.get('active')=='active')
        flags['backup_integrity']=s.get('backupIntegrity')
        flags['disk_space']=s.get('diskSpacePass')
        flags['service_access']=s.get('serviceAccessPass')
        flags['writer_control']=self.writer(deadline)
        flags['authenticated_readback']=self.auth(s) if self.record(self.readback(),s,'wpf-readback') else None
        flags['bounded_backend']=True # SystemdBackend.run supplies subprocess deadlines.
        flags['exclusive_attempt']=self.lease.held()
        flags['separate_cutover_approval']=(self.record(approval,s,'cutover-approval')
            and approval.get('explicitApproval') is True
            and approval.get('candidateManifestSha256')==self.a['candidateManifestSha256']) if approval is not None else None
        return flags
    def readiness(self,which,deadline):
        s=self.live(deadline);v=s.get('monitor',{});r=self.readback()
        files=self.a['candidateFiles'] if which=='candidate' else self.a['oldFiles']
        pair=(NEW_EXE,NEW_CWD) if which=='candidate' else (OLD_EXE,OLD_CWD)
        if (v.get('fault') or v.get('safeMode') is True or s.get('restarts',0)>0
            or v.get('schema') not in (None,4)):
            raise GateFailure('Known readiness regression')
        if self.record(r,s,'wpf-readback') and r.get('httpSuccess') is False:
            raise GateFailure('Authenticated readback rejected')
        flags={name:False for name in READINESS|{'hybrid_v3'}}
        flags.update(binary_identity=s.get('liveFiles')==files and (s.get('exe'),s.get('cwd'))==pair and s.get('liveExecutable')==pair[0],
            dns_udp=s.get('dnsUdp') is True,dns_tcp=s.get('dnsTcp') is True,
            tls=s.get('tlsVerified') is True and s.get('certificateSha256')==self.a['certificateSha256'],
            authenticated_api=self.auth(s),policy_schema4=v.get('schema')==4,
            policy_revision=v.get('revision')==self.a['policyRevision'],
            persistence=v.get('restore')=='Restored' and v.get('fault')=='' and v.get('loaded') is True,
            filtering=v.get('filtering') is True and v.get('safeMode') is False,
            validator=v.get('validator')=='READY',passive_l2=v.get('passiveL2')=='READY',
            binding_readback=self.auth(s),
            binding_baseline_preserved=self.auth(s) and r.get('requiredBindingsSatisfied') is True,
            no_unexpected_restart=s.get('restarts')==0,
            hybrid_v3=self.auth(s) and r.get('ruleVersion')=='hybrid-v3.0')
        return flags

def readonly_linux_snapshot(deadline,*,candidate_files,old_files,now=time.monotonic):
    """Read only: no auth request, lease, backup, discovery or service mutation.
    Secret contents and process command lines/environments are never returned.
    Access-denied coverage remains explicitly incomplete.
    """
    def command(args):
        remain=deadline-now()
        if remain<=0:raise TimeoutError('Read-only collector deadline')
        p=subprocess.run(args,capture_output=True,text=True,timeout=remain,check=False)
        if p.returncode:raise GateFailure('Read-only command unavailable')
        return p.stdout
    def digest(p):return hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()
    props=dict(x.split('=',1) for x in command(['systemctl','show',SystemdBackend.UNIT,
        '-p','MainPID','-p','NRestarts','-p','ActiveState','-p','ExecStart','-p','WorkingDirectory',
        '-p','FragmentPath','-p','DropInPaths','-p','NeedDaemonReload']).splitlines() if '=' in x)
    import re,shlex
    match=re.search(r'path=([^ ;]+)',props.get('ExecStart',''))
    exe=match.group(1) if match else None
    paths=[props['FragmentPath'],*shlex.split(props.get('DropInPaths',''))]
    denied=[];unit_hashes={}
    for p in paths:
        try:unit_hashes[p]=digest(p)
        except PermissionError:unit_hashes[p]=None;denied.append('unit')
    def payload(base,names):
        result={}
        for n in names:
            try:result[n]=digest(pathlib.Path(base)/n)
            except OSError:result[n]=None
        return result
    mon=json.loads(pathlib.Path('/run/hostsguardian-monitor/status.json').read_text())
    status=mon['status'];validator=mon.get('validator',{})
    writers=[];watched=('/home/lacel/Documents/HostsGuardian-manual-de139856/state/',
                       '/home/lacel/Documents/HostsGuardian-manual-de139856/security/',
                       '/var/lib/hostsguardian/auth/')
    for proc in pathlib.Path('/proc').iterdir():
        if not proc.name.isdigit():continue
        try:
            for fd in (proc/'fd').iterdir():
                try:
                    name=os.readlink(fd)
                    if not name.startswith(watched):continue
                    flags=int(next(x.split()[1] for x in (proc/'fdinfo'/fd.name).read_text().splitlines() if x.startswith('flags:')),8)
                    if flags&os.O_ACCMODE: writers.append({'pid':int(proc.name),'path':name})
                except (FileNotFoundError,ProcessLookupError):pass
                except PermissionError:denied.append('descriptor')
        except (FileNotFoundError,ProcessLookupError):pass
        except PermissionError:denied.append('process')
    schedule_refs=[]
    for root in ('/etc/cron.d','/etc/cron.daily','/etc/cron.hourly','/etc/cron.weekly',
                 '/etc/cron.monthly','/var/spool/cron/crontabs'):
        try:
            for p in pathlib.Path(root).iterdir():
                if not p.is_file():continue
                try:
                    text=p.read_text(errors='replace').lower()
                    if any(x in text for x in ('hostsguardian','policy.json')):schedule_refs.append(str(p))
                except PermissionError:denied.append('schedule')
        except FileNotFoundError:pass
        except PermissionError:denied.append('schedule-directory')
    user_timers=None
    try:
        timer_command=['env','XDG_RUNTIME_DIR=/run/user/1000','systemctl','--user',
                       'list-timers','--all','--no-pager','--no-legend']
        if os.geteuid()==0:timer_command=['runuser','-u','lacel','--',*timer_command]
        raw=command(timer_command)
        # Only unit identifiers, never scheduled command lines or environments.
        user_timers=[x for x in raw.split() if x.endswith(('.service','.timer'))]
    except (GateFailure,PermissionError):denied.append('user-timers')
    backup=None
    try:
        base=pathlib.Path('/var/backups/hostsguardian/readiness-20261104T194614Z-6add568a51a6')
        backup=(digest(base/'backup.tar')=='2c115f7491e0c850888dfa5dc2d8d3f5ad5fc15adde35a7208bb6cdea04a77ee'
          and digest(base/'source-file-manifest.json')=='6c118e634074c8bcf8adb5c0b4f68bd640787969fee86612e450390599010443')
    except PermissionError:denied.append('backup')
    import shutil,ssl,http.client
    cert=pathlib.Path('/home/lacel/Documents/HostsGuardian-manual-de139856/security/server.pem')
    tls=False;cert_hash=None
    try:
        cert_hash=hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
        c=http.client.HTTPSConnection('192.168.1.193',3000,timeout=max(.01,min(3,deadline-now())),
            context=ssl.create_default_context(cafile=str(cert)))
        try:
            c.request('GET','/health');response=c.getresponse();response.read(4096)
            tls=response.status==401
        finally:c.close()
    except (OSError,ssl.SSLError):pass
    dns={}
    for transport in ('udp','tcp'):
        try:
            ok=True
            for domain,blocked in [('example.com',True),('example.net',False)]:
                output=command(['dig','@127.0.0.1',domain,'A','+time=2','+tries=1','+noall','+comments','+answer']
                               +(['+tcp'] if transport=='tcp' else []))
                answers=[line.split()[-1] for line in output.splitlines() if line and not line.startswith(';') and len(line.split())>=5]
                ok=ok and 'status: NOERROR' in output and bool(answers) and (all(a=='0.0.0.0' for a in answers) if blocked else all(a!='0.0.0.0' for a in answers))
            dns[transport]=ok
        except GateFailure:dns[transport]=False
    access=None
    try:
        for base in (str(pathlib.Path(OLD_EXE).parent),'/home/lacel/hg-staging/hybrid-v3-linux-20261104-9186a7fdeb92/publish'):
            for name in candidate_files:
                args=['/usr/bin/test','-x' if name=='HostsGuardian.DnsEngine' else '-r',base+'/'+name]
                if os.geteuid()==0:args=['runuser','-u','lacel','-g','lacel','--',*args]
                command(args)
        access=True
    except GateFailure:access=False
    final_pid=command(['systemctl','show',SystemdBackend.UNIT,'-p','MainPID','--value']).strip()
    if final_pid!=props['MainPID']:
        raise GateFailure('Engine changed during read-only collection')
    if int(final_pid)>0 and mon.get('processId')!=int(final_pid):
        raise NotReady('New Engine monitor not ready')
    live_exe=None
    if int(final_pid)>0:
        try:live_exe=os.readlink('/proc/'+final_pid+'/exe')
        except PermissionError:denied.append('live-executable')
    # User timers, indirect generic scripts and future root/lacel edits still
    # need explicit operator review. Inventory coverage cannot imply pause.
    return {'collector':'linux-readonly-v1','monotonic':now(),
        'bootId':pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
        'instanceId':mon.get('diagnostics',{}).get('instanceId') if int(final_pid)>0 else None,
        'pid':int(props['MainPID']),'active':props['ActiveState'],'restarts':int(props['NRestarts']),
        'exe':exe,'cwd':props['WorkingDirectory'],'needDaemonReload':props['NeedDaemonReload'],
        'liveExecutable':live_exe,
        'unitPaths':sorted(paths),'unitHashes':unit_hashes,
        'candidateFiles':payload('/home/lacel/hg-staging/hybrid-v3-linux-20261104-9186a7fdeb92/publish',candidate_files),
        'oldFiles':payload(str(pathlib.Path(OLD_EXE).parent),old_files),
        'liveFiles':payload(str(pathlib.Path(exe).parent),candidate_files) if exe else {},
        'writerInventoryComplete':os.geteuid()==0 and not any(x!='backup' for x in denied),
        'writerInventoryDenied':sorted(set(denied)),'userTimerUnits':user_timers,
        'writerDescriptors':writers,'scheduleReferences':schedule_refs,
        'unapprovedWriters':[x for x in writers if x['pid']!=int(props['MainPID'])] or [],
        'backupIntegrity':backup,'serviceAccessPass':access,
        'diskSpacePass':shutil.disk_usage('/var').free>=max(1024**3,3*(16*1024**2+16*1024**2)+100*1024**2),
        'dnsUdp':dns.get('udp'),'dnsTcp':dns.get('tcp'),'tlsVerified':tls,'certificateSha256':cert_hash,
        'monitor':{'schema':status.get('policySchemaVersion'),'revision':status.get('policyRevision'),'loaded':status.get('policyLoaded'),
          'restore':status.get('policyRestoreState'),'fault':status.get('persistenceFault'),
          'filtering':status.get('filteringEnabled'),'safeMode':status.get('emergencySafeMode'),
          'validator':validator.get('state'),'passiveL2':validator.get('passiveDnsL2State')}}

class SystemdBackend:
    """Bounded Linux operations for a separately authorized foreground cutover.

    Guard/readiness callbacks are existing operational/WPF evidence integration,
    not authentication bypasses. They have no default PASS implementation. The
    caller must validate their freshness, scope and provenance. No credential is
    accepted, extracted, stored or returned by this adapter.

    Release preparation and root-only approval manifest review precede T0. This
    adapter never overwrites release binaries or persistent production data.
    """
    UNIT = 'hostsguardian-engine.service'
    def __init__(self, *, old_files, candidate_files, persistent_paths, unit_files,
                 checkpoint_parent, preflight_proof, writer_guard, readiness,
                 authorized=False, lease_guard=lambda:False,runner=subprocess.run,monotonic=time.monotonic):
        self.old_files=old_files; self.candidate_files=candidate_files
        self.paths=tuple(persistent_paths); self.units=dict(unit_files)
        self.parent=pathlib.Path(checkpoint_parent)
        self.proof=preflight_proof; self.guard=writer_guard; self.readiness=readiness
        self.authorized=authorized; self.runner=runner; self.now=monotonic
        self.lease_guard=lease_guard
        self.attempted=set(); self.drop=pathlib.Path('/etc/systemd/system')/(self.UNIT+'.d')/DROPIN

    @classmethod
    def from_evidence(cls,provider,**kwargs):
        for key,approved_key in [('old_files','oldFiles'),('candidate_files','candidateFiles'),('unit_files','unitHashes')]:
            if key in kwargs and kwargs[key]!=provider.a[approved_key]:
                raise GateFailure('Adapter configuration differs from approved evidence')
            kwargs[key]=dict(provider.a[approved_key])
        if 'lease_guard' in kwargs:raise GateFailure('Lease guard cannot be overridden')
        return cls(preflight_proof=provider.preflight,writer_guard=provider.writer,
                   readiness=provider.readiness,lease_guard=provider.lease.held,**kwargs)

    def permit(self):
        if self.authorized is not True or not hasattr(os,'geteuid') or os.geteuid()!=0:
            raise GateFailure('Separate cutover authorization and Linux root required')
        if self.lease_guard() is not True:raise GateFailure('Exclusive operation lease lost or missing')

    def run(self, args, deadline):
        self.permit()
        remaining=deadline-self.now()
        if remaining<=0:raise TimeoutError('Command deadline')
        # No shell, no unbounded subprocess, no command/output in exception report.
        result=self.runner(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                           timeout=remaining,check=False)
        if result.returncode:raise GateFailure('OS command failed')
        return result.stdout.decode()

    def props(self, deadline):
        value=self.run(['systemctl','show',self.UNIT,'-p','ActiveState','-p','MainPID',
                        '-p','ExecStart','-p','WorkingDirectory','-p','NeedDaemonReload'],deadline)
        return dict(line.split('=',1) for line in value.splitlines() if '=' in line)

    @staticmethod
    def file_identity(path):
        p=pathlib.Path(path);s=p.lstat()
        if not stat.S_ISREG(s.st_mode):raise GateFailure('Expected regular non-link file')
        h=hashlib.sha256()
        with p.open('rb') as f:
            for data in iter(lambda:f.read(1048576),b''):h.update(data)
        return {'sha256':h.hexdigest(),'uid':s.st_uid,'gid':s.st_gid,
                'mode':stat.S_IMODE(s.st_mode),'mtimeNs':s.st_mtime_ns,'size':s.st_size,
                'xattrs':{n:hashlib.sha256(os.getxattr(p,n,follow_symlinks=False)).hexdigest()
                          for n in os.listxattr(p,follow_symlinks=False)}}

    def verify_files(self, base, files):
        if len(files)!=9:raise GateFailure('Nine-file release manifest required')
        root=pathlib.Path(base)
        for p in (root,*root.parents):
            s=p.lstat()
            if not stat.S_ISDIR(s.st_mode) or s.st_uid!=0 or s.st_mode&0o022:
                raise GateFailure('Untrusted release ancestor')
        for name,expected in files.items():
            if pathlib.PurePosixPath(name).name!=name:raise GateFailure('Invalid member')
            item=self.file_identity(root/name)
            if item['sha256']!=expected or item['uid']!=0 or item['mode']&0o022:
                raise GateFailure('Release identity/permissions mismatch')

    def preflight(self, deadline):
        self.permit()
        if set(self.paths)!=PERSISTENT_FILES:raise GateFailure('Persistent checkpoint selection incomplete or unexpected')
        # Proof-provider must cover reviewed manifests, exclusive root lease,
        # fresh backup, disk, service access, writer control and WPF readback.
        proofs=self.proof(deadline)
        require_all(proofs,PREFLIGHT)
        self.verify_old_release(deadline)
        self.verify_files(NEW_CWD,self.candidate_files)
        if self.drop.exists() or self.drop.is_symlink():raise GateFailure('Drop-in already exists')
        for p,h in self.units.items():
            if self.file_identity(p)['sha256']!=h:raise GateFailure('Original unit drift')
        self.writer_control(deadline)
        return proofs

    def writer_control(self, deadline):
        if self.guard(deadline) is not True:raise GateFailure('Writer control NOT VERIFIED')

    def persistent_fingerprint(self, deadline):
        if self.now()>=deadline:raise TimeoutError('Fingerprint deadline')
        result={p:self.file_identity(p) for p in self.paths}
        if self.now()>=deadline:raise TimeoutError('Fingerprint deadline')
        return result

    def confirm_pair(self, exe, cwd, deadline):
        p=self.props(deadline)
        if ('path='+exe+' ;') not in p.get('ExecStart','') or p.get('WorkingDirectory')!=cwd:
            raise GateFailure('Effective executable/CWD pair mismatch')
        if p.get('NeedDaemonReload')!='no':raise GateFailure('Pending daemon reload')
        if int(p.get('MainPID','0'))>0 and os.readlink('/proc/'+p['MainPID']+'/exe')!=exe:
            raise GateFailure('Live executable mismatch')

    def stop_and_wait(self, deadline):
        self.run(['systemctl','stop','--no-block',self.UNIT],deadline)
        while self.now()<deadline:
            p=self.props(deadline)
            if p.get('MainPID')=='0' and p.get('ActiveState')=='inactive':return
            time.sleep(min(.1,max(0,deadline-self.now())))
        raise TimeoutError('Service did not stop')

    def cold_checkpoint(self, deadline):
        self.permit();self.writer_control(deadline)
        p=self.props(deadline)
        if p.get('MainPID')!='0' or p.get('ActiveState')!='inactive':
            raise GateFailure('Cold checkpoint requires stopped service')
        # All source paths must be explicitly pinned, no directory recursion.
        sources=tuple(dict.fromkeys((*self.paths,*self.units)))
        before={n:self.file_identity(n) for n in sources}
        if sum(v['size'] for v in before.values())>16*1024*1024:
            raise GateFailure('Checkpoint size exceeds reviewed small-state budget')
        self.verify_checkpoint_parent()
        import tempfile
        destination=pathlib.Path(tempfile.mkdtemp(prefix='v3-cold-',dir=self.parent))
        os.chmod(destination,0o700)
        # Reuse the historical archive/metadata model; no extraction or restore.
        archive=destination/'checkpoint.tar'
        self.run(['tar','--create','--file',str(archive),'--format=pax','--acls',
                  '--xattrs','--xattrs-include=*','--numeric-owner','--no-recursion',
                  '-C','/','--',*[n.lstrip('/') for n in sources]],deadline)
        os.chmod(archive,0o600)
        import tarfile
        with tarfile.open(archive) as t:
            members=t.getmembers()
            if {m.name for m in members}!={n.lstrip('/') for n in sources} or len(members)!=len(sources):
                raise GateFailure('Checkpoint membership mismatch')
            for member in members:
                if not member.isfile():raise GateFailure('Checkpoint special member')
                f=t.extractfile(member);h=hashlib.sha256()
                for data in iter(lambda:f.read(1048576),b''):h.update(data)
                wanted=before['/'+member.name]
                if h.hexdigest()!=wanted['sha256'] or (member.uid,member.gid,member.mode)!=(wanted['uid'],wanted['gid'],wanted['mode']):
                    raise GateFailure('Checkpoint content/metadata mismatch')
        if before!={n:self.file_identity(n) for n in sources}:raise GateFailure('Checkpoint source drift')
        with (destination/'manifest.json').open('x') as f:
            json.dump({'files':before,'archiveSha256':self.file_identity(archive)['sha256']},f,indent=2)
        os.chmod(destination/'manifest.json',0o600)
        restored=destination/'restore-probe';restored.mkdir(mode=0o700)
        self.run(['tar','--extract','--file',str(archive),'--acls','--xattrs',
                  '--xattrs-include=*','--numeric-owner','--same-owner',
                  '--same-permissions','--delay-directory-restore','-C',str(restored)],deadline)
        for name,wanted in before.items():
            if self.file_identity(restored/name.lstrip('/'))!=wanted:
                raise GateFailure('Checkpoint metadata/restore mismatch')
        self.writer_control(deadline)
        if self.props(deadline).get('MainPID')!='0':raise GateFailure('Service changed during checkpoint')
        return {'quiescent':True,'hashes':True,'metadata':True,'readable':True}

    def verify_checkpoint_parent(self):
        for ancestor in (self.parent,*self.parent.parents):
            s=ancestor.lstat()
            if not stat.S_ISDIR(s.st_mode) or s.st_uid!=0 or s.st_mode&0o022:
                raise GateFailure('Untrusted checkpoint parent')

    def install_dropin(self, name, data, deadline):
        self.permit()
        if name!=DROPIN or data!=DROP_BYTES or self.drop.exists() or self.drop.is_symlink():
            raise GateFailure('Drop-in ownership gate')
        if self.props(deadline).get('MainPID')!='0':raise GateFailure('Service not stopped')
        import tempfile
        fd,tmp=tempfile.mkstemp(prefix='.hg-v3-',dir=self.drop.parent)
        try:
            os.fchmod(fd,0o600)
            with os.fdopen(fd,'wb') as f:f.write(data);f.flush();os.fsync(f.fileno())
            # link is atomic and refuses an existing destination, unlike replace.
            os.link(tmp,self.drop)
            directory=os.open(self.drop.parent,os.O_RDONLY|os.O_DIRECTORY)
            try:os.fsync(directory)
            finally:os.close(directory)
        finally:os.unlink(tmp)

    def remove_owned_dropin(self, name, expected, deadline):
        self.permit()
        if name!=DROPIN or expected!=DROP_SHA256:raise GateFailure('Unexpected drop-in request')
        if self.drop.is_symlink():raise GateFailure('Foreign drop-in link')
        if self.drop.exists():
            if self.file_identity(self.drop)['sha256']!=expected:raise GateFailure('Foreign drop-in bytes')
            self.drop.unlink()
        for p,h in self.units.items():
            if self.file_identity(p)['sha256']!=h:raise GateFailure('Original unit drift')

    def reload(self, deadline):self.run(['systemctl','daemon-reload'],deadline)
    def verify_old_release(self, deadline):self.verify_files(str(pathlib.Path(OLD_EXE).parent),self.old_files)
    def start_once(self, which, deadline):
        self.permit()
        if which not in ('candidate','rollback') or which in self.attempted:raise GateFailure('Start already attempted')
        self.attempted.add(which)
        self.run(['systemctl','start','--no-block',self.UNIT],deadline)
    def smoke(self, which, deadline):
        required=READINESS|({'hybrid_v3'} if which=='candidate' else set())
        while self.now()<deadline:
            try:
                result=self.readiness(which,deadline)
                if all(result.get(k) is True for k in required):return result
            except NotReady:pass
            time.sleep(min(.1,max(0,deadline-self.now())))
        raise TimeoutError('Readiness proof deadline')
    def stability_smoke(self, which, deadline):
        return self.smoke(which,deadline)

def require_all(values, names):
    # Only literal True means PASS; missing, None and truthy strings cannot pass.
    if any(values.get(k) is not True for k in names):
        raise GateFailure('Required proof missing or failed')

@dataclass(frozen=True)
class Result:
    status: str
    elapsed: float
    rollback_attempts: int
    rollback_smoke_target_met: bool
    outage_plan_exceeded: bool
    failure_phase: str | None
    failure_category: str | None

class Deployment:
    """Single-use controller. Backend owns actual I/O; no shell commands here.

    An exclusive backend lease must cover preflight through finalization.
    It must never expire silently into an authorized second deployment attempt.
    confirm_pair validates effective systemd values AND live executable as needed.
    persistent_fingerprint includes policy/users/audit/security and metadata;
    no backend operation may restore their contents.
    """
    def __init__(self, backend, monotonic=time.monotonic):
        self.b = backend; self.now = monotonic
        self.used = False; self.rollback_attempts = 0
        self.t0 = None; self.phase = 'preflight'

    def call(self, name, *args, limit):
        self.phase = name
        deadline = self.now() + limit
        if self.t0 is not None and self.rollback_attempts == 0:
            deadline = min(deadline, self.t0 + 60)
        if self.now() >= deadline: raise TimeoutError('Operation deadline')
        value = getattr(self.b, name)(*args, deadline=deadline)
        if self.now() >= deadline: raise TimeoutError('Operation deadline')
        return value

    def result(self, status, phase=None, category=None):
        elapsed = 0 if self.t0 is None else self.now() - self.t0
        return Result(status, elapsed, self.rollback_attempts,
                      status == 'ROLLBACK PASS' and elapsed <= 120,
                      elapsed > 180, phase, category)

    def execute(self):
        if self.used: raise GateFailure('Controller already used; no retry')
        self.used = True
        try:
            # No service changes, checkpoint or drop-in writes before all proofs.
            require_all(self.call('preflight', limit=30), PREFLIGHT)
            self.call('confirm_pair', OLD_EXE, OLD_CWD, limit=5)
            self.original = self.call('persistent_fingerprint', limit=5)
            self.call('writer_control', limit=5)
        except (Exception, KeyboardInterrupt) as error:
            return self.result('ABORT', self.phase, type(error).__name__)
        # Mark T0 BEFORE submitting stop: a timeout/signal can leave a queued job.
        self.t0 = self.now()
        try:
            self.call('stop_and_wait', limit=20)
            self.call('writer_control', limit=2)
            self.check_persistent()
            checkpoint = self.call('cold_checkpoint', limit=5)
            require_all(checkpoint, ('quiescent', 'hashes', 'metadata', 'readable'))
            self.check_persistent()
            self.call('install_dropin', DROPIN, DROP_BYTES, limit=3)
            self.call('reload', limit=3)
            self.call('confirm_pair', NEW_EXE, NEW_CWD, limit=3)
            self.call('start_once', 'candidate', limit=15)
            require_all(self.call('smoke', 'candidate', limit=10), READINESS | {'hybrid_v3'})
            self.check_persistent()
            # Backend performs the second measurement within five seconds; no
            # claim that sleeping alone establishes stable readiness.
            require_all(self.call('stability_smoke', 'candidate', limit=5), READINESS | {'hybrid_v3'})
            self.call('writer_control', limit=1)
            self.check_persistent()
            return self.result('DEPLOYMENT PASS')
        except (Exception, KeyboardInterrupt) as error:
            failure_phase, category = self.phase, type(error).__name__
            return self.rollback(failure_phase, category)

    def check_persistent(self):
        if self.call('persistent_fingerprint', limit=2) != self.original:
            raise GateFailure('Persistent data changed; never overwrite automatically')

    def rollback(self, failure_phase, category):
        if self.rollback_attempts:
            return self.result('INCIDENT', failure_phase, category)
        self.rollback_attempts = 1
        try:
            # Stop cancels a queued candidate start; timeout of a systemctl client
            # is not cancellation. A failed stop forbids configuration surgery.
            self.call('stop_and_wait', limit=20)
            self.call('writer_control', limit=2)
            self.check_persistent()
            # False means absent; any different bytes/link must be an incident.
            self.call('remove_owned_dropin', DROPIN, DROP_SHA256, limit=3)
            self.call('reload', limit=3)
            self.call('confirm_pair', OLD_EXE, OLD_CWD, limit=3)
            self.call('verify_old_release', limit=5)
            self.check_persistent()
            self.call('start_once', 'rollback', limit=15)
            require_all(self.call('smoke', 'rollback', limit=20), READINESS)
            require_all(self.call('stability_smoke', 'rollback', limit=5), READINESS)
            self.call('writer_control', limit=1)
            self.check_persistent()
            return self.result('ROLLBACK PASS', failure_phase, category)
        except (Exception, KeyboardInterrupt) as error:
            # No second rollback/start and no policy restore. Keep writer pause;
            # signal handler must record incident rather than recursively recover.
            return self.result('INCIDENT', self.phase, type(error).__name__)

    def supervised(self):
        """Foreground main-thread signals only; restore caller handlers always.

        No daemon/timer, child launcher or SIGHUP immunity is created. SIGKILL,
        host crash and a backend ignoring deadlines remain outside this proof.
        """
        previous = {}
        def interrupt(signum, frame):
            raise Interrupted('Operator interruption')
        try:
            for name in ('SIGINT', 'SIGTERM', 'SIGHUP'):
                sig = getattr(signal, name, None)
                if sig is not None:
                    previous[sig] = signal.signal(sig, interrupt)
            return self.execute()
        finally:
            for sig, handler in previous.items(): signal.signal(sig, handler)

def inspection_main(argv):
    """Hash-pinned root read-only inspection; no arming/activation argument exists."""
    if len(argv)!=5 or argv[1]!='--inspect':
        raise GateFailure('Only hash-pinned read-only inspection is supported')
    config=pathlib.Path(argv[2])
    if hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest()!=argv[4]:
        raise GateFailure('Inspector hash mismatch')
    if config.is_symlink() or hashlib.sha256(config.read_bytes()).hexdigest()!=argv[3]:
        raise GateFailure('Approved baseline hash mismatch')
    if os.name!='posix' or os.geteuid()!=0:raise GateFailure('Local Linux sudo required for complete inspection')
    approved=json.loads(config.read_text())
    started=time.monotonic()
    snapshot=readonly_linux_snapshot(started+30,candidate_files=approved['candidateFiles'],old_files=approved['oldFiles'])
    class NotAcquired:
        def held(self):return False
    provider=EvidenceProvider(approved,lambda d:snapshot,NotAcquired())
    proofs=provider.preflight(time.monotonic()+5)
    # No operator pause, API session, cutover approval or lease is fabricated.
    report={'snapshot':snapshot,'preflight':{k:'PASS' if v is True else
        'PENDING APPROVAL' if k=='separate_cutover_approval' and v is None else
        'NOT VERIFIED' if v is None or k=='exclusive_attempt' else 'FAIL' for k,v in proofs.items()},
        'collectorElapsedSeconds':time.monotonic()-started,'productionChanges':False,
        'authAttempt':False,'cutover':'NOT AUTHORIZED / NOT ATTEMPTED'}
    parent=pathlib.Path('/var/lib/hostsguardian-readiness-reports')
    for p in (parent,*parent.parents):
        s=p.lstat()
        if not stat.S_ISDIR(s.st_mode) or s.st_uid!=0 or s.st_mode&0o022:
            raise GateFailure('Untrusted safe report directory')
    import datetime
    stamp=datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    path=parent/('v3-readiness-'+stamp+'-'+argv[4][:12]+'.json')
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'w') as f:json.dump(report,f,indent=2)
    os.chmod(path,0o644)
    print(json.dumps({'safeReport':str(path),'deployment':'NOT ATTEMPTED','authAttempt':False}))

if __name__ == '__main__':
    import sys
    try:inspection_main(sys.argv)
    except Exception as error:
        print(json.dumps({'status':'BLOCKED','category':type(error).__name__,'deployment':'NOT ATTEMPTED'}))
        raise SystemExit(1)
