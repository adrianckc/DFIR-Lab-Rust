import ctypes, ctypes.wintypes as wt
from pathlib import Path
import subprocess, sys, time, json, re, hashlib, statistics, os
root=Path(sys.argv[1]).resolve()
bench=root/'verification'
bench.mkdir()
bins={v:root/v/'target/release/dfir-lab.exe' for v in ('baseline','candidate')}
f=root/'baseline/fixtures'
class PMC(ctypes.Structure):
    _fields_=[('cb',wt.DWORD),('PageFaultCount',wt.DWORD)]+[(n,ctypes.c_size_t) for n in ('PeakWorkingSetSize','WorkingSetSize','QuotaPeakPagedPoolUsage','QuotaPagedPoolUsage','QuotaPeakNonPagedPoolUsage','QuotaNonPagedPoolUsage','PagefileUsage','PeakPagefileUsage')]
mem=ctypes.WinDLL('psapi').GetProcessMemoryInfo
mem.argtypes=[wt.HANDLE,ctypes.POINTER(PMC),wt.DWORD]; mem.restype=wt.BOOL

def call(v,args,code=0):
    start=time.perf_counter_ns()
    p=subprocess.Popen([str(bins[v]),*map(str,args)],cwd=bench,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    peak=0
    while p.poll() is None:
        m=PMC(); m.cb=ctypes.sizeof(m)
        if mem(wt.HANDLE(int(p._handle)),ctypes.byref(m),m.cb): peak=max(peak,m.PeakWorkingSetSize)
        time.sleep(.002)
    elapsed=(time.perf_counter_ns()-start)/1e6
    out,err=p.communicate()
    assert p.returncode==code,(v,args,p.returncode,out,err)
    m=PMC(); m.cb=ctypes.sizeof(m)
    if mem(wt.HANDLE(int(p._handle)),ctypes.byref(m),m.cb): peak=max(peak,m.PeakWorkingSetSize)
    metrics={'wall_ms':elapsed,'sampled_peak_bytes':peak or None}
    matches=re.search(rb'load_us=(\d+) parse_us=(\d+) write_us=(\d+)',err)
    if matches: metrics.update(dict(zip(('load_us','parse_us','write_us'),map(int,matches.groups()))))
    return metrics,(out,err)

def sha(data): return hashlib.sha256(data).hexdigest()
def read(case): return {p.name:p.read_bytes() for p in case.iterdir()}
def clean(case,receipt):
    assert case.resolve().parent==bench
    for filename in ('evidence.raw','manifest.json','report.json','report.html','report.csv'):
        (case/filename).unlink()
    case.rmdir()
    receipt.unlink()

def check_pair(label,fmt,inputfile,opts,keep=False):
    cases={v:bench/f'{label}-{v}' for v in bins}
    receipts={v:bench/f'{label}-{v}.receipt' for v in bins}
    for v in bins: call(v,['analyze',cases[v],fmt,inputfile,*opts,'--receipt',receipts[v],'--timings'])
    records={v:read(cases[v]) for v in bins}
    normalized={}
    for v,data in records.items():
        manifest=data.pop('manifest.json')
        m=json.loads(manifest)
        assert receipts[v].read_bytes()==(sha(manifest)+'\n').encode()
        assert m['files']=={name:sha(blob) for name,blob in data.items()}
        # Replace only the numeric timestamp in raw bytes, not JSON reserialization.
        normalized[v]=re.sub(rb'"created_utc_micros":\d+',b'"created_utc_micros":0',manifest)
        for w in bins: call(w,['verify-v3',cases[v],'--receipt',receipts[v]])
    assert records['baseline']==records['candidate']
    assert normalized['baseline']==normalized['candidate']
    report=json.loads(records['baseline']['report.json'])
    print(label, 'parity', {n:len(d) for n,d in records['baseline'].items()}, 'lines', report['lines'], flush=True)
    sizes={n:len(d) for n,d in records['baseline'].items()}
    if not keep:
        for v in bins: clean(cases[v],receipts[v])
    return sizes, cases, receipts

row=(f/'v3-journal.jsonl').read_bytes().splitlines()[0]
near=bench/'near.jsonl'; near.write_bytes((row.ljust(511)+b'\n')*16384)
rows30=bench/'rows30.jsonl'; rows30.write_bytes((row+b'\n')*30000)
corpora=[('journal','journal',f/'v3-journal.jsonl',[]),('auth','auth',f/'v3-auth.txt',['--year','2025','--offset','+08:00','--boot','b1']),('audit','audit',f/'v3-audit.txt',['--boot','boot-a']),('near','journal',near,[]),('rows30','journal',rows30,[])]
parity={}
for label,fmt,p,opts in corpora:
    sizes,cases,receipts=check_pair(label,fmt,p,opts,keep=label=='journal')
    parity[label]=sizes
    if label=='journal': tamper_case=cases['candidate']; tamper_receipt=receipts['candidate']; baseline_case=cases['baseline']; baseline_receipt=receipts['baseline']
# tamper: stale hash and rewritten hash, short and long, receipt, actual output symlink, artifact cap.
data=(tamper_case/'report.json').read_bytes()
manifest=(tamper_case/'manifest.json').read_bytes()
for mutant in (data[:-1],data+b' ',b'X'+data[1:]):
    (tamper_case/'report.json').write_bytes(mutant)
    for v in bins:
        _,(_,err)=call(v,['verify-v3',tamper_case],2)
        assert b'Hash mismatch' in err,err
    (tamper_case/'manifest.json').write_bytes(manifest.replace(sha(data).encode(),sha(mutant).encode()))
    for v in bins:
        _,(_,err)=call(v,['verify-v3',tamper_case],2)
        assert b'Report does not match replayed evidence' in err,err
    (tamper_case/'manifest.json').write_bytes(manifest)
(tamper_case/'report.json').write_bytes(data)
receipt= tamper_receipt.read_bytes()
tamper_receipt.write_bytes(b'0'*64+b'\n')
for v in bins: call(v,['verify-v3',tamper_case,'--receipt',tamper_receipt],2)
tamper_receipt.write_bytes(receipt)
p=tamper_case/'report.json'
with p.open('wb') as fh: fh.truncate(16*1024*1024+1)
for v in bins: call(v,['verify-v3',tamper_case],2)
p.write_bytes(data)
p.unlink()
try:
    p.symlink_to(baseline_case/'report.json')
except OSError as e:
    print('Report symlink check skipped:',e.winerror,flush=True)
    symlink='skipped privilege '+str(e.winerror)
else:
    for v in bins: call(v,['verify-v3',tamper_case],2)
    p.unlink()
    symlink='passed'
p.write_bytes(data)
for v in bins: call(v,['verify-v3',tamper_case,'--receipt',tamper_receipt])
clean(tamper_case,tamper_receipt); clean(baseline_case,baseline_receipt)
print('Tamper cases passed; symlink:',symlink,flush=True)

# For each corpus one warmup per variant, then alternating order, independent case.
samples=[]
for label,fmt,inputfile,opts in [corpora[i] for i in (0,3,4)]:
    for i in range(-1,7):
        for v in (('baseline','candidate') if i%2==0 else ('candidate','baseline')):
            case=bench/f'bench-{label}-{i}-{v}'
            receipt=bench/f'bench-{label}-{i}-{v}.receipt'
            analyze,_=call(v,['analyze',case,fmt,inputfile,*opts,'--receipt',receipt,'--timings'])
            verify,_=call(v,['verify-v3',case,'--receipt',receipt])
            clean(case,receipt)
            if i>=0:
                samples.append({'corpus':label,'variant':v,'run':i,'analyze':analyze,'verify':verify})
    print('benchmark complete',label,flush=True)
medians={}
for label in ('journal','near','rows30'):
    medians[label]={}
    for v in bins:
        relevant=[x for x in samples if x['variant']==v and x['corpus']==label]
        medians[label][v]={}
        for phase in ('analyze','verify'):
            medians[label][v][phase]={k:statistics.median([x[phase][k] for x in relevant if x[phase].get(k) is not None]) for k in relevant[0][phase] if any(x[phase].get(k) is not None for x in relevant)}
result={'parity_artifact_sizes':parity,'symlink_check':symlink,'samples':samples,'medians':medians}
(root/'results.json').write_text(json.dumps(result,indent=2))
print(json.dumps(medians,indent=2))
