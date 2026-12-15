"""Evaluate Sigma rules over every Windows host recording. Usage: extract_alerts.py DATA_ROOT OUT_DIR"""
import re, sys, os, glob, json, zipfile, tarfile, yaml, pickle, collections, time
from multiprocessing import Pool
import pandas as pd
import sigma_engine as se
root, out = sys.argv[1:3]; sd = root + '/Security-Datasets/datasets/'
RULES, NR, SKIP = se.load(root + '/sigma')
def lines(p):
    if p.endswith('.zip'):
        z = zipfile.ZipFile(p)
        for n in z.namelist():
            if n.endswith('.json') and not n.startswith('__MACOSX'): yield from z.open(n)
    elif p.endswith('.tar.gz'):
        t = tarfile.open(p)
        for m in t.getmembers():
            if m.isfile() and m.name.endswith('.json') and '/._' not in '/' + m.name: yield from t.extractfile(m)
def pid(v):
    v = str(v or '')
    try: return int(v, 16) if v.startswith('0x') else int(v)
    except ValueError: return None
def work(job):  # one cache file per recording, so an interrupted run resumes
    c = out + '/cache/' + re.sub(r'\W+', '_', job[0]) + '.pkl'
    if os.path.exists(c): return pickle.load(open(c, 'rb'))
    r = evaluate(job); pickle.dump(r, open(c, 'wb')); print(job[0], r['n'], len(r['alerts']), flush=True); return r
def evaluate(job):
    name, path, meta = job; A, P, N, L = [], {}, [], []; pidmap = {}; n = 0; chans = collections.Counter()
    for l in lines(path):
        try: e = json.loads(l)
        except ValueError: continue
        n += 1; ch = str(e.get('Channel', '')); i = str(e.get('EventID', '')); e['EventID'] = i
        h = str(e.get('Hostname') or e.get('Computer') or '?').lower().split('.')[0]; ts = str(e.get('@timestamp') or e.get('EventTime') or e.get('UtcTime') or '')
        sysm = ch.endswith('Sysmon/Operational'); g = e.get('ProcessGuid') or e.get('SourceProcessGuid') or e.get('SourceProcessGUID')
        if sysm and i == '1':
            P[g] = (e.get('ParentProcessGuid'), str(e.get('Image', '')), h, ts); pidmap.setdefault((h, pid(e.get('ProcessId'))), []).append((ts, g))
        elif sysm and g: pidmap.setdefault((h, pid(e.get('ProcessId') or e.get('SourceProcessId'))), [(ts, g)])
        if sysm and i == '3': N.append((ts, h, g, e.get('SourceIp'), e.get('DestinationIp'), e.get('DestinationHostname'), e.get('DestinationPort')))
        if ch.lower() == 'security' and i == '4624': L.append((ts, h, e.get('TargetLogonId'), e.get('TargetUserName'), e.get('IpAddress'), e.get('LogonType')))
        for k in se.route(e):
            for r in RULES.get(k, ()):
                if r['ids'] and i not in r['ids']: continue
                if r['f'](e):
                    A.append(dict(rec=name, ts=ts, host=h, rule=r['id'], title=r['title'], level=r['level'], tech=r['tech'], tactic=r['tactic'], guid=g, pid=pid(e.get('ProcessId') if sysm or ch.lower() == 'security' else e.get('ExecutionProcessID')),
                        tguid=e.get('TargetProcessGuid') or e.get('TargetProcessGUID'), logon=e.get('LogonId') or e.get('SubjectLogonId') or e.get('TargetLogonId'), user=str(e.get('User') or e.get('SubjectUserName') or e.get('AccountName') or ''),
                        image=str(e.get('Image') or e.get('NewProcessName') or e.get('SourceImage') or ''), target=str(e.get('TargetFilename') or e.get('TargetObject') or e.get('PipeName') or ''), dst=e.get('DestinationIp'), eid=i))
    for a in A:
        if not a['guid'] and a['pid'] is not None:
            c = [g for t, g in pidmap.get((a['host'], a['pid']), []) if t <= a['ts']] or [g for t, g in pidmap.get((a['host'], a['pid']), [])]
            a['guid'] = c[-1] if c else None
    return dict(name=name, n=n, alerts=A, proc=P, net=N, logon=L, meta=meta)
if __name__ == '__main__':
    os.makedirs(out + '/cache', exist_ok=True); jobs, seen = [], set()
    for f in sorted(glob.glob(sd + 'atomic/_metadata/*.yaml')):
        y = yaml.safe_load(open(f)); m = [x for x in y.get('attack_mappings') or [] if str(x.get('technique')) != 'T0000']
        if not m or 'Windows' not in (y.get('platform') or []): continue
        for x in y.get('files') or []:
            if str(x.get('type', '')).lower() != 'host': continue
            p = sd + x['link'].split('/datasets/', 1)[1]
            if os.path.exists(p) and p not in seen:
                seen.add(p); jobs.append((os.path.basename(p).split('.')[0] + '|' + y['id'], p, dict(title=y['title'], tech=sorted({str(a['technique']) for a in m}), tactics=sorted({t for a in m for t in a.get('tactics') or []}))))
    for d in (1, 2): jobs.append((f'apt29_day{d}', f'{sd}compound/apt29/day{d}/apt29_evals_day{d}_manual.zip', {}))
    t0 = time.time(); jobs.sort(key=lambda j: -os.path.getsize(j[1]))
    with Pool(2) as p: R = p.map(work, jobs, chunksize=1)
    pickle.dump(R, open(out + '/alerts.pkl', 'wb'))
    s = pd.DataFrame([dict(recording=r['name'], events=r['n'], alerts=len(r['alerts']), rules=len({a['rule'] for a in r['alerts']}), hosts=len({a['host'] for a in r['alerts']}), technique=' '.join(r['meta'].get('tech', []))) for r in R]).sort_values('recording')
    s.to_csv(out + '/recordings.csv', index=False); json.dump(dict(rules_loaded=NR, skipped=dict(SKIP), seconds=time.time() - t0, events=int(s.events.sum()), alerts=int(s.alerts.sum())), open(out + '/extract_summary.json', 'w'), indent=1)
    print(s.describe(), s.head(12).to_string(), open(out + '/extract_summary.json').read())
