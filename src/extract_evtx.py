"""Confirmation data: EVTX-ATTACK-SAMPLES, one file = one activity. usage: extract_evtx.py DATA_ROOT OUT.pkl"""
import sys, glob, json, os, pickle
import evtx
OUT = sys.argv.pop(); sys.argv.append('/tmp')
import extract_alerts as x
def flat(path):
    for r in evtx.PyEvtxParser(path).records_json():
        e = json.loads(r['data'])['Event']; s = e['System']; g = lambda v: v.get('#text') if isinstance(v, dict) else v; d = {}
        for k in ('EventData', 'UserData'):
            v = e.get(k)
            while isinstance(v, dict) and len(v) <= 2 and any(isinstance(q, dict) and n != '#attributes' for n, q in v.items()): v = next(q for n, q in v.items() if isinstance(q, dict) and n != '#attributes')
            if isinstance(v, dict): d.update({a: ('' if b is None else str(b)) for a, b in v.items() if not isinstance(b, (dict, list))})
        d.update(Channel=s.get('Channel') or '', EventID=str(g(s.get('EventID'))), Hostname=s.get('Computer') or '?', ExecutionProcessID=((s.get('Execution') or {}).get('#attributes') or {}).get('ProcessID')); d['@timestamp'] = s['TimeCreated']['#attributes']['SystemTime']
        if 'SourceProcessGUID' in d: d['SourceProcessGuid'] = d['SourceProcessGUID']
        yield json.dumps(d)
x.lines = flat; root = sys.argv[1] + '/evtx-samples'; R = []
for p in sorted(glob.glob(root + '/**/*.evtx', recursive=True)):
    tac = os.path.relpath(p, root).split('/')[0]; R.append(x.evaluate((os.path.relpath(p, root), p, dict(tactic=tac.lower().replace(' ', '-')))))
pickle.dump(R, open(OUT, 'wb')); n = [len(r['alerts']) for r in R]; print(len(R), 'files', sum(r['n'] for r in R), 'events', sum(n), 'alerts', sum(a > 0 for a in n), 'files with alerts')
