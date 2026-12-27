"""Background alerts from benign activity: NextronSystems/evtx-baseline (release v0.8.5, win10-client.tgz), logs of a Windows 10
client with software installation and ordinary use, published as a goodware baseline for Sigma. The same rules as for every other
collection are run on its Sysmon, Security, System and PowerShell logs. usage: extract_benign.py LOG_DIR OUT.pkl"""
import sys, pickle
OUT = sys.argv.pop(); D = sys.argv[1]; sys.argv.append('/tmp')
import extract_alerts as x, json, evtx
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
x.lines = flat
F = ['Microsoft-Windows-Sysmon%4Operational.evtx', 'Security.evtx', 'System.evtx', 'Microsoft-Windows-PowerShell%4Operational.evtx', 'Windows PowerShell.evtx']
R = [x.evaluate((f, D + '/' + f, dict(tactic='benign', tech=[]))) for f in F]
pickle.dump(R, open(OUT, 'wb')); print({r['name']: (r['n'], len(r['alerts'])) for r in R})
