"""Third unseen collection: Splunk attack_data (commit 5950536c63), Sysmon logs of attack techniques. One file = one activity.
Selection, fixed before any alert was seen: every windows-sysmon*.log under datasets/attack_techniques between 2 KB and 10 MB, duplicates by content removed (160 files).
The technique label is the mitre_technique of the folder's description file. usage: extract_splunk.py DATA_ROOT OUT.pkl"""
import sys, glob, os, json, re, pickle
import xml.etree.ElementTree as ET
OUT = sys.argv.pop(); root = sys.argv[1]; sys.argv.append('/tmp')
import extract_alerts as x
NS = '{http://schemas.microsoft.com/win/2004/08/events/event}'
def flat(path):
    for line in open(path, errors='replace'):
        line = line.strip()
        if not line.startswith('<Event'): continue
        try: e = ET.fromstring(line)
        except ET.ParseError: continue
        s = e.find(NS + 'System'); d = {}
        for q in e.iter(NS + 'Data'):
            if q.get('Name'): d[q.get('Name')] = q.text or ''
        g = lambda t: s.find(NS + t)
        ex = g('Execution'); tc = g('TimeCreated')
        d.update(Channel=(g('Channel').text if g('Channel') is not None else '') or '', EventID=(g('EventID').text if g('EventID') is not None else ''), Hostname=(g('Computer').text if g('Computer') is not None else '?') or '?', ExecutionProcessID=ex.get('ProcessID') if ex is not None else None)
        d['@timestamp'] = tc.get('SystemTime') if tc is not None else ''
        if 'SourceProcessGUID' in d: d['SourceProcessGuid'] = d['SourceProcessGUID']
        yield json.dumps(d)
x.lines = flat; base = root + '/splunk_attack_data/datasets/attack_techniques/'; R = []
for l in open(root + '/splunk_select.tsv'):
    p = l.split('\t')[0]; rel = p.replace('datasets/attack_techniques/', ''); f = root + '/splunk_logs/' + rel.replace('/', '__'); folder = base + os.path.dirname(rel)
    tech = sorted({t for y in glob.glob(folder + '/*.yml') for t in re.findall(r'\bT\d{4}(?:\.\d{3})?\b', open(y).read())})
    try: R.append(x.evaluate((rel, f, dict(tactic='other', tech=sorted({t.split('.')[0] for t in tech}) or [rel.split('/')[0].split('.')[0]]))))
    except Exception as e: print('skipped', rel, repr(e)[:80])
pickle.dump(R, open(OUT, 'wb')); n = [len(r['alerts']) for r in R]; print(len(R), 'files', sum(r['n'] for r in R), 'events', sum(n), 'alerts', sum(a > 0 for a in n), 'with alerts', sum(a >= 2 for a in n), 'with two or more')
