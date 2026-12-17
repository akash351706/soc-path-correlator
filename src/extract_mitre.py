"""Second confirmation collection: EVTX-to-MITRE-Attack, one file = one activity; one file that also occurs in EVTX-ATTACK-SAMPLES is left out. usage: extract_mitre.py DATA_ROOT OUT.pkl"""
import sys, glob, os, re, pickle, hashlib
root, out = sys.argv[1:3]; sys.argv = [sys.argv[0], root, '/tmp/unused.pkl']; s = open('extract_evtx.py').read(); exec(s[:s.index("x.lines = flat")]); x.lines = flat
h = lambda f: hashlib.sha256(open(f, 'rb').read()).hexdigest(); old = {h(f) for f in glob.glob(root + '/evtx-samples/**/*.evtx', recursive=True)}; R = []; base = root + '/EVTX-to-MITRE-Attack'
for p in sorted(glob.glob(base + '/**/*.evtx', recursive=True)):
    if h(p) in old: continue
    n = os.path.relpath(p, base); d = n.split('/'); t = re.match(r'TA\d+-(.*)', d[0]); k = re.match(r'(T\d{4})', d[1]) if len(d) > 2 else None
    try: R.append(x.evaluate((n, p, dict(tactic=t[1].strip().lower().replace(' ', '-') if t else 'other', tech=[k[1]] if k else []))))
    except Exception as e: print('skipped', n, repr(e)[:80])
pickle.dump(R, open(out, 'wb')); n = [len(r['alerts']) for r in R]; print(len(R), 'files', sum(r['n'] for r in R), 'events', sum(n), 'alerts', sum(a > 0 for a in n), 'with alerts', sum(a >= 3 for a in n), 'with three or more')
