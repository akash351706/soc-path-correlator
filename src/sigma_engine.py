"""Small Sigma evaluator for Windows host telemetry (Sysmon, Security, PowerShell) in JSON lines.
Supports the modifiers and condition grammar used by SigmaHQ Windows rules; rules it cannot parse are skipped and counted."""
import re, glob, yaml, base64, ipaddress, collections
SYSMON = {'process_creation': ['1'], 'network_connection': ['3'], 'driver_load': ['6'], 'image_load': ['7'], 'create_remote_thread': ['8'],
 'raw_access_thread': ['9'], 'process_access': ['10'], 'file_event': ['11'], 'registry_add': ['12'], 'registry_delete': ['12'], 'registry_set': ['13'], 'registry_event': ['12', '13', '14'],
 'create_stream_hash': ['15'], 'pipe_created': ['17', '18'], 'wmi_event': ['19', '20', '21'], 'dns_query': ['22'], 'file_delete': ['23', '26']}
PS = {'ps_script': ('4104',), 'ps_module': ('4103',)}
SERVICE = {'security': 'Security', 'system': 'System', 'application': 'Application', 'windefend': 'Windows Defender/Operational', 'taskscheduler': 'TaskScheduler/Operational',
 'wmi': 'WMI-Activity/Operational', 'bits-client': 'Bits-Client/Operational', 'firewall-as': 'Firewall With Advanced Security/Firewall', 'powershell': 'PowerShell/Operational', 'powershell-classic': 'Windows PowerShell', 'sysmon': 'Sysmon/Operational'}
def route(ev):
    ch, i = str(ev.get('Channel', '')), str(ev.get('EventID', ''))
    k = []
    if ch.endswith('Sysmon/Operational'): k += [c for c, ids in SYSMON.items() if i in ids]
    if ch.endswith('PowerShell/Operational'): k += [c for c, ids in PS.items() if i in ids]
    k += ['svc:' + s for s, c in SERVICE.items() if ch.lower().endswith(c.lower())]
    return k
def _glob(v):
    out, i = '', 0
    while i < len(v):
        c = v[i]
        if c == '\\' and i + 1 < len(v) and v[i + 1] in '*?\\': out += re.escape(v[i + 1]); i += 2; continue
        out += '.*' if c == '*' else '.' if c == '?' else re.escape(c); i += 1
    return out
DASH = '-/–—―'
def _val(v, mods):
    vs = [v]
    if 'windash' in mods: vs = [re.sub(r'(^|\s)[-/]', lambda m: m.group(1) + d, str(v)) for d in DASH] + [str(v)]
    if 'wide' in mods or 'utf16le' in mods: vs = [str(x).encode('utf-16le') for x in vs]
    if 'base64offset' in mods:
        o = []
        for x in vs:
            b = x if isinstance(x, bytes) else str(x).encode()
            for k, (s, e) in enumerate([(0, None), (2, None), (3, None)]):
                t = base64.b64encode(b' ' * k + b).decode(); pad = (len(b) + k) % 3; o.append(t[s:{0: None, 1: -3, 2: -2}[pad]])
        vs = o
    elif 'base64' in mods: vs = [base64.b64encode(x if isinstance(x, bytes) else str(x).encode()).decode() for x in vs]
    return vs
def field(key, val):
    f, *mods = key.split('|')
    if set(mods) - {'contains', 'startswith', 'endswith', 'all', 're', 'i', 'cidr', 'windash', 'wide', 'utf16le', 'base64', 'base64offset', 'exists', 'cased', 'fieldref'}: raise ValueError(mods)
    vals = val if isinstance(val, list) else [val]
    if 'exists' in mods: return lambda e: (f in e) == bool(vals[0])
    if 'fieldref' in mods: return lambda e: any(e.get(f) == e.get(v) for v in vals)
    tests = []
    for v in vals:
        if v is None: tests.append(lambda e: e.get(f) in (None, '', '-')); continue
        if 'cidr' in mods:
            n = ipaddress.ip_network(v, strict=False)
            def t(e, n=n):
                try: return ipaddress.ip_address(e.get(f, '')) in n
                except ValueError: return False
            tests.append(t); continue
        cs = 'cased' in mods or 'base64offset' in mods
        if 're' in mods: r = re.compile(str(v), re.S | (re.I if 'i' in mods else 0)); g = lambda s, r=r: r.search(s) is not None
        else:
            kind = 'contains' if 'contains' in mods else 'startswith' if 'startswith' in mods else 'endswith' if 'endswith' in mods else 'eq'; gs = []
            for x in _val(v, mods):
                x = str(x); plain = not re.search(r'[*?]', x)
                if plain:
                    y = x.replace('\\\\', '\\'); y = y if cs else y.lower()
                    gs.append({'contains': lambda s, y=y: y in s, 'startswith': lambda s, y=y: s.startswith(y), 'endswith': lambda s, y=y: s.endswith(y), 'eq': lambda s, y=y: s == y}[kind])
                else:
                    q = _glob(x if cs else x.lower()); q = re.compile({'contains': q, 'startswith': '^' + q, 'endswith': q + r'\Z', 'eq': '^' + q + r'\Z'}[kind], re.S); gs.append(lambda s, q=q: q.search(s) is not None)
            g = (lambda s, gs=gs: any(h(s) for h in gs)) if cs else (lambda s, gs=gs: any(h(s.lower()) for h in gs))
        def t(e, g=g, memo={}):
            if f not in e: return False
            s = str(e[f]); o = memo.get(s)
            if o is None:
                if len(memo) > 20000: memo.clear()
                o = memo[s] = g(s)
            return o
        t.__defaults__ = (g, {}); tests.append(t)
    return (lambda e: all(t(e) for t in tests)) if 'all' in mods else (lambda e: any(t(e) for t in tests))
def selection(s):
    if isinstance(s, dict):
        fs = [field(k, v) for k, v in s.items()]; return lambda e: all(f(e) for f in fs)
    if isinstance(s, list):
        if all(isinstance(x, dict) for x in s): fs = [selection(x) for x in s]; return lambda e: any(f(e) for f in fs)
    raise ValueError('keyword selection')  # free-text keyword rules are not supported
def condition(c, sel):
    toks = re.findall(r'\(|\)|[\w*]+', c)
    if '|' in c: raise ValueError('aggregation')
    p = 0
    def names(pat): return [n for n in sel if (pat == 'them' and not n.startswith('_')) or re.fullmatch(pat.replace('*', '.*'), n)]
    def orx():
        nonlocal p; a = [andx()]
        while p < len(toks) and toks[p] == 'or': p += 1; a.append(andx())
        return a[0] if len(a) == 1 else (lambda e: any(f(e) for f in a))
    def andx():
        nonlocal p; a = [notx()]
        while p < len(toks) and toks[p] == 'and': p += 1; a.append(notx())
        return a[0] if len(a) == 1 else (lambda e: all(f(e) for f in a))
    def notx():
        nonlocal p; t = toks[p]
        if t == 'not': p += 1; f = notx(); return lambda e: not f(e)
        if t == '(': p += 1; f = orx(); p += 1; return f
        if t in ('1', 'all') and toks[p + 1] == 'of':
            fs = [sel[n] for n in names(toks[p + 2])]; p += 3
            return (lambda e: any(f(e) for f in fs)) if t == '1' else (lambda e: all(f(e) for f in fs))
        p += 1; return sel[t]
    f = orx()
    if p != len(toks): raise ValueError('condition')
    return f
LEVEL = {'informational': 0, 'low': 1, 'medium': 2, 'high': 3, 'critical': 4}
def load(root):
    by, skip, n = collections.defaultdict(list), collections.Counter(), 0
    for path in sorted(glob.glob(root + '/rules/windows/**/*.yml', recursive=True)):
        y = yaml.safe_load(open(path, encoding='utf-8')); ls = y['logsource']
        key = ls.get('category') or 'svc:' + str(ls.get('service'))
        if not (key in SYSMON or key in PS or key[4:] in SERVICE): skip['log source absent from telemetry'] += 1; continue
        try:
            d = dict(y['detection']); c = d.pop('condition'); d.pop('timeframe', None)
            if isinstance(c, list): c = '(' + ') or ('.join(c) + ')'
            f = condition(c, {k: selection(v) for k, v in d.items()})
        except (ValueError, KeyError, re.error, IndexError) as ex: skip['unsupported syntax'] += 1; continue
        tags = [t.lower() for t in y.get('tags') or []]
        ids = None  # cheap pre-filter on EventID for service rules
        if key.startswith('svc:'):
            for k, s in d.items():
                if k.startswith('sel') and isinstance(s, dict) and 'EventID' in s and re.fullmatch(r'[\w]+( and .*)?', c) and c.split()[0] == k:
                    v = s['EventID']; ids = {str(x) for x in (v if isinstance(v, list) else [v])}
        by[key].append(dict(id=y['id'], title=y['title'], level=LEVEL[y.get('level', 'medium')], f=f, ids=ids,
            tech=sorted({t[7:].upper() for t in tags if re.match(r'attack\.t\d', t)}), tactic=sorted({t[7:] for t in tags if re.match(r'attack\.[a-z]', t) and not re.match(r'attack\.[tgs]\d', t)}))); n += 1
    return by, n, skip
