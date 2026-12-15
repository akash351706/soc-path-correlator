import os, json, numpy as np, pandas as pd, matplotlib; matplotlib.use('Agg'); import matplotlib.pyplot as plt
plt.rcParams.update({'font.size': 8, 'axes.titlesize': 9, 'axes.labelsize': 9, 'xtick.labelsize': 7, 'ytick.labelsize': 7, 'legend.fontsize': 8, 'legend.frameon': False, 'axes.spines.top': False, 'axes.spines.right': False, 'axes.titlelocation': 'left', 'savefig.dpi': 400, 'savefig.bbox': 'tight'})
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'); BLUE, GREY, ORANGE, TEAL, LIGHT = '#1F4E9E', '#6B6B6B', '#C8641B', '#1B7F79', '#BDBDBD'
def check(fig, path, w=None): plt.close(fig)
def panel_letter(ax, s, dx=-.18, dy=1.02): ax.text(dx, dy, s, transform=ax.transAxes, fontweight='bold', fontsize=10)
def boxes(ax, B, A):
    """plain block diagram. B: name -> (x, y, w, h, text, colour); A: list of (from, to, label)"""
    from matplotlib.patches import FancyBboxPatch
    for n, (x, y, w, h, t, c) in B.items():
        ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle='round,pad=0,rounding_size=.08', fc=c + '18', ec=c, lw=1.1)); ax.text(x + w / 2, y + h / 2, t, ha='center', va='center', fontsize=7, linespacing=1.3)
    for p, q, (s, e) in A: ax.annotate('', xy=e, xytext=s, arrowprops=dict(arrowstyle='-|>', lw=1, color=GREY, shrinkA=1, shrinkB=1))
    ax.axis('off')

R = ROOT + '/results/'; O = ROOT + '/figures/'; S = json.load(open(R + 'summary.json'))
fig, ax = plt.subplots(figsize=(7.2, 2.2)); ax.set_xlim(0, 10); ax.set_ylim(0, 2.6); T = [('Host telemetry\nSysmon, Security\nPowerShell', GREY), ('Sigma rules\n2,340 rules: level,\ntechnique', BLUE), ('Hybrid graph\nentities + host\nadjacency', BLUE), ('Incidents\nconnected\ncomponents', TEAL), ('Ranking\nadditive feature\ncontributions', ORANGE)]
boxes(ax, {i: (i * 2.06, .6, 1.72, 1.35, t, c) for i, (t, c) in enumerate(T)}, [(0, 0, ((i * 2.06 + 1.72, 1.27), ((i + 1) * 2.06, 1.27))) for i in range(4)]); fig.savefig(O + 'fig1_overview.png'); check(fig, O + 'fig1_overview.png')
C = pd.read_csv(R + 'correlation.csv'); M = {'Hybrid graph (proposed)': (BLUE, 'o', '-'), 'Host + time gap': (ORANGE, 's', '--'), 'Any shared process or logon': (TEAL, '^', '-.'), 'Entity graph, no host term': (GREY, 'v', ':'), 'Host + tactic + time gap': (LIGHT, 'D', '--')}
fig, ax = plt.subplots(1, 2, figsize=(7.2, 3.1), sharex=True, gridspec_kw=dict(wspace=.3)); W = sorted(C.window.unique())
for k, (c, mk, ls) in M.items():
    for a, col in zip(ax, ('F1', 'precision')):
        g = C[C.method == k].groupby('window')[col]; a.errorbar([w / 60 for w in W], g.mean(), 1.96 * g.std() / 10, color=c if c != LIGHT else '#8F8F8F', marker=mk, ls=ls, ms=4.5, lw=2 if 'prop' in k else 1.2, capsize=2, label=k)
for a, t, l in zip(ax, ('Pairwise F1', 'Pairwise precision'), 'ab'): a.set_xscale('log'); a.set_xticks([2, 5, 15, 30, 60, 120], ['2', '5', '15', '30', '60', '120']); a.minorticks_off(); a.set_ylabel(t); a.set_xlabel('Window holding 8 concurrent attacks (min)'); a.set_ylim(.3, 1.02); panel_letter(a, l, dx=-.16)
fig.legend(*ax[0].get_legend_handles_labels(), loc='lower center', ncol=3, bbox_to_anchor=(.5, -.17)); fig.savefig(O + 'fig2_correlation.png'); check(fig, O + 'fig2_correlation.png')
I = pd.read_csv(R + 'shap_importance.csv'); F = np.mean(S['lr_coef'], 0); L = dict(rule_rarity='Rarest rule in incident', mean_level='Mean rule severity', user_context='Share with named user', n_rules='Distinct rules', n_alerts='Alerts', powershell_share='PowerShell share', n_tactics='Distinct tactics', lineage_depth='Process lineage depth', duration_min='Duration', n_processes='Processes', n_images='Executables', n_techniques='Distinct techniques', max_level='Maximum severity', n_hosts='Hosts')
I = I.iloc[::-1]; y = np.arange(len(I)); co = dict(zip(S['lr_features'], F)); sd = dict(zip(S['lr_features'], np.std(S['lr_coef'], 0)))
fig, ax = plt.subplots(1, 2, figsize=(7.2, 3.4), sharey=True, gridspec_kw=dict(wspace=.08)); ax[0].barh(y, I.mean_abs_shap, xerr=I.sd_over_folds, color=BLUE, height=.62, error_kw=dict(lw=.8, ecolor=GREY)); ax[0].set_yticks(y, [L[f] for f in I.feature]); ax[0].set_xlabel('Mean |SHAP|, boosted trees (log-odds)')
v = [co[f] for f in I.feature]; ax[1].errorbar(v, y, xerr=[sd[f] for f in I.feature], fmt='o', color=ORANGE, ms=4.5, lw=.9, ecolor=GREY); ax[1].axvline(0, color=GREY, lw=.8); ax[1].set_xlabel('Standardised logistic coefficient'); panel_letter(ax[0], 'a', dx=-.5); panel_letter(ax[1], 'b', dx=-.05); fig.savefig(O + 'fig3_explanations.png'); check(fig, O + 'fig3_explanations.png')
fig, ax = plt.subplots(figsize=(3.5, 2.6))
for d, c, mk in ((1, BLUE, 'o'), (2, ORANGE, 's')):
    q = pd.read_csv(f'{R}apt29_day{d}_curve.csv'); ax.plot(np.r_[0, q['rank']], np.r_[0, q.coverage], color=c, marker=mk, ms=4, label=f'APT29 day {d}')
ax.set_xlabel('Incidents reviewed, in ranked order'); ax.set_ylabel('Plan techniques covered'); ax.set_ylim(0, 1); ax.legend(loc='upper left'); fig.savefig(O + 'fig4_apt29.png'); check(fig, O + 'fig4_apt29.png', 3.5)
