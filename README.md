# soc-path-correlator

Code and results for the manuscript *Explainable AI-Driven Security Event Correlation, Attack-Path Reconstruction and Incident Prioritisation for Intelligent SOC Operations* (not yet peer reviewed).

Runs Sigma rules over recorded Windows attacks, groups alerts with a hybrid graph, and ranks incidents with an explained model.

| Result | Value |
|---|---|
| Pairwise F1, 2 min to 120 min windows | 0.550 to 0.802 |
| Average precision of incident ranking | 0.872 (severity sum: 0.837) |
| APT29 plan techniques with an alert | 20 of 39 (day 1), 22 of 39 (day 2) |

At 15 and 30 minute windows a simple host-and-time rule is equal or better. Rarity weighting did not help.

## Reproduce

```bash
pip install -r requirements.txt
bash scripts/fetch_data.sh data
cd src && PYTHONPATH=. python test_engine.py
PYTHONPATH=. python extract_alerts.py ../data ../results      # about 8 minutes on 2 cores; alerts.pkl is included
PYTHONPATH=. python experiment.py ../results/alerts.pkl ../data ../results && cd ..
python src/figures.py
```

The figures can be redrawn from the included result files without the data.

## Files

- `src/sigma_engine.py` rule evaluator; `src/extract_alerts.py` events to alerts; `src/correlate.py` graph and baselines; `src/experiment.py` all experiments
- `results/` every number in the paper; `figures/` the paper figures; `scripts/fetch_data.sh` public data at fixed commits

## Limits

The host-time term was added after a first version did poorly on streams built from the test recordings. Parameters were tuned on development recordings only, but the design was not blind to the test set, so the correlation results are exploratory until repeated on new recordings.

The relevance label is a proxy built from technique tags. No analyst took part.

## Data and licence

The data belong to their original projects and are not redistributed here. The code is under the MIT licence. Generative AI (Claude, Anthropic) was used to write the code.
