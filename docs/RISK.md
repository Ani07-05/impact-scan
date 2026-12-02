# Change-risk ranking (`impact-scan risk`)

Ranks git commits by the probability that they introduce a vulnerability, so reviewers read the riskiest first.
It answers "which changes deserve attention", not "is this code vulnerable".

## Quick start

```bash
pip install 'impact-scan[ml]'

# 1. Build a labeled corpus from OSV advisories (PyPI, npm). Needs git and network.
impact-scan risk data build -e PyPI -o corpus.jsonl --max-repos 60

# 2. Train, calibrate and evaluate on repositories the model never saw.
impact-scan risk train corpus.jsonl

# 3. Score a branch.
impact-scan risk score origin/main..HEAD
impact-scan risk score origin/main..HEAD --format markdown --fail-on high   # CI gate
impact-scan risk card                                                       # how it was trained, how well it did
```

The model lives in `~/.cache/impact-scan/risk-model` (override with `IMPACT_SCAN_RISK_MODEL` or `--model`).
When a model is installed, the GitHub App adds a risk section to its PR comment.

## How it works

1. **Labels.** An OSV advisory names a fix commit. SZZ blame on the lines the fix removed finds the commit that
   introduced them (positive). OSV `introduced` commits are positives too. Fixes that touch many files, remove
   hundreds of lines, or only edit comments are skipped, because they blame unrelated commits. Identical diffs
   across forks are deduplicated before splitting.
2. **Features.** Churn, hunk shape, sensitive paths, dangerous-API additions and deltas per family
   (exec, deserialization, SQL, crypto, network, filesystem, XSS, secrets), sanitizer removal, token entropy,
   and TF-IDF of added code.
3. **Model.** Logistic regression (explainable) blended with gradient-boosted trees, then Platt-calibrated on
   out-of-fold predictions.
4. **Abstention.** Class-conditional split conformal prediction on repositories held out from training. A commit is
   `high` (only "vulnerable" is plausible), `low` (only "clean"), or `uncertain`. Per-class coverage matters at low
   positive rates, where marginal coverage would hide missed vulnerabilities.
5. **Explanation.** Top contributing features and tokens, plus the hunks whose removal lowers the score most
   (occlusion).
6. **Robustness.** `risk train` reports how scores move under renaming locals, reformatting, dead-code injection and
   comment injection. These transforms are not proven semantics-preserving.

## Evaluation protocol

- **Repository-disjoint.** Training, calibration and test sets never share a repo. Headline numbers come from
  5-fold grouped CV over all repos, with 95% CIs from bootstrapping repositories (commits within a repo are not
  independent).
- **Age confound, and how it is removed.** SZZ positives are old commits whose lines survived until a fix.
  If negatives are drawn from a different period, a baseline that uses only commit age (no code) scores
  PR-AUC ~0.67-0.74 and beats every model. Negatives are therefore drawn across the positives' whole time
  range, then each positive is paired with 5 negatives within 90 days. Positives lacking such neighbours
  are dropped (about 10%). Age then scores at chance, which `risk train` reports as a control.
- **Baselines.** age (no code), churn, keyword count.

Result on 28 held-out repos, 3 seeds (chance PR-AUC 0.167):

| Scorer | PR-AUC [95% CI] |
|---|---|
| age | 0.20 [0.19, 0.23] |
| keyword | 0.38 [0.34, 0.42] |
| churn | 0.43 [0.39, 0.46] |
| model | 0.51 [0.47, 0.55] |

Model minus churn: +0.08 [+0.05, +0.11], model ahead on 24-28 of 28 repos depending on seed.
Scores are relative rankings under the 1:5 matched design, not real-world probabilities.

## Limitations

- Labels are weak. Undiscovered vulnerabilities are labeled clean, so absolute scores understate true risk and
  precision numbers are pessimistic.
- Positives are rare (about 1%), so metrics on few repositories have wide confidence intervals. Read the
  model card's repository and sample counts before trusting a number.
- Trained on public Python/JS repositories with published advisories. Other languages and private code
  may behave differently.
- Model files are loaded with skops and refused if the hash differs from the model card or if they reference types
  outside scikit-learn, numpy and scipy.
