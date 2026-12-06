# Branch-open trust in GitHub Actions OIDC federation to AWS

Code, codebook and data for the paper *Branch-Open Trust in GitHub Actions OIDC Federation to AWS: A Measurement of Trust Scope and Permissions in Public Infrastructure Code*. This release covers codebook v3 only. Every result in Section 3.5, Section 4 and the abstract can be recomputed from the files here.

## Quick start: check the paper's numbers

Python 3.9 or later, standard library only, no network.

```
python3 src/reproduce.py
```

The script recomputes every count, share, kappa, interval, test and scanner figure in those sections, compares each with the value printed in the manuscript, and writes `results/CHECK.md` (paper value, recomputed value, PASS or FAIL). It ends with `101 of 101 numbers match the manuscript.` and exits with code 0 when all match. It takes under a minute.

## Where each item in the paper comes from

| Paper item | Recomputed in | Inputs |
|---|---|---|
| Section 3.1 counts (6,716 candidates, 1,977 excluded, 806 kept) | `results/CHECK.md` | `data/coded_v3.csv` |
| Table 3 (trust codes) | `results/classifier_tables.md` | `data/coded_v3.csv` |
| Table 4 (trust by permission breadth), headline 39 of 341 | `results/classifier_tables.md` | `data/coded_v3.csv` |
| Table 6 (sensitivity) | `results/classifier_tables.md` | `data/coded_v3.csv` (columns `kept_strict`, `t2_trust`, `t2_breadth`, `p3a_poweruser_only`) |
| Section 3.5, Table 5: agreement between coders | `results/validation/stage1_report.md` | `data/validation/labels_A.csv`, `labels_B.csv` |
| Table 5: classifier against reference labels and against coder B | `results/validation/stage2_report.md` | `data/validation/sample.csv`, `reference_labels.csv`, `labels_B.csv` |
| Eq. (1), Table 5: corrected shares and intervals | `results/validation/stage2_report.md`, `estimates.csv` | `data/validation/*`, `data/coded_v3.csv` |
| Section 4.5, Table 8 (run history), Fisher's tests | `results/rq2/rq2_detail.md`, `results/CHECK.md` | `data/rq2/*`, `data/coded_v3.csv` |
| Section 4.6, Table 7 (scanner recall) | `results/rq3/rq3_recall.md` | `data/rq3/*`, `data/validation/*` |

Bootstrap intervals use 2,000 resamples with seed 20261130, so they reproduce exactly.

## Repository layout

```
CODEBOOK.md            coding rules for codebook v3, as given to both coders
data/
  coded_v3.csv         classifier output for every candidate file (hashed identifiers)
  validation/          the 220-item sample, both coders' labels, the reference labels
  rq2/                 GitHub Actions run-history metadata for RQ2
  rq3/                 Checkov, Trivy and KICS findings for RQ3
results/               written by src/reproduce.py
tests/, fixtures/      unit tests for the classifier on small example files: python3 tests/run_all.py
evidence/, demo-kit/   the owned-account check in Section 3.1: scripts that set up two roles (one trusting every ref,
                       one pinned to main) and the redacted CloudTrail record of the result
src/
  reproduce.py         recomputes and checks every number in the paper
  validate_coding.py   agreement, adjudication sheet, corrected prevalence (Eq. 1)
  rq2_detail.py        repository-level run-history analysis (Table 8)
  rq3_scanners.py      prepares files for the scanners and classifies their findings
  collect.py, gh.py, deployedness.py, classify.py, permissions.py,
  resolve_permissions.py, pipeline.py, classify_v3.py
                       collection, filter and classifier (needs a GitHub token)
  rq2_collect.py       reads run-history metadata from the GitHub REST API
  make_coder_package.py, serve_coding.py
                       build and serve the blind coding page used by both coders
SHA256SUMS             checksums of every file
```

## Data dictionary

Identifiers. `key` identifies a file, `repo` a repository (`repo_` + 12 hex), `path` a file path (`file_` + 12 hex + the original extension). All are keyed hashes (HMAC-SHA-256) with a private salt, so they join across files but cannot be reversed or looked up.

`data/coded_v3.csv`, one row per candidate file:

| Column | Meaning |
|---|---|
| `frame`, `shard` | search frame and size band that found the file |
| `kept`, `kept_strict` | passes at least 3 of the 4 deployedness signals; passes all 4 |
| `exclusions`, `signals_passed` | hard exclusions (for example tutorial paths); number of signals passed |
| `rung`, `trust_v3` | trust code under codebook v2 and v3 (Table 1) |
| `perm_breadth_final`, `breadth_v3` | permission breadth under v2 and v3 (Table 2) |
| `perm_source` | `same-file`, `cross-file` (resolved through a linked file) or `unresolved` |
| `aud_constrained`, `sub_format` | audience condition present; subject claim format |
| `sub_patterns` | the role's subject patterns, with owner and repository names replaced by `<owner>` and `<repo>` |
| `reason` | the classifier's one-line rationale for the trust code |
| `t2_trust`, `t2_breadth` | codes for files added when the threshold is lowered to 2 signals (Table 6); empty otherwise |
| `p3a_poweruser_only` | S2-with-P3a file whose only administrator-level grant is `PowerUserAccess` (Table 6) |

`data/validation/sample.csv`: `item_id`, `key`, sampling `stratum`, stratum size `stratum_N` (files the classifier placed in that stratum), and the classifier's codes. Strata S2×P3a, S2×P3b, S2×PCDK and S0/S1 are complete censuses. `labels_A.csv` and `labels_B.csv`: each coder's `trust`, `breadth` and `confidence`. `reference_labels.csv`: both coders' codes, `status` (agree or disagree) and the adjudicated `gold_trust` and `gold_breadth`.

`data/rq2/`: `files.csv` lists the target files (S2 with P3a, P3b or PCDK) and control files (S3r or S4 with the same codes); `repos.jsonl` holds each repository's status, default branch, archive flag and, for each workflow that uses `aws-actions/configure-aws-credentials`, its triggers; `runs.csv` holds one row per workflow run with `is_default`, `event`, run and credential-step conclusions and the run date. Branch names, run ids and workflow paths are not released.

`data/rq3/`: `scanned.csv` lists the 630 files given to the scanners; `findings.csv` holds one row per failed check (`tool`, `key`, `check_id`, `rule` title); `versions.txt` gives the scanner versions and scan date. How a check is classified as a trust or permission finding is set in `src/rq3_scanners.py`.

## What is not included, and why

The infrastructure files themselves, repository names and paths, raw scanner output (which quotes code), branch names and the coders' free-text notes are not released. They would identify third-party repositories, several of which hold administrator-level roles that any branch can assume. Owners of the most exposed configurations are notified before publication. The file list can be made available to the journal's editor on request for verification.

Without the source files, the classifier cannot be rerun on this sample, but it can be run on a new one (below), and every step after classification is reproducible from the released data.

## Collecting a new sample

With a GitHub token in `GITHUB_TOKEN`:

```
python3 src/collect.py --out data/
python3 src/pipeline.py --out data/
python3 src/resolve_permissions.py --out data/
python3 src/classify_v3.py --data data
```

Run history (RQ2): `python3 src/rq2_collect.py --coded data/coded_v3.csv --out data/rq2`, then `python3 src/rq2_detail.py --coded data/coded_v3.csv --out data/rq2`.
Scanners (RQ3): `python3 src/rq3_scanners.py prepare`, run the three printed scanner commands, then `python3 src/rq3_scanners.py score`.

## Licenses

Code: see `LICENSE`. Data: see `DATA_LICENSE.md`.
