"""
RQ2 detail: repository-level breakdown of the run history collected by rq2_collect.py.

The summary from rq2_collect.py counts files, and a repository with several target or control
files is counted once per file. This script counts each repository once and separates:

  target-only   repositories with S2 files (P3a, P3b or PCDK) and no control file
  control-only  repositories with S3r or S4 files (P3a, P3b or PCDK) and no target file
  mixed         repositories with both

It also isolates two subsets where a run can be tied to a role with more confidence:

  single-trust  the repository has exactly one file that trusts GitHub Actions (any trust code
                except U3) among all files collected for the study
  pinned-main   control-only repositories whose every subject is a literal
                repo:...:ref:refs/heads/<default branch>, so the role in the file cannot issue
                credentials to any other branch; a success there came from another role

Reads data/rq2/{files.csv, repos.jsonl, runs.csv} and data/coded_v3.csv. Writes
data/rq2/rq2_detail.md. No repository names are written.

    python3 src/rq2_detail.py --coded data/coded_v3.csv --out data/rq2
"""
from __future__ import annotations

import argparse, csv, json, re
from collections import Counter, defaultdict
from pathlib import Path

GITHUB_TRUST = {"S0", "S1", "S2", "S3p", "S3r", "S4", "U1"}
EVENTS = ("pull_request", "push", "workflow_dispatch")


def main(a):
    out = Path(a.out)
    files = list(csv.DictReader((out / "files.csv").open()))
    repos = {}
    for line in (out / "repos.jsonl").read_text().splitlines():
        if line.strip():
            r = json.loads(line); repos[r["repo"]] = r
    runs = defaultdict(list)
    for r in csv.DictReader((out / "runs.csv").open()):
        runs[r["repo"]].append(r)
    coded = list(csv.DictReader(open(a.coded)))
    by_key = {r["key"]: r for r in coded}
    trust_files = Counter(r["repo"] for r in coded if r.get("trust_v3") in GITHUB_TRUST)

    groups = defaultdict(set)
    for f in files:
        groups[f["repo"]].add(f["group"])
    cat = {repo: ("mixed" if len(g) > 1 else f"{next(iter(g))}-only") for repo, g in groups.items()}

    def pinned_main(repo):
        if cat[repo] != "control-only":
            return False
        default = repos.get(repo, {}).get("default_branch", "")
        if not default:
            return False
        for f in files:
            if f["repo"] != repo:
                continue
            r = by_key.get(f["key"], {})
            if r.get("trust_v3") != "S3r":
                return False
            pats = [p.strip() for p in r.get("sub_patterns", "").split("|") if p.strip()]
            if not pats:
                return False
            for p in pats:
                if "${" in p or "*" in p or "%s" in p:
                    return False
                m = re.search(r":ref:refs/heads/(.+)$", p)
                if not m or m.group(1) != default:
                    return False
        return True

    def stats(rs):
        rs = sorted(rs)
        reach = [r for r in rs if repos.get(r, {}).get("status") == "ok"]
        cred = [r for r in reach if repos[r].get("cred_workflows")]
        has_runs = [r for r in reach if runs.get(r)]
        def nd(r, concl, ev=None):
            return any(x["is_default"] == "False" and x["cred_step_conclusion"] == concl
                       and (ev is None or x["event"] == ev) for x in runs.get(r, []))
        row = {
            "Repositories": len(rs),
            "Reachable": len(reach),
            "Has a workflow that configures AWS credentials": len(cred),
            "Has recorded runs of such a workflow": len(has_runs),
            "Credential step succeeded on a non-default branch": sum(nd(r, "success") for r in has_runs),
        }
        for ev in EVENTS:
            row[f"  of which from {ev}"] = sum(nd(r, "success", ev) for r in has_runs)
        row["  of which from another event"] = sum(
            any(x["is_default"] == "False" and x["cred_step_conclusion"] == "success" and x["event"] not in EVENTS
                for x in runs.get(r, [])) for r in has_runs)
        row["Credential step failed on a non-default branch"] = sum(nd(r, "failure") for r in has_runs)
        row["A credential workflow runs on push to any branch"] = sum(
            any(w.get("push_any_branch") for w in repos[r].get("cred_workflows", [])) for r in reach)
        ev_runs = Counter(x["event"] for r in has_runs for x in runs[r]
                          if x["is_default"] == "False" and x["cred_step_conclusion"] == "success")
        return row, ev_runs

    sets = [
        ("Target-only", [r for r in cat if cat[r] == "target-only"]),
        ("Target-only, single-trust", [r for r in cat if cat[r] == "target-only" and trust_files[r] == 1]),
        ("Control-only", [r for r in cat if cat[r] == "control-only"]),
        ("Control-only, single-trust", [r for r in cat if cat[r] == "control-only" and trust_files[r] == 1]),
        ("Control-only, pinned-main", [r for r in cat if pinned_main(r)]),
        ("Mixed", [r for r in cat if cat[r] == "mixed"]),
    ]
    results = [(name, *stats(rs)) for name, rs in sets]
    measures = list(results[0][1].keys())
    L = ["# RQ2 detail (repository level, no repository names)", "",
         "| Measure | " + " | ".join(n for n, _, _ in results) + " |",
         "|---|" + "---|" * len(results)]
    for m in measures:
        L.append(f"| {m} | " + " | ".join(str(r[m]) for _, r, _ in results) + " |")
    L += ["", "Successful non-default-branch credential steps by event (runs, each repository counted once):"]
    for name, _, ev in results:
        L.append(f"- {name}: " + (", ".join(f"{e} {n}" for e, n in ev.most_common()) or "none"))
    gone = Counter(r.get("status") for r in repos.values())
    L += ["", f"Repository status across all {len(repos)} repositories: " +
          ", ".join(f"{k} {v}" for k, v in gone.most_common()),
          f"Archived: {sum(1 for r in repos.values() if r.get('archived'))}",
          "", "single-trust: one file trusting GitHub Actions (trust codes S0 to S4 or U1) among all files collected",
          "for the repository. pinned-main: control-only repository whose every subject is a literal",
          "repo:...:ref:refs/heads/<default branch>."]
    rep = Path(getattr(a, "report", None) or out)
    rep.mkdir(parents=True, exist_ok=True)
    (rep / "rq2_detail.md").write_text("\n".join(L) + "\n")
    if not getattr(a, "quiet", False):
        print("\n".join(L))
    return {name: {"row": row, "events": ev} for name, row, ev in results} | {"_status": dict(gone)}


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--coded", default="data/coded_v3.csv")
    ap.add_argument("--out", default="data/rq2")
    ap.add_argument("--report", help="folder for rq2_detail.md (default: --out)")
    main(ap.parse_args())
