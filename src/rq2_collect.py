"""
RQ2: do branch-open roles actually issue credentials to non-default branches?

Reads public GitHub Actions run history for the repositories of the target files
and records, for each run of a workflow that configures AWS credentials, the
branch, the trigger event and the conclusion of the credential step.

Passive only: repository metadata, workflow files, run and job metadata.
It downloads no logs, forks nothing, pushes nothing, and makes no AWS calls.
Python 3.8+, standard library only.

    export GITHUB_TOKEN=...      # fine-grained token, public repositories, read-only
    python3 src/rq2_collect.py --coded data/coded_v3.csv --out data/rq2
    python3 src/rq2_collect.py --coded data/coded_v3.csv --out data/rq2 --summary

Groups collected:
  target   : kept files coded S2 with P3a, P3b or PCDK
  control  : kept files coded S3r or S4 with P3a, P3b or PCDK (pinned trusts;
             their credential steps on non-default branches should fail)
The collector resumes where it stopped: finished repositories are skipped.
"""
from __future__ import annotations

import argparse, base64, csv, json, os, re, sys, time, urllib.error, urllib.parse, urllib.request
from collections import Counter, defaultdict
from pathlib import Path

API = "https://api.github.com"
MAX_RUN_PAGES = 3            # up to 300 most recent runs per workflow
MAX_JOB_LOOKUPS = 40         # non-default-branch runs inspected per repository
DEFAULT_RUN_SAMPLE = 5       # default-branch runs inspected per repository (sanity check)
CRED_ACTION = re.compile(r"aws-actions/configure-aws-credentials", re.I)
CRED_STEP = re.compile(r"configure[- ]aws[- ]credentials|aws credentials|assume.?role|aws.*oidc|oidc.*aws", re.I)
P3 = ("P3a", "P3b", "PCDK")


class GH:
    def __init__(self, token: str):
        self.token = token
        self.calls = 0

    def get(self, path, params=None):
        url = path if path.startswith("http") else API + path
        if params:
            url += "?" + urllib.parse.urlencode(params)
        for attempt in range(6):
            req = urllib.request.Request(url, headers={
                "Authorization": f"Bearer {self.token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "oidc-scope-rq2"})
            try:
                with urllib.request.urlopen(req, timeout=60) as r:
                    self.calls += 1
                    self._pace(r.headers)
                    return json.loads(r.read().decode() or "null")
            except urllib.error.HTTPError as e:
                if e.code in (403, 429) and (e.headers.get("X-RateLimit-Remaining") == "0" or e.code == 429):
                    reset = int(e.headers.get("X-RateLimit-Reset", time.time() + 60))
                    wait = max(5, reset - int(time.time()) + 5)
                    print(f"   rate limit: sleeping {wait}s", flush=True)
                    time.sleep(wait)
                    continue
                if e.code in (404, 410, 451):
                    return None
                if e.code >= 500:
                    time.sleep(5 * (attempt + 1))
                    continue
                raise
            except urllib.error.URLError:
                time.sleep(5 * (attempt + 1))
        return None

    @staticmethod
    def _pace(headers):
        remaining = int(headers.get("X-RateLimit-Remaining", "1000"))
        if remaining < 50:
            reset = int(headers.get("X-RateLimit-Reset", time.time() + 60))
            wait = max(5, reset - int(time.time()) + 5)
            print(f"   {remaining} calls left: sleeping {wait}s", flush=True)
            time.sleep(wait)


def triggers(text: str) -> dict:
    """Rough reading of a workflow's triggers (no YAML library needed)."""
    t = text
    has_push = re.search(r"^\s*(on:\s*\[?.*\bpush\b|push\s*:)", t, re.M) is not None or re.search(r"^on:\s*push\s*$", t, re.M) is not None
    push_block = re.search(r"^\s*push\s*:\s*\n((?:\s{4,}.*\n?)*)", t, re.M)
    push_filtered = bool(push_block and re.search(r"\bbranches\b", push_block.group(1)))
    return {"workflow_dispatch": "workflow_dispatch" in t,
            "push": has_push,
            "push_any_branch": has_push and not push_filtered,
            "pull_request": re.search(r"\bpull_request\b(?!_target)", t) is not None,
            "pull_request_target": "pull_request_target" in t,
            "id_token_write": re.search(r"id-token\s*:\s*write", t) is not None}


def cred_step(steps):
    for s in steps or []:
        if CRED_STEP.search(s.get("name") or ""):
            return s.get("conclusion") or s.get("status") or ""
    return ""


def collect(a):
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if not token:
        sys.exit("Set GITHUB_TOKEN first (fine-grained, public repositories, read-only).")
    gh = GH(token)
    out = Path(a.out); out.mkdir(parents=True, exist_ok=True)

    rows = [r for r in csv.DictReader(open(a.coded)) if r["kept"] == "True" and r["breadth_v3"] in P3]
    files = []
    for r in rows:
        if r["trust_v3"] == "S2":
            files.append((r["key"], r["repo"], "target", r["breadth_v3"]))
        elif r["trust_v3"] in ("S3r", "S4"):
            files.append((r["key"], r["repo"], "control", r["breadth_v3"]))
    with (out / "files.csv").open("w", newline="") as fh:
        w = csv.writer(fh); w.writerow(["key", "repo", "group", "breadth"]); w.writerows(files)
    repos = sorted({f[1] for f in files})
    print(f"{len(files)} files in {len(repos)} repositories")

    done_path = out / "repos.jsonl"
    done = set()
    if done_path.exists():
        done = {json.loads(l)["repo"] for l in done_path.read_text().splitlines() if l.strip()}
    runs_path = out / "runs.csv"
    new_runs = not runs_path.exists()
    runs_fh = runs_path.open("a", newline="")
    rw = csv.writer(runs_fh)
    if new_runs:
        rw.writerow(["repo", "workflow_path", "run_id", "head_branch", "is_default", "event",
                     "run_conclusion", "created_at", "cred_step_conclusion"])

    for i, repo in enumerate(repos, 1):
        if repo in done:
            continue
        print(f"[{i}/{len(repos)}] {repo}", flush=True)
        rec = {"repo": repo, "status": "ok"}
        meta = gh.get(f"/repos/{repo}")
        if not meta:
            rec["status"] = "gone"
            done_path.open("a").write(json.dumps(rec) + "\n"); continue
        default = meta.get("default_branch", "")
        rec.update(default_branch=default, archived=meta.get("archived", False), private=meta.get("private", False))
        wfs = (gh.get(f"/repos/{repo}/actions/workflows", {"per_page": 100}) or {}).get("workflows", [])
        cred_wfs = []
        for wf in wfs:
            path = wf.get("path", "")
            if not path.startswith(".github/workflows/"):
                continue
            c = gh.get(f"/repos/{repo}/contents/{urllib.parse.quote(path)}")
            text = ""
            if c and c.get("encoding") == "base64":
                text = base64.b64decode(c.get("content", "")).decode("utf-8", "replace")
            if CRED_ACTION.search(text):
                cred_wfs.append((wf["id"], path, triggers(text)))
        rec["workflows_total"] = len(wfs)
        rec["cred_workflows"] = [{"path": p, **t} for _, p, t in cred_wfs]
        lookups_nd, lookups_d = 0, 0
        for wf_id, path, _ in cred_wfs:
            for page in range(1, MAX_RUN_PAGES + 1):
                data = gh.get(f"/repos/{repo}/actions/workflows/{wf_id}/runs", {"per_page": 100, "page": page}) or {}
                batch = data.get("workflow_runs", [])
                for run in batch:
                    branch = run.get("head_branch") or ""
                    is_def = branch == default
                    step = ""
                    if (not is_def and lookups_nd < MAX_JOB_LOOKUPS) or (is_def and lookups_d < DEFAULT_RUN_SAMPLE):
                        jobs = (gh.get(f"/repos/{repo}/actions/runs/{run['id']}/jobs", {"per_page": 100}) or {}).get("jobs", [])
                        concl = [cred_step(j.get("steps")) for j in jobs]
                        step = "success" if "success" in concl else next((c for c in concl if c), "not_found")
                        if is_def: lookups_d += 1
                        else: lookups_nd += 1
                    rw.writerow([repo, path, run["id"], branch, is_def, run.get("event", ""),
                                 run.get("conclusion") or "", run.get("created_at", ""), step])
                if len(batch) < 100:
                    break
        runs_fh.flush()
        done_path.open("a").write(json.dumps(rec) + "\n")
    runs_fh.close()
    print(f"done; {gh.calls} API calls")


def summary(a):
    out = Path(a.out)
    files = list(csv.DictReader((out / "files.csv").open()))
    repos = {json.loads(l)["repo"]: json.loads(l) for l in (out / "repos.jsonl").read_text().splitlines() if l.strip()}
    runs = list(csv.DictReader((out / "runs.csv").open())) if (out / "runs.csv").exists() else []
    by_repo = defaultdict(list)
    for r in runs:
        by_repo[r["repo"]].append(r)
    files_per_repo = Counter(f["repo"] for f in files)
    L = ["# RQ2 summary (no repository names)", ""]
    for group in ("target", "control"):
        g = [f for f in files if f["group"] == group]
        L.append(f"## Group: {group} ({'S2' if group == 'target' else 'S3r or S4'} with P3a, P3b or PCDK)")
        L.append("")
        L.append("| Measure | P3a | P3b | PCDK | All |")
        L.append("|---|---|---|---|---|")
        def count(pred):
            c = Counter(f["breadth"] for f in g if pred(f))
            return [c["P3a"], c["P3b"], c["PCDK"], sum(c.values())]
        rows = [
            ("Files", lambda f: True),
            ("Repository reachable", lambda f: repos.get(f["repo"], {}).get("status") == "ok"),
            ("Has a workflow that configures AWS credentials", lambda f: bool(repos.get(f["repo"], {}).get("cred_workflows"))),
            ("Has at least one recorded run of such a workflow", lambda f: bool(by_repo.get(f["repo"]))),
            ("Run on a non-default branch (any outcome)", lambda f: any(r["is_default"] == "False" for r in by_repo.get(f["repo"], []))),
            ("Credential step succeeded on a non-default branch", lambda f: any(r["is_default"] == "False" and r["cred_step_conclusion"] == "success" for r in by_repo.get(f["repo"], []))),
            ("Credential step failed on a non-default branch", lambda f: any(r["is_default"] == "False" and r["cred_step_conclusion"] == "failure" for r in by_repo.get(f["repo"], []))),
            ("Credential step succeeded on the default branch (sample)", lambda f: any(r["is_default"] == "True" and r["cred_step_conclusion"] == "success" for r in by_repo.get(f["repo"], []))),
            ("A credential workflow runs on push to any branch", lambda f: any(w.get("push_any_branch") for w in repos.get(f["repo"], {}).get("cred_workflows", []))),
            ("A credential workflow has workflow_dispatch", lambda f: any(w.get("workflow_dispatch") for w in repos.get(f["repo"], {}).get("cred_workflows", []))),
            ("File shares its repository with another target or control file", lambda f: files_per_repo[f["repo"]] > 1),
        ]
        for name, pred in rows:
            L.append(f"| {name} | " + " | ".join(str(x) for x in count(pred)) + " |")
        ev = Counter(r["event"] for f in g for r in by_repo.get(f["repo"], [])
                     if r["is_default"] == "False" and r["cred_step_conclusion"] == "success")
        L += ["", "Events behind successful non-default-branch credential steps (runs): " +
              (", ".join(f"{e} {n}" for e, n in ev.most_common()) or "none"), ""]
    L += ["Notes: attribution is at repository level; when a repository holds more than one GitHub-trusted role,",
          "a run cannot always be tied to the role in the target file. 'not_found' means no step name matched",
          "the credential-step pattern. Job lookups are capped per repository (see the script header)."]
    (out / "rq2_summary.md").write_text("\n".join(L))
    print("\n".join(L))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--coded", default="data/coded_v3.csv")
    ap.add_argument("--out", default="data/rq2")
    ap.add_argument("--summary", action="store_true")
    a = ap.parse_args()
    summary(a) if a.summary else collect(a)
