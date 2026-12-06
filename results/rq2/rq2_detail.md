# RQ2 detail (repository level, no repository names)

| Measure | Target-only | Target-only, single-trust | Control-only | Control-only, single-trust | Control-only, pinned-main | Mixed |
|---|---|---|---|---|---|---|
| Repositories | 92 | 78 | 52 | 42 | 8 | 2 |
| Reachable | 89 | 76 | 49 | 41 | 8 | 2 |
| Has a workflow that configures AWS credentials | 79 | 67 | 47 | 40 | 8 | 2 |
| Has recorded runs of such a workflow | 52 | 42 | 41 | 34 | 5 | 2 |
| Credential step succeeded on a non-default branch | 22 | 17 | 16 | 12 | 1 | 1 |
|   of which from pull_request | 15 | 12 | 3 | 2 | 1 | 0 |
|   of which from push | 5 | 2 | 10 | 7 | 0 | 1 |
|   of which from workflow_dispatch | 6 | 6 | 5 | 3 | 0 | 1 |
|   of which from another event | 0 | 0 | 0 | 0 | 0 | 0 |
| Credential step failed on a non-default branch | 5 | 4 | 6 | 3 | 0 | 0 |
| A credential workflow runs on push to any branch | 16 | 14 | 12 | 9 | 1 | 1 |

Successful non-default-branch credential steps by event (runs, each repository counted once):
- Target-only: pull_request 291, push 54, workflow_dispatch 51
- Target-only, single-trust: pull_request 217, workflow_dispatch 51, push 8
- Control-only: push 227, workflow_dispatch 85, pull_request 47
- Control-only, single-trust: push 211, workflow_dispatch 67, pull_request 45
- Control-only, pinned-main: pull_request 40
- Mixed: push 39, workflow_dispatch 1

Repository status across all 146 repositories: ok 140, gone 6
Archived: 3

single-trust: one file trusting GitHub Actions (trust codes S0 to S4 or U1) among all files collected
for the repository. pinned-main: control-only repository whose every subject is a literal
repo:...:ref:refs/heads/<default branch>.
