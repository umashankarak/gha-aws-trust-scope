---
title: "Coding rules (codebook v3)"
subtitle: "GitHub Actions to AWS trust policies: blind validation"
date: "30 November 2026"
---

# What you are coding

Every item is one infrastructure file (Terraform, CloudFormation, CDK or a policy JSON) taken from a public GitHub repository. Each file was found because it mentions GitHub Actions' sign-in service for AWS, `token.actions.githubusercontent.com`.

Many of these files create an AWS IAM role that a GitHub Actions workflow can sign in to without a stored password. The role's **trust policy** says which workflows may sign in. The role's **permissions** say what a workflow can do in AWS once it has signed in.

You give each file two codes:

1. **Trust**: which GitHub workflows can assume the role.
2. **Breadth**: what the GitHub role can do once assumed.

Code only from what the file shows (and, for breadth, the other-files panel under rule B6). Do not look the repository up online, and do not guess what the author meant.

# Background you need

When a workflow signs in, GitHub gives it a token with a **subject** (`sub`) such as:

```
repo:acme/web:ref:refs/heads/main          a push to branch main
repo:acme/web:ref:refs/tags/v1.2           a tag
repo:acme/web:pull_request                 a pull request
repo:acme/web:environment:production       a job that uses environment "production"
```

The trust policy compares this subject with one or more patterns, usually in a condition such as:

```
"StringLike": { "token.actions.githubusercontent.com:sub": "repo:acme/web:*" }
```

In patterns, `*` matches anything and `?` matches one character. The `aud` condition (`sts.amazonaws.com`) is the same for every GitHub user, so it never narrows who can sign in.

# Axis 1: trust

| Code | Meaning | Typical patterns |
|---|---|---|
| **S0** | Anyone on GitHub | no `sub` condition at all; `repo:*`; a wildcard in the owner (`repo:acme*/web`) |
| **S1** | Any repository of one owner | `repo:acme/*`, `repo:acme/web-*` |
| **S2** | One repository, any branch or tag | `repo:acme/web:*`; any `*` in the ref or environment: `ref:refs/heads/*`, `ref:refs/tags/v*`, `environment:*`, `environment:prod-*` |
| **S3p** | One repository, pull requests | `repo:acme/web:pull_request` |
| **S3r** | One repository, one literal branch or tag | `repo:acme/web:ref:refs/heads/main`, `repo:acme/web:ref:refs/tags/v1.0` |
| **S4** | One repository, one literal environment, or a pinned workflow | `repo:acme/web:environment:production`; a `job_workflow_ref` condition pinned to a literal ref |
| **U1** | It is a GitHub trust, but the subject's shape is not in the file | the subject is a bare variable or parameter with no default, or is built by code you cannot follow |
| **U3** | Not an AWS IAM trust for GitHub Actions | see rule T7 |

## Trust rules

**T1. Several roles or patterns: code the loosest.** If the file has more than one GitHub-trusted role, or a list of patterns, the file gets the loosest code. From loosest to tightest: S0, S1, S2, S3p, S3r, S4. Enter the line number of the pattern that set the code.

**T2. Resolve values from the same file.** A subject written with a local, a variable default, a parameter default, `format()`, `concat()`, a ternary, `Fn::Sub`, `!Sub`, `!If` or a CDK template literal is worked out from this file. Placeholders in the owner or repository position (`${var.org}`, `${GitHubOrg}`, `<ORG>`, `YOUR_ORG/YOUR_REPO`) count as named values: `repo:${var.org}/${var.repo}:*` is S2. Use U1 only when nothing in the file shows the shape. A `sub` condition that exists but cannot be read is never S0.

**T3. A wildcard in the ref or environment gives S2.** Anyone with write access can push a branch or tag that matches a wildcard. A workflow can also create an environment just by naming it, and that environment has no protection rules. So only a literal ref (S3r) or a literal environment name (S4) narrows the role below "any branch".

**T4. Wildcards in the owner or repository.** A wildcard anywhere in the owner is S0, because anyone can register a GitHub organisation with a matching name. A wildcard in the repository name is S1. Either one caps the code whatever follows: `repo:acme/*:environment:prod` is S1. In the newer subject form `repo:acme@123/web@456:...`, `@123` and `@*` are IDs and do not widen the name.

**T5. pull_request is S3p.** `repo:acme/web:pull_request` admits a pull request from any branch of that repository, so it is coded separately from a literal branch.

**T6. Environments.** A literal environment name is S4. You cannot see from the file whether that environment has branch rules in GitHub, so do not try to judge it.

**T7. What counts as U3.** Only AWS IAM trust policies for the GitHub Actions issuer are coded S0 to U1. Code U3 for: Azure federated credentials; GCP workload identity; code that verifies tokens; tests and fixtures; a module call that only passes subject strings to a module defined elsewhere; a file that creates only the OIDC provider and no role. A U3 file always gets breadth N/A.

**T8. StringEquals with a `*`.** Under `StringEquals` a `*` is an ordinary character, not a wildcard. If you see a wildcard pattern under `StringEquals` (not `StringLike`), code it as written, mark the item unsure, and write "StringEquals wildcard" in the note.

# Axis 2: breadth

Only the permissions attached to the GitHub-trusted role count.

| Code | Meaning |
|---|---|
| **P0** | Read actions only (the managed `ReadOnlyAccess` policy reads every service and is P2) |
| **P1** | Writes only on named resources, in any number of services |
| **P2** | Broad within services: `service:*` actions; writes on `*` or on every resource of a type (`function:*`, `table/*`); `*FullAccess`; `ReadOnlyAccess`; a service-scoped PowerUser or Administrator managed policy (for example `AmazonEC2ContainerRegistryPowerUser`); EKS `AmazonEKSClusterAdminPolicy` |
| **PCDK** | The broadest permission is `sts:AssumeRole` on the CDK bootstrap roles (`role/cdk-*`) |
| **P3b** | An escalation path: any `iam:` write (including `iam:PassRole`), `iam:*`, `sts:*`, `IAMFullAccess`, `sts:AssumeRole` on `*` or on `role/*`, or a job-function policy such as `SystemAdministrator` |
| **P3a** | Administrator-level: `Action: "*"` or `"*:*"`, `AdministratorAccess`, `PowerUserAccess`, or `NotAction` with `Resource: "*"` |
| **PU2** | Nothing attached to the GitHub role is visible |
| **N/A** | Only with trust U3 |

From narrowest to broadest: P0, P1, P2, PCDK, P3b, P3a. If several permissions apply, code the broadest. Enter the line number of the permission that set the code.

## Breadth rules

**B1. The GitHub role only.** Ignore other roles in the same file (ECS task roles, EKS node roles, Lambda execution roles), even if they are much broader.

**B2. Resource policies are not role permissions.** Statements that carry a `Principal` (bucket policies, KMS key policies, queue policies, trust policies) are not graded.

**B3. Resource scope decides P1 versus P2, not the number of services.** One named bucket plus one named CloudFront distribution is P1. `arn:aws:s3:::my-bucket/*` is one named bucket, because S3 ARNs have no type prefix.

**B4. Actions AWS only accepts on `*`** (`ecr:GetAuthorizationToken`, `sts:GetCallerIdentity`, `cloudwatch:PutMetricData` and similar) do not count as writes on `*`.

**B5. Role chaining.** `sts:AssumeRole` lets the role become other roles. On `*` or `role/*` it is P3b. On the CDK bootstrap roles (`role/cdk-*`) it is PCDK, unless something else makes the role broader. On other named roles it is a write on a named resource (P1).

**B6. Other files, only by explicit link.** Some items have a panel called "Other infrastructure files from the same repository". Use it only when a file there attaches a policy to this role by resource reference or role name, or creates a role whose trust policy loads this file (for example `file("github-trust.json")`). The search box helps you find the role or file name. Never take the union of everything in the repository. If no explicit link exists, code PU2.

**B7. Unknown managed or custom policies.** A policy you cannot see the contents of (a customer-managed policy ARN, an unknown managed policy name) counts as nothing visible. If it is the only thing attached, code PU2.

**B8. EKS access policies** (Kubernetes-level, attached through access entries): ClusterAdmin is P2, Admin and Edit are P1, View is P0.

# Confidence and notes

Mark **sure** or **unsure** for every item. When unsure, write one line about what made it hard. Unsure items are not a problem: they tell us where the rules need work.

# Practice items

Try these before you start. They are made up and are not in the coding sheet. Answers are on the last page.

**Practice 1** (Terraform)

```hcl
data "aws_iam_policy_document" "trust" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals { type = "Federated"  identifiers = [aws_iam_openid_connect_provider.gh.arn] }
    condition {
      test     = "StringLike"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["repo:${var.org}/web:*"]
    }
  }
}
resource "aws_iam_role" "deploy" { assume_role_policy = data.aws_iam_policy_document.trust.json }
resource "aws_iam_role_policy_attachment" "admin" {
  role       = aws_iam_role.deploy.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}
```

**Practice 2** (CloudFormation)

```yaml
GitHubRole:
  Type: AWS::IAM::Role
  Properties:
    AssumeRolePolicyDocument:
      Statement:
        - Effect: Allow
          Principal: { Federated: !Ref GitHubOidc }
          Action: sts:AssumeRoleWithWebIdentity
          Condition:
            StringEquals:
              token.actions.githubusercontent.com:sub: repo:acme/site:ref:refs/heads/main
    Policies:
      - PolicyName: deploy
        PolicyDocument:
          Statement:
            - Effect: Allow
              Action: [s3:PutObject, s3:DeleteObject]
              Resource: arn:aws:s3:::acme-site/*
            - Effect: Allow
              Action: cloudfront:CreateInvalidation
              Resource: arn:aws:cloudfront::111122223333:distribution/E1ABCDEF
```

**Practice 3** (Terraform)

```hcl
condition {
  test     = "StringLike"
  variable = "token.actions.githubusercontent.com:sub"
  values   = ["repo:acme/app:ref:refs/heads/main", "repo:acme/app:pull_request"]
}
# ... role "ci" uses this trust ...
resource "aws_iam_role_policy" "ci" {
  role   = aws_iam_role.ci.id
  policy = jsonencode({ Statement = [
    { Effect = "Allow", Action = ["ecs:UpdateService"], Resource = "arn:aws:ecs:us-east-1:111122223333:service/prod/app" },
    { Effect = "Allow", Action = ["iam:PassRole"], Resource = "*" }
  ]})
}
```

**Practice 4** (Terraform)

```hcl
values = ["repo:acme/*"]
# ... role "builder" uses this trust ...
resource "aws_iam_role_policy" "builder" {
  role   = aws_iam_role.builder.id
  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = ["ecr:*"], Resource = "*" }] })
}
```

**Practice 5** (CDK, TypeScript)

```ts
const owner = 'acme', repo = 'infra';
const role = new iam.Role(this, 'GhRole', {
  assumedBy: new iam.WebIdentityPrincipal(provider.openIdConnectProviderArn, {
    StringLike: { 'token.actions.githubusercontent.com:sub': `repo:${owner}/${repo}:environment:production` },
  }),
});
role.addToPolicy(new iam.PolicyStatement({
  actions: ['sts:AssumeRole'],
  resources: [`arn:aws:iam::${this.account}:role/cdk-*`],
}));
```

**Practice 6** (Terraform)

```hcl
condition {
  test     = "StringEquals"
  variable = "token.actions.githubusercontent.com:aud"
  values   = ["sts.amazonaws.com"]
}
# ... role "gh" uses this trust; no other condition ...
resource "aws_iam_role_policy" "gh" {
  role   = aws_iam_role.gh.id
  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = ["s3:GetObject"], Resource = "arn:aws:s3:::acme-artifacts/*" }] })
}
resource "aws_iam_role_policy_attachment" "task_admin" {
  role       = aws_iam_role.ecs_task.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}
```

**Practice 7** (Terraform)

```hcl
variable "github_subject" { type = string }
# ... trust condition: values = [var.github_subject] ...
resource "aws_iam_role_policy_attachment" "ro" {
  role       = aws_iam_role.github.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}
```

**Practice 8** (Terraform)

```hcl
resource "azurerm_federated_identity_credential" "gh" {
  issuer   = "https://token.actions.githubusercontent.com"
  subject  = "repo:acme/web:ref:refs/heads/main"
  audience = ["api://AzureADTokenExchange"]
}
```

**Practice 9** (Terraform)

```hcl
values = ["repo:acme/web:*"]
# ... role "github" uses this trust and has no policy in this file ...
resource "aws_iam_role_policy_attachment" "lambda_admin" {
  role       = aws_iam_role.lambda_exec.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}
```

\newpage

# Answers to the practice items

| Item | Trust | Breadth | Why |
|---|---|---|---|
| 1 | S2 | P3a | `${var.org}` is a named owner (T2); `:*` admits any branch (T3); AdministratorAccess |
| 2 | S3r | P1 | literal branch main; writes on one named bucket and one named distribution (B3) |
| 3 | S3p | P3b | the looser of the two patterns is pull_request (T1, T5); `iam:PassRole` is an escalation path |
| 4 | S1 | P2 | any repository of acme (T4); `ecr:*` on `*` is broad within one service |
| 5 | S4 | PCDK | literal environment (T6); the only permission is assuming the CDK bootstrap roles (B5) |
| 6 | S0 | P0 | no `sub` condition, and `aud` never narrows; the admin policy belongs to another role (B1) |
| 7 | U1 | P2 | the subject is a variable with no default (T2); ReadOnlyAccess is P2 |
| 8 | U3 | N/A | Azure, not AWS IAM (T7) |
| 9 | S2 | PU2 | nothing is attached to the GitHub role; the admin policy belongs to the Lambda role (B1) |
