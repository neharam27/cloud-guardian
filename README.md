# Cloud Guardian

[![CI](https://github.com/neharam27/cloud-guardian/actions/workflows/ci.yml/badge.svg)](https://github.com/neharam27/cloud-guardian/actions/workflows/ci.yml)

[![Dashboard with sample data: estimated monthly waste by resource type, and a daily cost trend](docs/screenshots/dashboard.png)](https://neharam27.github.io/cloud-guardian/)

**[Open the live, interactive demo](https://neharam27.github.io/cloud-guardian/)** (or click the picture). It uses made-up sample data, not a real account.

A serverless AWS cost-governance tool. Every day it scans an account for forgotten, wasteful resources, estimates what each one costs per month, and emails a ranked report.

**Status: working.** Four scanners (unattached EBS volumes, unassociated Elastic IPs, old snapshots, long-stopped EC2 instances). Scanning is read-only. The only thing that can change your account is an approval-gated clean-up of one unattached EBS volume, which stays in dry run (changes nothing) unless you set `cleanup_mode = "live"`. See Approval-gated clean-up below.

## How it works

```mermaid
flowchart LR
  sched["EventBridge Scheduler<br/>daily 08:30 IST"] --> scanner["Lambda: scanner<br/>read-only"]
  scanner -->|"ec2:Describe* only"| ec2[("EC2 / EBS<br/>your account")]
  scanner <-->|"new, open, resolved"| findings[("DynamoDB<br/>findings history")]
  scanner -->|"one file per scan"| scans[("S3<br/>scan history")]
  scans -.->|"built on your laptop"| dash["Dashboard<br/>one HTML file"]
  scanner --> sns["SNS topic<br/>encrypted"]
  sns --> mail(["Email: only what changed,<br/>plus a weekly digest"])
```

Unattached-volume findings in the email also carry a one-time clean-up link; see Approval-gated clean-up below.

## What it checks

| Check | What it finds | API used |
|---|---|---|
| `ebs-unattached-volume` | EBS volumes attached to nothing | `ec2:DescribeVolumes` |
| `eip-unassociated` | Elastic IPs allocated but not in use | `ec2:DescribeAddresses` |
| `ebs-old-snapshot` | Your own snapshots older than `snapshot_min_age_days` (default 90) that no AMI uses and no lifecycle service manages | `ec2:DescribeSnapshots`, `DescribeImages`, `DescribeVolumes` |
| `ec2-long-stopped-instance` | Instances stopped for at least `stopped_min_age_days` (default 14). Compute is free while stopped, but the attached disks keep billing | `ec2:DescribeInstances`, `DescribeVolumes` |

## Change-only reporting

Emailing the same list every morning trains people to ignore the email. Findings are stored in DynamoDB, and the daily email covers only what changed:

- **New** findings since the last report
- **Resolved** findings (they stopped appearing)
- a one-line count of everything still open

Once a week (Monday UTC by default, `digest_weekday`) the email lists every open finding. Invoke the Lambda with `{"digest": true}` to get a digest on demand.

Two rules keep the history trustworthy:

- **A finding is only marked announced after the email was actually sent.** If publishing fails, the next run announces it again, so nothing is lost silently.
- **A scanner that crashed never resolves anything.** "I could not look" is not "it is gone", so that scanner's open findings stay open until it succeeds again.

If the history table itself fails, the scan falls back to emailing every finding and says so in the report. A broken history must never hide waste.

## Design

- **Least privilege:** the scanner's role can call those read-only EC2 APIs, publish to one SNS topic, read and write one DynamoDB table (no delete, no scan), add files to one S3 bucket (no read, no delete), create (only create) approval links in a second table, and write its own logs. Nothing else.
- **Opt-out:** tag any resource `guardian:ignore=true` and it is never reported.
- **Evidence on every finding:** the facts a human needs to judge it, plus the cost basis.
- **Failure isolation:** if one scanner errors, the others still run and the email says which one failed (without leaking the error text).
- **Infrastructure as code:** everything is Terraform; state lives in S3 with native locking (no DynamoDB table).

## Approval-gated clean-up

Scanning is read-only. Acting is a separate, much stricter path, and the only action so far is deleting one unattached EBS volume, after backing it up.

```mermaid
flowchart TB
  mail(["Email with a one-time link<br/>per unattached-volume finding"]) -->|"person opens the link:<br/>confirm page only"| approver["Lambda: approver<br/>public URL, no EC2 permissions"]
  approver -->|"person presses the button:<br/>claim the approval once"| approvals[("DynamoDB: approvals<br/>token hash, 24h expiry, used once")]
  approver -->|"async invoke,<br/>approval id only"| executor["Lambda: executor<br/>write permissions only in live mode"]
  executor -->|"re-read the approval"| approvals
  executor -->|"re-check, back up,<br/>verify the backup, then delete"| ec2[("EC2 / EBS")]
  executor -->|"email the outcome"| sns["SNS topic"]
```

1. The scanner adds a one-time link under each unattached-volume finding it lists.
2. **Opening the link only shows a confirmation page.** Email security tools pre-fetch links to scan them, so a link that acted on open could delete your volume. Only the button (a POST, with the token in the body, never the URL) acts.
3. Pressing it uses the approval up (once only) and starts the executor. The executor trusts nothing in that message but an id: it re-reads the approval from the database.
4. It checks the volume again at that moment, takes a backup snapshot, checks the backup, checks the volume once more, and only then deletes.

**What it looks like.** These two screenshots are from the real test in Sydney (22 October 2026), in dry run, with the same test volume. The report email lists the unattached volume with a one-time link (hidden here). The link opens a confirm page, and pressing its button in dry run shows this result and changes nothing:

![Report email listing one unattached volume with a one-time clean-up link (link hidden)](docs/screenshots/report-email.png)

![Dry run result page: would snapshot the volume, then delete it; nothing was changed](docs/screenshots/dry-run-result.png)

**One switch, two layers.** `cleanup_mode` in `terraform.tfvars` defaults to `dry_run`. In dry run the button only shows what would happen (and does not use the approval up), and the executor's IAM role has no permission to snapshot or delete, so even a bug in the code could not change anything. `live` turns on both. Only the exact word `false` in the executor's `DRY_RUN` setting enables real actions, and nothing in a message can override it.

The rules, each backed by a test that fails if the rule is removed (every guard was verified by breaking it on purpose):

- **A human approves every action.** The link carries a random one-time token. Only its SHA-256 hash is stored. It expires after 24 hours and can be used exactly once, even if two people click at the same moment.
- **Dry run is the default** and changes nothing.
- **The target is checked at the moment of action,** with the very same function the scanner uses (`evaluate_volume`). Attached since the report? Tagged `guardian:ignore` since? Too new? Then it refuses. Already gone? Nothing to do, and that is not an error.
- **Back up first.** The snapshot must be `completed` and must be a snapshot of this exact volume. If the backup fails or stalls, nothing is deleted.
- **Strict scope.** Only a well-formed `vol-...` id in this region from the `ebs-unattached-volume` check.
- **Runs at most once.** The approval flips to "running" in one conditional write, and automatic retries of the executor are turned off, so a duplicate delivery cannot delete twice. If something fails midway the approval stays used and a human asks again: "never twice" matters more than "retry for me".
- **A second safety layer in IAM.** In live mode the role has an explicit Deny on snapshotting or deleting any volume tagged `guardian:ignore` (any value). AWS also refuses to delete an attached volume.
- **Everything is recorded** against the approval (outcome and detail) and the outcome is emailed.

Things to know:

- Anyone who has the email can use its links for 24 hours. Do not forward it.
- The approver URL is public by necessity (a browser has no AWS credentials). The unguessable token is the only credential. Guessing one is not realistic (256 random bits), and a wrong guess only costs one cheap database read.
- Status: tried end to end on real AWS (Sydney) with one throwaway 1 GiB volume. In dry run, the confirmation page and the button changed nothing and did not use the link up. After switching to live, one approval took a backup snapshot (about 47 seconds, completed, tagged with the volume and approval ids), deleted the volume, and the next scan closed the finding as resolved. The outcome email arrived, and opening the same link again was refused as already used. Then it was switched back to dry run, which removed the write permission again.
- Not yet exercised on real AWS: the IAM Deny for volumes tagged `guardian:ignore` (the code-level `guardian:ignore` check is tested, the IAM layer behind it is not), a backup that fails or stalls, and volumes that are encrypted or larger than a toy size. The tests for those run against a fake AWS only.

## Why not Trusted Advisor or Cloud Custodian?

Short answer: often you should use them. Cloud Guardian is a small, safe-by-default project that shows how a system like this is designed. It does not try to out-feature either tool. The facts below come from the vendors' own documentation as of October 2026, so check the links, because plans and features change.

**AWS Trusted Advisor.** Its cost optimization category includes checks such as EC2 instances stopped for 30 days, idle load balancers (Classic only), idle NAT gateways, idle RDS instances, and EBS volume recommendations. It surfaces recommendations for you to act on. For a small account the catch is the plan: AWS's check reference says the Basic and Developer plans get the service-limit checks plus six security and fault-tolerance checks (no cost checks are listed among them), and API and CLI access needs Business Support+, Enterprise Support or Unified Operations.

**AWS Compute Optimizer.** Its idle recommendations cover 12 resource types, including EBS volumes (flagged as unattached over a 32-day lookback) and EC2 instances (for example peak CPU under 5% and under 5 MB a day of network traffic over 14 days), refreshed daily. Most of its rules look at real usage. Cloud Guardian only looks at state and age, so for detecting what is *idle*, Compute Optimizer is the better tool.

**Cloud Custodian.** A CNCF Incubating project under the Apache-2.0 license: a rules engine where YAML policies name a resource type, filters, actions and a mode (for example event-driven or scheduled), across AWS, Azure and GCP. It can express checks like the ones in this repository and many more. For a real organisation it is usually the better starting point.

What Cloud Guardian offers instead:

- **Safe behaviour built in and tested, not assembled.** Change-only emails, one-time human-approved links that expire, a backup before every delete, an independent re-check at the moment of action, a run-once guard, an approver with no EC2 permissions, a separate executor, and an IAM deny on anything tagged `guardian:ignore`. With a general rules engine you would design most of those yourself.
- **Small enough to audit.** About 2,000 lines of Python in `src/` and about 2,600 lines of tests, and each of the clean-up's code guards has a test that fails when the guard is removed (checked by breaking them on purpose).
- **No special plan needed.** It runs on an account with no paid support plan and no other AWS services to opt in to.
- **Honest limits.** Four checks, one action, one region per deployment, usage is not measured, and costs are approximate list prices.

| If you want... | Use |
|---|---|
| AWS-maintained recommendations based on real usage | Compute Optimizer (and Trusted Advisor, if your plan includes it) |
| Policy-as-code across many resource types, accounts or clouds | Cloud Custodian |
| A small, auditable, quiet-by-default scanner with an approval-gated clean-up, or a worked example of building one | Cloud Guardian |

Sources: [Trusted Advisor check reference](https://docs.aws.amazon.com/awssupport/latest/user/trusted-advisor-check-reference.html), [Trusted Advisor cost optimization checks](https://docs.aws.amazon.com/awssupport/latest/user/cost-optimization-checks.html), [Compute Optimizer idle recommendations](https://docs.aws.amazon.com/compute-optimizer/latest/ug/view-idle-recommendations.html), [Cloud Custodian on GitHub](https://github.com/cloud-custodian/cloud-custodian).

## Cost estimates: read this

Estimates are approximate list prices (`src/scanners/pricing.py`) and are **not** checked against the live AWS price list.

- EBS: storage only, from us-east-1 prices times a rough regional multiplier. Provisioned IOPS, throughput and snapshot costs are ignored, so this under-estimates.
- Elastic IP: the public IPv4 hourly charge times 730 hours.
- Snapshots: full source-volume size at the standard-tier price, with no regional adjustment. Snapshots are incremental, so real cost is usually lower.
- Stopped instances: the attached EBS volumes only, priced like the EBS estimate above. Snapshots, AMIs and Elastic IPs tied to the instance are not counted.

Treat them as a ranking signal, not billing data.

## Known limitations

- `MIN_AGE_DAYS` filters on volume *creation* age, because `DescribeVolumes` does not report when a volume was detached. A precise "unattached for N days" needs CloudTrail.
- `DescribeAddresses` reports no allocation time, so Elastic IPs have no age filter: a brand-new address you are about to attach is reported until it is associated. Tag it `guardian:ignore=true` if that matters.
- Detection looks at state and age only, never at actual use (CPU, network, disk activity). AWS Compute Optimizer does look at usage; see the comparison above.
- One region per deployment. Scan several regions by deploying once per region.
- Deployment is manual (`terraform apply` from a laptop). The GitHub Actions deploy exists but cannot run on the author's account; see Deploying from GitHub Actions.
- "Stopped for N days" comes from the timestamp inside the instance's `StateTransitionReason` text (`DescribeInstances` has no stop-time field). Some stops carry no timestamp, for example a shutdown from inside the operating system. For those the stop time is unknown: an instance launched less than `stopped_min_age_days` ago is skipped, and an older one is reported but marked "stop time unknown" instead of guessing. CloudTrail would give an exact answer and is a later improvement.
- Snapshots are skipped when an AMI you own references them, or when they carry a `dlm:managed` or `aws:backup*` tag. Deleting one snapshot in a chain may free little space, because later snapshots can depend on its blocks.

## Quick start

Prerequisites: AWS CLI v2 with credentials configured (`aws configure` with an IAM user; do not enable IAM Identity Center or AWS Organizations on a Free plan account, since AWS says that converts it to a paid plan), Terraform >= 1.10, Python 3.12+.

Some accounts (for example ones managed under an organization) only allow certain regions. Check that EC2, Lambda, SNS, Scheduler and S3 respond in your region before deploying, and set `region` in `terraform.tfvars` and `backend.hcl` to match.

macOS / Linux:

```bash
# 0. Local checks
python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
pytest -q

# 1. One-time: create the Terraform state bucket
cd terraform/bootstrap
terraform init && terraform apply -var="region=YOUR_REGION"
# note the "state_bucket" output

# 2. Deploy the stack
cd ..
cp backend.hcl.example backend.hcl            # put your bucket and region in
cp terraform.tfvars.example terraform.tfvars  # put your email and region in
terraform init -backend-config=backend.hcl
terraform plan
terraform apply

# 3. Confirm the subscription email from AWS, then run a scan now
aws lambda invoke --function-name cloud-guardian-scanner --region YOUR_REGION \
  --cli-binary-format raw-in-base64-out --payload '{}' out.json && cat out.json
```

Windows (PowerShell) differs in three places:

```powershell
.venv\Scripts\Activate.ps1                                  # instead of source
copy backend.hcl.example backend.hcl                        # instead of cp
terraform init "-backend-config=backend.hcl"                # quotes are required
aws lambda invoke --function-name cloud-guardian-scanner --region YOUR_REGION --cli-binary-format raw-in-base64-out --payload "{}" out.json
type out.json
```

To see real findings, create a tiny test volume and an Elastic IP (both cost a few cents), set `min_age_days = 0` in `terraform.tfvars`, apply, and run the scan:

```bash
aws ec2 create-volume --availability-zone YOUR_REGIONa --size 1 --volume-type gp3 --region YOUR_REGION
aws ec2 allocate-address --domain vpc --region YOUR_REGION
```

Delete both afterwards (`aws ec2 delete-volume ...`, `aws ec2 release-address --allocation-id ...`). To remove the whole stack: `terraform destroy` in `terraform/`.

## Deploying from GitHub Actions (optional)

You can keep running `terraform apply` by hand. This adds a pipeline that plans every change and applies it only after you approve, with **no AWS keys stored on GitHub**.

Status: **blocked on the author's account, so it has never run.** The workflow and scripts are written, linted and tested piece by piece (the log hiding, the plan summary, the destroy guard). But when the first AWS resource was created, AWS answered with an explicit deny from a service control policy of the organization the account belongs to. Creating an OIDC provider is forbidden there, and so is even listing them. Only the organization's administrators can lift that, so deployments are still done from a laptop with `terraform apply`. The AWS side is switched off by default (`enable_github_oidc = false`), so nothing in `terraform/bootstrap` tries to create it. If your account allows OIDC providers, the setup below applies.

```mermaid
flowchart LR
  push["Push or pull request"] --> plan["Job: plan<br/>read-only AWS role"]
  plan --> report["Run summary:<br/>names of changes only"]
  plan -->|"push to main with changes"| gate{"Environment: production<br/>you approve"}
  gate -->|"approved"| apply["Job: apply<br/>scoped AWS role<br/>refuses destroys"]
  gate -.->|"not approved"| none["Nothing is deployed"]
```

**How it gets AWS access.** Each job asks GitHub for a short-lived signed token that says which repository and which environment it runs in. AWS checks that against a trust policy and, only if it matches, hands out temporary credentials. There is nothing to leak or rotate.

- The **plan role** can only read. It trusts pull requests of this repository and runs on `main`.
- The **apply role** trusts only jobs that run in the GitHub environment `production`, and that environment requires your approval. It can change only `cloud-guardian-*` resources in one region, cannot attach managed policies, and has an explicit deny on touching the deploy roles themselves.
- Both roles live in `terraform/bootstrap`, which the pipeline never deploys, so **the pipeline cannot edit its own permissions**.

**Safety rules in the pipeline.**

- A plan that would **destroy** anything is refused unless you start the run by hand with `allow_destroy` ticked.
- The apply job plans again right before applying, so what is applied is exactly what was checked.
- The pipeline always deploys the safe defaults. It never sets `cleanup_mode = "live"`, so if you switched live mode on by hand, the next approved deploy puts it back to dry run.
- Pull requests from forks get no secrets and no token, and the plan job skips them.

**Logs are public on a public repository.** Terraform's normal output contains your account id, ARNs, your email address and the approver URL. So the scripts in `.github/scripts` never print it. Terraform's output goes to a file, the log shows only resource names and counts, a failed step prints a short excerpt with account ids, emails and URLs masked, the account id is masked explicitly (the AWS action does not do that by default), and the email is stored as a secret.

**Residual risk, stated plainly.** The apply role can write IAM roles named `cloud-guardian-*`, because the stack manages them. In principle someone who could get a change approved could widen one of those roles and run code as it. What stops that is the approval step, the trust condition that ties the role to the `production` environment, and the explicit deny on the deploy roles. The next hardening step is a permissions boundary on the project's roles. The plan role is AWS's `ReadOnlyAccess`, which can read data in the account, not only configuration.

**One-time setup.**

1. Create the roles (the pipeline cannot create its own):

   ```
   cd terraform/bootstrap
   terraform plan  -var="enable_github_oidc=true"    # expect additions only, nothing about the state bucket
   terraform apply -var="enable_github_oidc=true"
   terraform output
   ```

   Add `-var="region=..."` to both if your region is not the default.

   If the plan mentions the state bucket, stop: the `region` variable differs from the one you used the first time.

2. GitHub, Settings, Environments: create `production`, add yourself under Required reviewers, and under Deployment branches choose Selected branches and add `main`.
3. GitHub, Settings, Secrets and variables, Actions. Secrets: `AWS_PLAN_ROLE_ARN` and `AWS_APPLY_ROLE_ARN` (from `terraform output`), `TF_STATE_BUCKET` (the state bucket name) and `ALERT_EMAIL`. Variables: `AWS_REGION`. Last of all, the variable `DEPLOY_ENABLED` set to `true`. Until it is set, the workflow does nothing.
4. Actions tab, Deploy, Run workflow on `main`. The plan job should end with "No changes". Run it once more with `force_apply` ticked, approve it, and the apply job proves the apply role works without changing anything.

`.gitattributes` forces Unix line endings on every machine, and the Lambda zip uses a fixed file mode, so the package checksum is the same on Windows and on the runner. If your first plan still shows the three Lambda functions as changed, that is the cause: apply it once through the pipeline.

## Dashboard

A read-only page showing the latest findings, their evidence and the cost trend. It builds into one HTML file that opens straight from disk: no server, nothing public, and it loads nothing from the internet.

```bash
# Try it with made-up data (needs no AWS account)
python dashboard/build_dashboard.py --sample --open

# Your own scans (your AWS credentials need s3:ListBucket and s3:GetObject on the bucket)
python dashboard/build_dashboard.py --bucket "$(terraform -chdir=terraform output -raw history_bucket)" --open
```

The scanner saves every scan, including empty ones, to `scans/YYYY/MM/DD/` in a private bucket, and the files are deleted after `history_retention_days` (default 365). The trend starts with the first scan after this was deployed. If a check failed, the scan is marked incomplete, because its lower total does not mean less waste.

The page is a snapshot: run the command again after a new scan. Pages are written to `dashboard/dist/`, which git ignores. `dashboard.html` contains your resource IDs and tags, so keep it private; `sample.html` is safe to publish. Neither contains clean-up links.

The [live demo](https://neharam27.github.io/cloud-guardian/) is the sample page, published by `.github/workflows/pages.yml`. That workflow has no AWS access, so real scans cannot end up on it.

`terraform destroy` refuses to delete the bucket while it holds files, so empty it first if you no longer want the history.

## Looking at the findings table

```bash
aws dynamodb scan --table-name cloud-guardian-findings --region YOUR_REGION \
  --query "Items[].[status.S,check.S,resource_id.S,first_seen.S,last_seen.S]" --output table
```

The table is not backed up on purpose: it is derived from AWS state, so losing it only restarts the first-seen history. (Your own IAM user can scan it; the Lambda's role cannot.)

## Staying inside free credits

All services used here (Lambda, SNS, EventBridge Scheduler, S3, DynamoDB on-demand, CloudWatch Logs) are effectively free at this scale. Avoid NAT gateways, load balancers and RDS instances in anything you add. Set a Budget alert before deploying.

## Roadmap

- [x] Unattached EBS scanner, Terraform, tests, CI
- [x] Unassociated Elastic IP scanner, multi-scanner handler with failure isolation
- [x] Old-snapshot scanner with AMI-in-use and lifecycle-managed exclusions
- [x] Long-stopped EC2 instances scanner
- [ ] More scanners: idle RDS, untagged resources
- [x] Findings history in DynamoDB, change-only emails, weekly digest
- [x] Simple dashboard with a cost trend
- [x] Approval-gated clean-up core for unattached EBS volumes: one-time expiring approvals, re-check before acting, backup before delete, dry-run by default
- [x] Safety test suite for that core: refuses on `guardian:ignore`, expired or used approval, changed state, duplicate action, out-of-scope resource (each guard verified by breaking it on purpose)
- [x] Connected: one-time links in the email, public confirmation page, separate executor, dry run by default
- [x] Tried end to end on a real test volume (dry run first, then live)
- [ ] Exercise the remaining live paths on real AWS (IAM Deny on `guardian:ignore`, encrypted volume)
- [ ] Optional: run the executor steps as a Step Functions workflow for a visual run history
- [x] Architecture diagrams and an honest comparison with Trusted Advisor and Cloud Custodian
- [ ] GitHub Actions deploy via OIDC (no stored keys): built and tested locally, but blocked on the author's account by an organization policy, so it has never run
- [ ] Reproducible evaluation on seeded waste scenarios (precision, recall, scan time)
- [ ] Optional: AI-written explanations of findings (never makes decisions)

## Repo layout

```
src/handler.py                     Lambda entry point, scanner orchestration, report formatting
src/findings_store.py              Findings history (DynamoDB): new / still open / resolved
src/history.py                     Saves a copy of every scan to S3 for the dashboard
src/approver.py                    Public confirmation page for clean-up links (no EC2 permissions)
src/cleanup_executor.py            Carries out one approved clean-up (the only function that can act)
src/remediation/approvals.py       One-time, expiring approval tokens (DynamoDB, hashed)
src/remediation/ebs_delete.py      Back up then delete one unattached volume, with guards
src/remediation/executor.py        Approval to action, plus an audit record
src/scanners/common.py             Finding type and shared helpers (ignore tag, severity)
src/scanners/ebs_unattached.py     Unattached EBS volumes
src/scanners/eip_unassociated.py   Unassociated Elastic IPs
src/scanners/snapshots_old.py      Old, unused snapshots
src/scanners/ec2_stopped.py        Long-stopped EC2 instances and the disks they still bill for
src/scanners/pricing.py            Cost estimation (approximate)
dashboard/                         Builds the read-only dashboard page
tests/                             pytest + moto (mocked AWS, no account needed)
docs/screenshots/                  Screenshots used above (link, account id and email hidden; the dashboard one shows sample data)
terraform/                         Main stack (cleanup.tf holds the clean-up pieces)
terraform/bootstrap/               One-time state bucket, plus the OIDC provider and the two deploy roles (oidc.tf)
.github/workflows/ci.yml           Lint, test, terraform validate, Checkov, gitleaks
.github/workflows/deploy.yml       Plan on every change, apply after approval (OIDC, no stored keys)
.github/workflows/pages.yml        Publishes the sample dashboard as the live demo (no AWS access)
.github/scripts/                   Log hygiene (quiet.sh) and plan summary (plan-summary.sh)
.github/checkov/                   Variable file so CI also scans the optional OIDC roles
```
