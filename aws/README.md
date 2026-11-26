# aws/ — the real-cloud part of CredGuard (Week 4)

Proves CredGuard on a real AWS server and connects the theft on the server
("stolen here") with the use of the stolen keys elsewhere ("used there"), as in
the Capital One breach. Everything runs in **your own** AWS account with dummy
data and is destroyed at the end.

## Run it

```bash
cd credguard-demo
./start aws-check      # is everything ready? creates nothing (shows a dry-run plan)
./start aws            # the whole cloud test (~25 min, asks before creating, destroys after)
./start all            # the local test first, then this
./start aws-destroy    # delete the lab if anything was left
```
One-time setup (account, budget, `aws configure sso --profile credguard`):
`Documents/02_User_Manual.md` (next to this project folder), section 12. Steps, saved files and settings: section 13.

## What is in this folder

| File | What it does |
|---|---|
| `run.sh` | **the whole AWS part, automatic**: login, create the lab, wait for boot, copy + build on the server, run the theft there, use the stolen keys from the laptop, wait for CloudTrail + correlate, false-alarm count, destroy. `bash aws/run.sh help` |
| `terraform/main.tf` | the lab as code: `t3.micro` Ubuntu 24.04 server with IMDSv1 allowed, least-privilege role, data bucket with `customers.csv` (fake), CloudTrail + its bucket, CloudWatch log group, firewall (SSH on ports 22 and 443 from your IPs only), optional GuardDuty |
| `terraform/variables.tf`, `outputs.tf` | inputs (region, profile, `imds_v1`, `enable_guardduty`, ...) and outputs (instance id, IPs, bucket names) |
| `terraform/user_data.sh.tftpl` | the server's first boot: build tools, AWS CLI v2, CloudWatch agent, swap, BPF LSM + one reboot |
| `terraform/.terraform/`, `*.tfstate` | OpenTofu's providers and its record of what exists (never edit; not in git) |
| `ec2_run.sh` | runs **on the server**: theft in monitor mode, CloudWatch timing, theft in enforce mode, starts the false-alarm soak |
| `ec2_soak_report.sh` | runs **on the server**: false alarms since the soak started |
| `correlator/correlate.py` | "stolen here, used there": CredGuard alert + CloudTrail + GuardDuty → one incident |
| `correlator/test_correlate.py` | its 7 offline tests (part of `make test`) |
| `deploy.sh`, `use_stolen.sh` | old entry points; now call `run.sh deploy` / `run.sh test` |
| `replay.sh`, `recorded/2026-11-17/` | offline fallback (`./start aws-replay`): replays the screen output and evidence of the real run of 17 Nov, marked "REPLAY" everywhere; no network needed |

## Safety

- The vulnerable app listens on `127.0.0.1` only; the firewall admits SSH from
  your IPs and nothing else (the script adds your new IP if it changes).
- **Campus wifi:** many university networks block outgoing port 22 and send
  traffic out through several public IPs. So the server's sshd also listens
  on **port 443**, which `run.sh` uses by default (`SSH_PORT=22` to change it).
  At create time `run.sh` also asks several what-is-my-IP services and allows
  every address it sees. `SSH_CIDRS="a.b.c.0/24 ..."` sets the list by hand.
- The stolen-credential step only reads your own dummy bucket; the stolen keys
  are kept in a temporary file and deleted, never saved in `runs/`.
- `run.sh` destroys the lab on success, on error and on Ctrl-C, then checks that
  0 resources are left. Only `KEEP=1` leaves it running.
