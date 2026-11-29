<h1 align="center">CloudSentinel</h1>

<p align="center"><strong>AWS cloud security posture management and risk intelligence</strong></p>

<p align="center">
  <a href="#features">Features</a> ·
  <a href="#console-preview">Console preview</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#using-cloudsentinel">Usage</a>
</p>

<p align="center">
  <img src="images/banner.png" alt="CloudSentinel project banner" width="100%">
</p>

## Overview

CloudSentinel helps security teams understand what is deployed in their AWS accounts, identify configuration risks, and track findings through review and remediation. Teams can inspect inventory and evidence in a tenant-scoped console, prioritize findings by risk, and export report snapshots.

See the [product specification](PROJECT_SPECIFICATION.md) and [engineering documentation](docs/README.md) for the full scope.

## Table of contents

- [Overview](#overview)
- [Features](#features)
- [Console preview](#console-preview)
- [Architecture](#architecture)
- [Supported AWS inventory](#supported-aws-inventory)
- [Project structure](#project-structure)
- [Quick start](#quick-start)
- [Configuration](#configuration)
- [Using CloudSentinel](#using-cloudsentinel)
- [Development checks](#development-checks)
- [Roadmap](#roadmap)
- [Frequently asked questions](#frequently-asked-questions)
- [Contributing](#contributing)

## Features

| Area | What you can do |
| --- | --- |
| AWS accounts and inventory | Register accounts through read-only IAM roles, validate connections with AWS STS, and collect supported resources in configured regions. |
| Scan management | Queue inventory scans, follow progress and collection errors, and inspect normalized resources and relationships. |
| Policy findings and risk | Investigate rule-based findings with scan-linked evidence and an explainable risk score. |
| Compliance evidence | Review recorded CIS AWS Foundations control evaluations. Framework coverage and scoring are pending validation of the CIS mapping. |
| Remediation and reporting | Submit remediation requests for human review, track decisions, and export report snapshots as PDF, CSV, or JSON. |
| Organization administration | Manage tenant-scoped users, teams, and permissions. Review audit events and configure TOTP MFA, SAML SSO, or SCIM provisioning. |
| Customer artifact assessments | Enable isolated IaC and container artifact assessments with a configured AWS Fargate sandbox. This workflow is disabled by default. |

## Console preview

The screenshots use synthetic demo data.

![Dashboard with posture metrics, finding severity, and risk distribution](images/screenshots/01-dashboard.png)

<details>
<summary>Cloud accounts, scan details, finding investigation, and compliance evidence</summary>

### Cloud Accounts

![AWS account inventory with connection status and last scan](images/screenshots/02-cloud-accounts.png)

### Scan Details

![Completed inventory scan showing resource counts, collection errors, and progress](images/screenshots/03-scan-details.png)

### Finding Details

![High-severity encryption finding showing its affected asset and risk factors](images/screenshots/04-finding-details.png)

### Compliance

![Recorded CIS control evaluations with the mapping marked unverified](images/screenshots/05-compliance.png)

</details>

## Architecture

```mermaid
flowchart LR
    User[Security analyst] --> Console[React and TypeScript console]
    Console --> API[FastAPI backend]
    API --> DB[(PostgreSQL)]
    DB --> Relay[Transactional outbox relay]
    Relay --> Redis[(Redis broker)]
    Redis --> Worker[Celery worker]
    Worker --> AWS[AWS STS and resource APIs]
    Worker --> Policy[Policy evaluation]
    Worker --> DB
```

The API manages tenant-scoped requests and records background work in a transactional outbox. The relay publishes jobs to Redis. Celery workers use the registered AWS role to collect inventory, normalize resources, evaluate policies, and store results for the console to display.

Read the [architecture documentation](docs/architecture/ARCHITECTURE.md) and [security architecture](docs/architecture/SECURITY_ARCHITECTURE.md) for service boundaries, tenant isolation, and identity controls.

## Supported AWS inventory

| Area | Collected resources |
| --- | --- |
| Networking | VPCs, subnets, security groups, and network interfaces |
| Compute and containers | EC2 instances, Lambda functions, ECR repositories, ECS clusters and services, and EKS clusters |
| Storage and databases | EBS volumes, S3 buckets, and RDS instances |
| Identity and encryption | IAM users, roles, and policies, plus KMS keys |
| Logging and monitoring | CloudTrail trails and CloudWatch alarms |

Bundled policies evaluate selected configurations for S3, security groups, EBS, RDS, KMS, ECR, and CloudTrail. See the [collector](scanner-engine/cloudsentinel_scanner/collectors/aws_inventory.py) and [rule definitions](policy-engine/cloudsentinel_policy/rules/aws/) for current coverage.

## Project structure

| Path | Purpose |
| --- | --- |
| `backend/` | FastAPI application, Celery tasks, Alembic migrations, and backend tests |
| `frontend/cloudsentinel-ui/` | React console and Playwright smoke tests |
| `scanner-engine/` | AWS collection and resource normalization |
| `policy-engine/` | Policy evaluation and bundled AWS rules |
| `scanner-sandbox/` | Entrypoint for isolated customer artifact assessments |
| `infrastructure/` | Docker images, Kubernetes manifests, and AWS Terraform |
| `docs/` | Architecture, engineering standards, security QA, and deployment guidance |

## Quick start

Run these commands from the checkout. Use Docker with the Compose plugin and OpenSSL. The optional demo command uses Make.

1. Copy the sample configuration.

   ```sh
   cp -n .env.example .env
   ```

   Set `CLOUDSENTINEL_POSTGRES_PASSWORD` and `CLOUDSENTINEL_JWT_SIGNING_KEY` in `.env` using independent values from two runs of `openssl rand -hex 32`. Keep `.env` private.

2. Build the images, apply migrations, and start the app.

   ```sh
   docker compose build
   docker compose up -d --wait postgres redis mailpit
   docker compose run --rm --no-deps backend python -m alembic upgrade head
   docker compose up -d --no-build --wait
   ```

3. Create the first organization and administrator.

   ```sh
   docker compose exec backend python -m app.bootstrap_org \
     --name "Example Organization" \
     --slug example-organization \
     --email admin@example.com \
     --display-name "Initial Administrator"
   ```

   The command prompts for a password when the email does not already identify an active CloudSentinel user.

4. Optionally load the development-only demo dataset.

   ```sh
   make docker-seed-demo ORG_SLUG=example-organization ADMIN_EMAIL=admin@example.com
   ```

   The seed command is safe to rerun. It populates accounts, inventory, scans, findings, and other console views with synthetic data. Demo AWS accounts use mock validation and make no AWS calls. Add `--minimum-rows 50` when invoking `app.seed_demo_cli` directly for a smaller dataset.

5. Open the console and sign in with the administrator account.

   | Service | Local address |
   | --- | --- |
   | React console | `http://127.0.0.1:5173` |
   | FastAPI backend | `http://127.0.0.1:8001` |
   | Mailpit inbox | `http://127.0.0.1:8025` |
   | PostgreSQL | `127.0.0.1:5433` |
   | Redis | `127.0.0.1:6380` |

   Check the API with `GET /health` and `GET /ready`. Readiness checks PostgreSQL and Redis.

Use `make docker-up` to start existing images in the foreground or `make docker-up-build` to rebuild after source or dependency changes. Run `docker compose --profile public-tunnel up` to opt into a temporary public Cloudflare URL. Sign-in requires valid CloudSentinel credentials.

## Configuration

See [`.env.example`](.env.example) for supported local settings, including report artifact storage, SMTP, and optional telemetry and customer assessment infrastructure. Mailpit captures development password recovery messages locally. Non-development environments require authenticated SMTP with STARTTLS.

### AWS access

The default development stack starts without an AWS identity. For UI work, use the demo dataset or set `CLOUDSENTINEL_AWS_VALIDATION_MODE=mock` in `.env` and recreate the affected containers with `docker compose up -d`. Use `CLOUDSENTINEL_AWS_MOCK_SCENARIO` to exercise success and connection failure states. Mock mode is restricted to local environments.

For real local AWS connection validation, use a short-lived AWS IAM Identity Center profile.

```sh
aws configure sso
aws sso login --profile your-sso-profile
./scripts/dev-with-aws-profile.sh your-sso-profile
```

CloudSentinel validates registered read-only roles through AWS STS. Account creation and explicit rotation return the generated ExternalId for the role trust policy. STS validation verifies the role and account identity. Inventory scans also depend on the role’s resource read permissions. Deployed API and worker processes should use an attached workload identity.

### Database migrations outside Docker

Set `CLOUDSENTINEL_DATABASE_URL` to the PostgreSQL URL reachable from the host before running `make migrate`.

## Using CloudSentinel

1. In **Cloud Accounts**, register an AWS account and configure its read-only role trust using the ExternalId from the setup flow. Validate the connection.
2. In **Scan Management**, select the account, enabled regions, and resource types. Open the job to follow progress, review collection errors, and inspect discovered resources.
3. In **Findings**, open a result to inspect the affected resource, matched rule, evidence, and risk factors. Submit a remediation request when a finding needs review.
4. In **Reports**, generate a snapshot of the data you need and export it as PDF, CSV, or JSON.

For a walkthrough without AWS credentials, load the demo dataset and open the seeded scans and findings.

## Development checks

Create and activate a Python 3.12 virtual environment before installing the local tooling. The frontend CI workflow uses Node.js 22.

```sh
make install
make test
make lint
make typecheck
make frontend-install
make frontend-build
make frontend-lint
```

Use `make frontend-dev` to run the UI outside Compose. Set `VITE_API_PROXY_TARGET` if the API is hosted somewhere other than the default `http://127.0.0.1:8001`.

## Roadmap

Phases 01–08 cover the platform foundation, AWS inventory, policy evaluation, risk, the console, and operational workflows. Phase 09 security QA and Phase 10 production readiness are in progress. Remaining gates include CIS mapping validation, customer identity provider verification, and environment-specific deployment and recovery drills.

See the [phase gates](docs/architecture/PHASE_GATES.md) and [security QA and deployment guide](docs/SECURITY_QA_AND_DEPLOYMENT.md) for details.

## Frequently asked questions

### Do I need an AWS account to try the console?

The synthetic demo runs locally without AWS credentials. Live collection requires an AWS identity that can assume the registered read-only role for an account you administer or are authorized to assess.

### Which cloud providers are supported?

AWS is the implemented provider for live inventory. The normalized asset model leaves room for future providers.

### How should I interpret CIS results?

The console shows stored control evaluations as evidence. Framework coverage and scoring stay disabled pending validation of the mapping.

### Is there a production deployment guide?

The repository includes an AWS EKS deployment foundation and release workflow. Account-specific configuration and verification are required before rollout. See the [AWS deployment guide](infrastructure/terraform/aws/README.md).

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) and the [engineering documentation](docs/README.md) before changing behavior, APIs, or infrastructure.

## Author

**Sahadat Hossain**

Cybersecurity Researcher • Penetration Tester • Python Developer

### Contact

- 📧 **Email:** [pentester.sahadathossain@gmail.com](mailto:pentester.sahadathossain@gmail.com)
- 💼 **LinkedIn:** [linkedin.com/in/pentester-sahadat-hossain](https://www.linkedin.com/in/pentester-sahadat-hossain/)
- 🐙 **GitHub:** [github.com/sahadatx](https://github.com/sahadatx)
- 🌐 **Portfolio:** [sahadatx.github.io/Personal-Portfolio](https://sahadatx.github.io/Personal-Portfolio/)

> Feel free to connect for collaboration, security research, or open-source contributions.

---

If you found this project useful, consider supporting it by:

- ⭐ Starring the repository
- 🍴 Forking the project
- 🤝 Contributing improvements
- 📢 Sharing it with others

---

<p align="center">
Made with ❤️ by <strong>Sahadat Hossain</strong>
</p>

<p align="right">
<a href="#-overview">⬆️ Back to Top</a>
</p>
