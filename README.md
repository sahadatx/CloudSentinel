<h1 align="center">☁️ CloudSentinel</h1>

<p align="center">
  <strong>AWS cloud security posture management and risk intelligence</strong>
</p>

<p align="center">
  Cloud Inventory · Security Findings · Risk · Compliance Evidence · Governance
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#features">Features</a> ·
  <a href="#documentation">Documentation</a>
</p>

<p align="center">
  <img src="images/banner.png" alt="CloudSentinel cloud security platform" width="100%">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.12%2B-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python 3.12 or newer">
  <img src="https://img.shields.io/badge/React-19-149ECA?style=flat-square&logo=react&logoColor=white" alt="React 19">
  <img src="https://img.shields.io/badge/FastAPI-API-009688?style=flat-square&logo=fastapi&logoColor=white" alt="FastAPI">
  <img src="https://img.shields.io/badge/Docker-Compose-2496ED?style=flat-square&logo=docker&logoColor=white" alt="Docker Compose">
  <a href="https://github.com/sahadatx/CloudSentinel/actions/workflows/ci.yml">
    <img src="https://img.shields.io/github/actions/workflow/status/sahadatx/CloudSentinel/ci.yml?branch=main&style=flat-square&label=CI" alt="CloudSentinel CI status">
  </a>
</p>

CloudSentinel gives security teams a tenant-scoped view of AWS inventory, configuration findings, risk, and compliance evidence. It collects resources through customer-configured read-only IAM roles, evaluates them against bundled policies, and records scan results and audit events for investigation.

## Overview

Register an AWS account, validate its role with AWS STS, and scan enabled regions. The console connects discovered resources to policy evidence, findings, risk context, compliance evaluations, and reviewable remediation requests. Local synthetic demo data lets you explore the console without AWS credentials.

The screenshots below use synthetic demo data; they do not show customer accounts or live AWS resources.

<p align="center">
  <img src="images/01-dashboard.png" alt="CloudSentinel dashboard showing cloud posture and finding summaries" width="100%">
  <br><strong>Dashboard</strong>
</p>

## Table of contents

- [Overview](#overview)
- [Features](#features)
- [Architecture](#architecture)
- [Supported AWS inventory](#supported-aws-inventory)
- [Quick start](#quick-start)
- [Configuration](#configuration)
- [Using CloudSentinel](#using-cloudsentinel)
- [Production and security](#production-and-security)
- [Documentation](#documentation)
- [Technology stack](#technology-stack)
- [Project structure](#project-structure)
- [Development checks](#development-checks)
- [Roadmap](#roadmap)
- [Contributing](#contributing)
- [License](#license)
- [Acknowledgements](#acknowledgements)
- [Frequently asked questions](#frequently-asked-questions)
- [Author and contact](#author-and-contact)

## Features

### AWS accounts and inventory

- Register AWS accounts using a read-only IAM role and a generated ExternalId.
- Validate the role and expected AWS account identity through STS before scanning.
- Collect supported resources from explicitly enabled regions and normalize them into tenant-scoped assets and relationships.
- Follow asynchronous scan progress, collection errors, and job history in the console.

<p align="center">
  <img src="images/02-cloud-accounts.png" alt="AWS cloud accounts with connection and scan status" width="100%">
  <br><strong>Cloud Accounts</strong>
</p>

### Findings, risk, and compliance evidence

- Evaluate discovered assets with bundled AWS policy rules and retain scan-linked evidence.
- Investigate findings by severity, affected resource, matched rule, and risk factors.
- Review recorded CIS AWS Foundations control evaluations. The control mapping and framework scoring are not yet independently validated.
- Export report snapshots in PDF, CSV, or JSON.

<p align="center">
  <img src="images/04-finding-details.png" alt="Finding investigation with affected asset, evidence, and risk context" width="100%">
  <br><strong>Finding Details</strong>
</p>

<p align="center">
  <img src="images/05-compliance.png" alt="Compliance evidence from recorded AWS control evaluations" width="100%">
  <br><strong>Compliance Evidence</strong>
</p>

### Remediation and governance

- Submit remediation requests for human review and record decisions in the audit history.
- Manage organizations, users, teams, roles, and tenant-scoped permissions.
- Configure TOTP MFA, SAML single sign-on, and SCIM provisioning for enterprise identity workflows.
- Review security-relevant activity through organization-scoped audit events.

### Customer artifact assessments

An optional isolated assessment workflow accepts supported IaC archives and container image TAR files for scanning in a configured AWS Fargate sandbox. It is disabled by default. Uploaded artifacts are handled by the isolated assessment service; they are not installed or run as application workloads. See the [AWS deployment guide](infrastructure/terraform/aws/README.md) before enabling customer uploads.

<details>
<summary>View a scan job screenshot</summary>

<p align="center">
  <img src="images/03-scan-details.png" alt="Inventory scan progress, discovered resources, and collection errors" width="100%">
  <br><strong>Scan Details</strong>
</p>

</details>

## Architecture

The API stores tenant-scoped requests and writes background work to a transactional outbox. A relay publishes jobs to Redis, and Celery workers collect AWS inventory, evaluate policies, and persist results. The API and worker share PostgreSQL as the source of application state.

```mermaid
flowchart LR
    User([Security analyst]) --> UI[React and TypeScript console]
    UI --> API[FastAPI API]
    API --> DB[(PostgreSQL)]
    API --> Outbox[Transactional outbox]
    Outbox --> Relay[Outbox relay]
    Relay --> Redis[(Redis broker)]
    Redis --> Worker[Celery worker]
    Worker --> AWS[AWS STS and resource APIs]
    Worker --> Policies[Policy evaluation]
    Worker --> DB
    DB --> UI
    Worker -. Optional .-> Sandbox[AWS Fargate assessment sandbox]
```

Scans move through a durable request and worker lifecycle:

```mermaid
flowchart LR
    Account[AWS account and role] --> STS[STS identity validation]
    STS --> Request[Scan request]
    Request --> Outbox[Durable outbox event]
    Outbox --> Collect[Regional inventory collection]
    Collect --> Normalize[Normalize assets and relationships]
    Normalize --> Evaluate[Evaluate policies and evidence]
    Evaluate --> Results[Assets, findings, and compliance evidence]
    Results --> Console[Console and report snapshots]
```

Read the [architecture guide](docs/architecture/ARCHITECTURE.md), [security architecture](docs/architecture/SECURITY_ARCHITECTURE.md), and [multi-tenancy guide](docs/architecture/MULTI_TENANCY.md) for service boundaries and security controls.

## Supported AWS inventory

| Area | Collected resources |
| --- | --- |
| Networking | VPCs, subnets, security groups, and network interfaces |
| Compute and containers | EC2 instances, Lambda functions, ECR repositories, ECS clusters and services, and EKS clusters |
| Storage and databases | EBS volumes, S3 buckets, and RDS instances |
| Identity and encryption | IAM users, roles, and policies, plus KMS keys |
| Logging and monitoring | CloudTrail trails and CloudWatch alarms |

Bundled policies evaluate selected configurations across S3, security groups, EBS, RDS, KMS, ECR, and CloudTrail. See the [AWS inventory collector](scanner-engine/cloudsentinel_scanner/collectors/aws_inventory.py) and [policy rules](policy-engine/cloudsentinel_policy/rules/aws/) for current coverage. AWS is the only implemented live cloud provider.

## Quick start

### Requirements

- Docker Engine with the Docker Compose plugin
- OpenSSL for generating local signing and database secrets
- `make` only if you want to use the demo seeding command

### Start the local stack

Run these commands from the repository checkout.

1. Copy the sample environment file and set independent PostgreSQL and JWT secrets. Generate each value with a separate `openssl rand -hex 32` command; keep `.env` private.

   ```sh
   cp -n .env.example .env
   openssl rand -hex 32
   openssl rand -hex 32
   ```

2. Build the images, start PostgreSQL, Redis, and Mailpit, apply migrations, then start the application.

   ```sh
   docker compose build
   docker compose up -d --wait postgres redis mailpit
   docker compose run --rm --no-deps backend python -m alembic upgrade head
   docker compose up -d --no-build --wait
   ```

3. Create the first organization and administrator. The command prompts for a password if the email does not already identify an active CloudSentinel user.

   ```sh
   docker compose exec backend python -m app.bootstrap_org \
     --name "Example Organization" \
     --slug example-organization \
     --email admin@example.com \
     --display-name "Initial Administrator"
   ```

4. Optionally load synthetic demo data for the organization. This command is safe to rerun and makes no AWS calls for mock demo accounts.

   ```sh
   make docker-seed-demo ORG_SLUG=example-organization ADMIN_EMAIL=admin@example.com
   ```

5. Open the console and sign in.

   | Service | Local address |
   | --- | --- |
   | React console | [http://127.0.0.1:5173](http://127.0.0.1:5173) |
   | FastAPI backend | [http://127.0.0.1:8001](http://127.0.0.1:8001) |
   | Mailpit inbox | [http://127.0.0.1:8025](http://127.0.0.1:8025) |
   | PostgreSQL | `127.0.0.1:5433` |
   | Redis | `127.0.0.1:6380` |

Check the API with `GET /health` and `GET /ready`. Readiness checks PostgreSQL and Redis. Use `docker compose down` to stop the stack; the named database volume is retained. Add `-v` only when you intend to delete local database data.

## Configuration

Use [`.env.example`](.env.example) as the reference for local settings. The Compose setup uses Mailpit for development password-recovery email. Non-development environments need authenticated SMTP with STARTTLS. Keep `.env`, production secret files, and credentials out of version control.

### AWS access

The local stack starts without an AWS identity. Use the synthetic demo dataset for UI exploration. For real AWS validation from a developer workstation, use a short-lived AWS IAM Identity Center profile:

```sh
aws configure sso
aws sso login --profile your-sso-profile
./scripts/dev-with-aws-profile.sh your-sso-profile
```

CloudSentinel validates registered read-only roles through AWS STS. Account setup returns a generated ExternalId for the IAM role trust policy. STS validation verifies role access and account identity; inventory scans also require the role's resource read permissions. Deployed API and worker processes should use an attached workload identity.

### Optional integrations

- **Reports:** Configure private S3 or MinIO-compatible storage to store report artifacts outside the API process.
- **Telemetry:** Configure an OpenTelemetry Collector endpoint for traces and metrics.
- **Customer assessments:** Configure the private Fargate cluster, task definition, bucket, networking, and IAM before setting `CLOUDSENTINEL_CUSTOMER_SCAN_ENABLED=true`.
- **Enterprise identity:** Configure SAML and SCIM against an organization's identity provider before enforcing SSO.

See the [AWS deployment guide](infrastructure/terraform/aws/README.md) for production secret names and integration prerequisites.

## Using CloudSentinel

1. In **Cloud Accounts**, register an AWS account and configure its read-only role trust using the ExternalId from setup. Validate the connection.
2. In **Scan Management**, choose the account, enabled regions, and resource types. Open the job to follow progress, review collection errors, and inspect discovered assets.
3. In **Findings**, inspect the affected asset, matched rule, evidence, and risk factors. Submit a remediation request when an issue needs review.
4. In **Compliance** and **Reports**, review recorded control evaluations and create a PDF, CSV, or JSON report snapshot.

For a walkthrough without AWS credentials, seed the synthetic demo dataset and explore its accounts, scans, findings, and compliance views.

## Production and security

The repository includes a hardened container and Kubernetes baseline and an AWS EKS Terraform foundation. The Terraform foundation prepares infrastructure but does not deploy Kubernetes workloads by itself. Private cluster access, account-specific networking, secrets, certificates, WAF, identity-provider configuration, and a protected deployment runner are required before rollout.

Production readiness has **not been verified**: no AWS infrastructure has been applied from this checkout, no customer identity provider has been configured, and the recovery drills have not been run. CIS control mapping and scoring also remain unverified. Customer artifact assessments are disabled by default and require a separately configured isolated scanner.

Start with the [AWS EKS deployment guide](infrastructure/terraform/aws/README.md), [Enterprise Readiness](docs/ENTERPRISE_READINESS.md), and [Security QA and Deployment](docs/SECURITY_QA_AND_DEPLOYMENT.md). Review the [security architecture](docs/architecture/SECURITY_ARCHITECTURE.md) before changing trust boundaries or handling customer artifacts.

## Documentation

| Topic | Guide |
| --- | --- |
| Product scope and requirements | [Project specification](PROJECT_SPECIFICATION.md) |
| Documentation index | [Engineering and architecture docs](docs/README.md) |
| Architecture | [System architecture](docs/architecture/ARCHITECTURE.md) · [service boundaries](docs/architecture/BOUNDARIES.md) |
| Security and tenancy | [Security architecture](docs/architecture/SECURITY_ARCHITECTURE.md) · [multi-tenancy](docs/architecture/MULTI_TENANCY.md) · [RBAC](docs/architecture/RBAC.md) |
| API and data | [API conventions](docs/architecture/API_CONVENTIONS.md) · [database conventions](docs/architecture/DATABASE_CONVENTIONS.md) |
| Roadmap and status | [Phase gates](docs/architecture/PHASE_GATES.md) · [Enterprise Readiness](docs/ENTERPRISE_READINESS.md) |
| AWS production deployment | [AWS EKS foundation and release flow](infrastructure/terraform/aws/README.md) |
| Security QA | [Security QA and Deployment](docs/SECURITY_QA_AND_DEPLOYMENT.md) |
| Source contribution | [Contributing guide](CONTRIBUTING.md) |
| Interactive API reference | OpenAPI docs at [`http://127.0.0.1:8001/docs`](http://127.0.0.1:8001/docs) after starting the local stack |

## Technology stack

- **Console:** React 19, TypeScript, Vite, React Router, TanStack Query, and Recharts
- **API and workers:** Python 3.12, FastAPI, Uvicorn, Celery, and boto3
- **Persistence and jobs:** PostgreSQL, SQLAlchemy, Alembic, and Redis
- **Cloud assessment:** AWS STS and resource APIs; optional isolated AWS Fargate scanner
- **Observability:** OpenTelemetry instrumentation and collector export
- **Delivery:** Docker, Nginx, Kubernetes, Terraform, and GitHub Actions

## Project structure

```text
CloudSentinel/
├── backend/                 # FastAPI API, Celery tasks, migrations, and tests
├── frontend/cloudsentinel-ui/ # React and TypeScript console
├── scanner-engine/           # AWS inventory collection and normalization
├── policy-engine/            # Policy evaluation and bundled AWS rules
├── reporting-engine/         # Report generation components
├── scanner-sandbox/          # Isolated customer artifact scanner entrypoint
├── infrastructure/           # Docker, Kubernetes, and AWS Terraform
├── docs/                     # Architecture, readiness, and deployment guidance
├── images/                   # README banner and console screenshots
├── scripts/                  # Development and AWS operations helpers
└── .github/workflows/        # CI and release automation
```

## Development checks

Install Python tooling in a Python 3.12 virtual environment. The frontend CI workflow uses Node.js 22.

```sh
make install
make test
make lint
make typecheck
make security
make iac-scan
make frontend-install
make frontend-build
make frontend-lint
```

Use `make frontend-dev` to run the console outside Compose. Set `VITE_API_PROXY_TARGET` if the backend uses a different address than `http://127.0.0.1:8001`.

CI also runs PostgreSQL migration and readiness checks, browser smoke tests, Terraform validation, Kubernetes manifest rendering, and production image/IaC security scans. Backend CI enforces its configured coverage threshold.

## Roadmap

Phases 01–08 cover the platform foundation, AWS inventory, policy evaluation, risk and compliance evidence, the console, and operational workflows. Phases 09–10 add security QA, enterprise identity, isolated customer scans, and production infrastructure foundations. Account-specific production deployment, customer IdP verification, CIS mapping validation, and measured recovery drills remain outstanding.

See [Phase Gates](docs/architecture/PHASE_GATES.md) and [Enterprise Readiness](docs/ENTERPRISE_READINESS.md) for current scope and readiness requirements.

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md), the [documentation index](docs/README.md), and the [project specification](PROJECT_SPECIFICATION.md) before changing behavior, APIs, or infrastructure. Keep pull requests focused, add or update relevant tests, and never commit secrets or generated local data.

## License

This repository currently has no `LICENSE` file, so it does not declare an open-source license.

## Acknowledgements

CloudSentinel builds on the work of the Python, FastAPI, React, SQLAlchemy, Alembic, Celery, Redis, PostgreSQL, Docker, OpenTelemetry, and AWS communities.

## Frequently asked questions

#### Do I need an AWS account to try CloudSentinel?

No. Load the synthetic demo dataset to explore the console. Live collection requires access to an AWS account and a read-only IAM role that CloudSentinel is authorized to assume.

#### Which cloud providers are supported?

AWS is the only implemented provider for live inventory. The normalized asset model leaves room for future providers.

#### Are CIS compliance scores verified?

The console shows recorded control evaluations as evidence. CIS mapping coverage and framework scoring remain pending validation.

#### Are customer artifact scans enabled by default?

No. IaC and container artifact assessments require a configured private Fargate sandbox and are disabled by default.

#### Is the production deployment ready to apply as-is?

No. AWS account resources, private networking, secrets, certificates, WAF, identity-provider settings, and a protected deployment runner need environment-specific setup. Recovery objectives still need drill evidence.

#### Which license applies?

No license has been declared in the repository. See the [License](#license) section.

## Author and contact

**Sahadat Hossain**<br>
Cybersecurity Researcher · Penetration Tester · Python Developer

- 📧 Email: [pentester.sahadathossain@gmail.com](mailto:pentester.sahadathossain@gmail.com)
- 💼 LinkedIn: [linkedin.com/in/pentester-sahadat-hossain](https://www.linkedin.com/in/pentester-sahadat-hossain/)
- 🐙 GitHub: [github.com/sahadatx](https://github.com/sahadatx)

Connect for collaboration, cloud security, or open-source development.

---

<p align="center">Made with ❤️ by <strong>Sahadat Hossain</strong></p>

<p align="right"><a href="#overview">⬆️ Back to Top</a></p>
