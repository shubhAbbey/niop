# NAVOSYS Intelligent Operations Platform (NIOP) — MVP-1 Starter

This repository is the implementation baseline for NIOP MVP-1 and a reusable NAVOSYS platform foundation.

## Important status

This is a **starter implementation**, not a production-certified SaaS platform. It contains runnable scaffolding, extension contracts, a reference request pipeline, in-memory development adapters, tests, and the full specification. External channel integrations, production identity providers, durable persistence, production AI providers, and deployment hardening require subsequent implementation and verification.

## Architectural invariants

1. Platform-orchestrated execution: the platform owns routing, authorization, entitlements, workflow state and tool execution.
2. Product-agnostic packages must not import NIOP business modules.
3. Tenant context is resolved from trusted authentication/channel context, never trusted from an arbitrary user-supplied tenant ID.
4. Organization module entitlement and employee authorization are separate checks.
5. A disabled or unauthorized capability cannot invoke an agent or tool.
6. Agents receive only explicitly granted tools; tool execution revalidates authorization.
7. High-impact actions require human approval.
8. Employee-facing messages use organization-configured branding. External channel publisher/app identity may still expose the platform vendor according to channel rules.
9. The initial starter has no mandatory PostgreSQL dependency. It uses in-memory adapters for local demonstration. This is not durable and must be replaced by a durable adapter before production multi-instance use.
10. Start as a modular monolith. Split services only when justified by scale, isolation or operational requirements.

## Repository layout

- `apps/api`: framework-neutral TypeScript reference API and orchestrator.
- `apps/ai-service`: Python FastAPI agent runtime starter.
- `packages/*`: product-agnostic reusable contracts and adapters.
- `modules/*`: NIOP-specific module manifests.
- `agents/*`: agent manifests and examples.
- `integrations/*`: channel and external-system adapter contracts.
- `workflows/*`: workflow definitions.
- `docs/`: full MVP-1 specification and architecture records.

## Local prerequisites

- Node.js 20+
- pnpm 9+
- Python 3.11+ (optional, for AI service)

## Run

```bash
pnpm install
pnpm test
pnpm --filter @niop/api dev
```

The API starter exposes `GET /health` and `POST /v1/requests`. The in-memory demo organization is `org_demo`; demo user is `user_demo`. This is development-only identity simulation. Never expose it in production.

Optional AI service:

```bash
cd apps/ai-service
python -m venv .venv
# activate the environment
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8010
```

## Production gates

Do not describe this starter as production-ready until all gates in `docs/MVP1_IMPLEMENTATION_SPEC.md` are met, including durable storage, real authentication, tenant isolation tests, secret management, webhook verification, idempotency, rate limiting, observability, backup/restore, disaster recovery and security review.
