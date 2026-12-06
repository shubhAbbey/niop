# ADR-008: Storage abstraction and no mandatory PostgreSQL in starter

**Status:** Accepted for starter baseline

## Context
The initial implementation must remain low-cost and must not require PostgreSQL. The platform nevertheless needs stateful workflows, approvals, registries and audit records for production use.

## Decision
Define storage ports and adapters independently of NIOP business logic. The starter uses in-memory adapters for local demonstration. No PostgreSQL dependency is introduced.

## Consequences
- Local development is simple and inexpensive.
- In-memory state is lost on restart and is not safe for multiple instances.
- Production release is blocked until durable storage and queue adapters are implemented and tested.
- PostgreSQL may be added later as one supported adapter, not as a hardwired dependency.
