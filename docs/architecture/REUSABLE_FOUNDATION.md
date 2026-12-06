# Reusable NAVOSYS foundation

Dependency direction:

```text
NAVOSYS products (NIOP, CRM, HR, Support, ...)
                 |
                 v
       Product-specific modules
                 |
                 v
   Product-agnostic shared packages
                 |
                 v
       Ports / provider interfaces
                 |
                 v
       Replaceable adapters
```

Forbidden dependency: `packages/* -> modules/*`, `packages/* -> apps/*`, or shared packages importing NIOP-specific tenant/business entities.

Each package exposes a narrow public API, owns its contracts and tests, and documents supported adapters. A package can be consumed in-process or wrapped behind a service API later.
