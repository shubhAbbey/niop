# `@niop/authorization`

Product-agnostic authorization and policy port contracts plus a deny-by-default in-memory reference primitive (`DenyByDefaultAuthorization`).

## Security Assumptions
- Always defaults to deny on missing grants, blank permissions, empty actor/tenant context, or cross-tenant resource scope mismatch.
- Authentication, tenant membership, tenant entitlement, RBAC permission, contextual policy, and human approval remain separate decisions.
