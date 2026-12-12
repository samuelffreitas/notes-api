# Security & Architecture Design

This document ditates the security invariants, policy evaluation flow, and architectural trade-offs behind `notes-api` (see [README.md](./README.md) for setup and usage).

---

## 1. System Invariants & Trust Boundaries

1. **Identity lives exclusively in the IdP:** Human users are identified by the JWT sub claim, whereas machine clients are audited by azp.

2. **Payloads are untrusted for identity and scope:** owner_id and team_id are derived strictly from verified JWT claims rather than request bodies.

3. **A user belongs to exactly one team:** The teams claim is single-valued and team_id is a scalar column.

4. **Stateless verification:** Trust is anchored to cryptographic signature verification against cached JWKS public keys.

---

## 2. Policy Evaluation Pipeline

```text
Request + Bearer JWT
  │
  ├─► [1. Authentication] Valid signature (JWKS) + claims (iss, exp, nbf, aud) + azp in allowlist?
  │     └─ NO ──► 401 Unauthorized
  │
  ├─► [2. Endpoint RBAC] Does token hold required app-* role for HTTP method/route?
  │     └─ NO ──► 403 Forbidden (single-record routes require app-user, held by no machine client)
  │
  ├─► [3. Identity Type] Is this a machine client (role app-notes-exporter AND azp = notes-exporter)?
  │     ├─ YES ──► Return unscoped global read (breadth without depth: the listing only)
  │     └─ NO ──► Continue to record-level evaluation
  │
  └─► [4. Record-Level Authorization] Does note match (team_id == token.teams) AND role/ownership rules?
        ├─ Out of team/visibility scope ──► 404 Not Found
        ├─ Visible, but action forbidden (e.g., admin PUT) ──► 403 Forbidden
        └─ Authorized ──► 200 OK
```

---

## 3. Architecture Decision Records (ADRs)

### ADR-01: Team Context Overrides Ownership (*Need-to-Know*)
* **Decision:** Note access is dynamically computed from the user's current teams claim.

* **Rejected Alternative:** Granting permanent access rights to owner_id.

* **Rationale:** Dynamic claim evaluation revokes stale access automatically upon IdP group changes without requiring database updates.

### ADR-02: Dual-Claim Binding (`Role` + `azp`) for Machine Identities
* **Decision:** Global read access requires passing an authentication-time azp allowlist and an authorization-time pairing of the non-composite app-notes-exporter role with azp = notes-exporter.

* **Rejected Alternative:** Relying solely on RBAC role assignment (`hasRole('app-notes-exporter')`).

* **Rationale:** Requiring the azp claim forces misconfigured clients holding the same role to fall through to the user-scoped query and return an empty set (`200 []`).

### ADR-03: Defensive HTTP Status Codes (`404` vs. `403`)
* **Decision:** Out-of-scope records return `404 Not Found`, reserving `403 Forbidden` strictly for prohibited operations on already visible resources.

* **Rejected Alternative:** Returning `403 Forbidden` for all authorization failures.

* **Rationale:** Returning `404` eliminates enumeration oracles by making unauthorized records indistinguishable from non-existent ones.

### ADR-04: Service-Layer Data Filtering Over Annotation-Only RBAC
* **Decision:** `@PreAuthorize` restricts endpoint operations while database queries and service methods enforce record ownership and team scope.

* **Rejected Alternative:** Relying solely on Spring Security route and method annotations.

* **Rationale:** Record-level authorization must be coupled to the query layer because pure RBAC cannot evaluate dynamic data ownership to prevent IDOR.

---

## 4. Known Failure Modes & Attack Surface

* **JWKS Key Rotation Window:** Cached JWKS keys leave a brief window where revoked signing keys remain trusted until the cache refreshes.

* **Orphaned Records on Deprovisioning:** Deleting a user in Keycloak leaves their notes in PostgreSQL under the team's app-team-lead and app-admin visibility due to the lack of cross-system foreign keys.

* **Transport Layer Exposure:** Local execution runs over plain HTTP, leaving bearer tokens vulnerable to interception outside `localhost`.

---

## 5. Production Evolution Path

1. **Externalize Policy Engine:** Extract authorization rules from private service methods into a centralized engine to prevent rule duplication across entities.

2. **Token Hardening:** Enforce TLS, adopt sender-constrained tokens (DPoP or mTLS), and configure short-lived JWKS cache TTLs.
