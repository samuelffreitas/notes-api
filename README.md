# notes-api

A multi-team notes management REST API where users manage personal notes within organizational teams, while an automated service (notes-exporter) performs read-only global exports. Built as an OAuth 2.0 Resource Server in Spring Boot enforcing three-layer authorization across both human (PKCE) and machine (client_credentials) identities via Keycloak JWTs.

> **Core premise:** A valid token proves identity, not access. Design rationale and architecture decisions in [DESIGN.md](./DESIGN.md).

---

## 1. Security Architecture

```mermaid
sequenceDiagram
    autonumber
    actor User as Client (PKCE)
    participant KC as Keycloak (:8080)
    participant API as notes-api (:8090)
    participant DB as PostgreSQL (:5433)

    Note over KC: Provisioned via Terraform
    User->>KC: Authorization Code + PKCE
    KC-->>User: Access Token (JWT)
    User->>API: Request + Bearer JWT
    API->>API: 1. Verify JWT (cached JWKS)
    API->>API: 2. Check RBAC roles
    API->>DB: 3. Query scoped by sub + team_id
    DB-->>API: Authorized data
    API-->>User: 200 / 403 / 404
```


* **Layer 1 (Authentication):** Stateless JWT signature and claims validation (iss, exp, nbf, aud, azp) using cached JWKS keys.

* **Layer 2 (RBAC):** Maps Keycloak roles to Spring Security authorities at the endpoint level.

* **Layer 3 (Context/Ownership):** Checks JWT sub and teams claims against database records. Machine tokens carry neither claim, because their context is the azp pair.

### Machine Identity (`client_credentials`)

```mermaid
sequenceDiagram
    autonumber
    participant SVC as notes-exporter (no user)
    participant KC as Keycloak (:8080)
    participant API as notes-api (:8090)

    SVC->>KC: client_credentials (client_id + secret)
    KC-->>SVC: Access Token (5 min, no refresh)
    SVC->>API: GET /notes + Bearer JWT
    API->>API: role app-notes-exporter AND azp = notes-exporter
    API-->>SVC: 200 (all notes, read-only) / 403 (everything else)
```

---

## 2. Security Controls (OWASP API Top 10 Mapping)

| Threat | Control | Implementation |
| :--- | :--- | :--- |
| **API1: BOLA / IDOR** | Context-scoped queries | sub and team_id validated before returning data. |
| **API5: Broken Function Auth** | Hierarchical RBAC | Composite roles enforced via Spring Security method rules. |
| **Resource Enumeration** | Defensive HTTP codes | Returns `404 Not Found` for out-of-context IDs and `403` only when visibility is allowed. |
| **Token Forgery / Replay** | Strict JWT validation | PKCE for users and `client_credentials` for services |
| **API2: Broken Authentication** | Client auth + short TTL | Secret-authenticated token request and realm-level brute-force detection. |
| **Privilege Reuse Across Identities** | Role **and** azp | app-notes-exporter alone returns no data |

---

## 3. RBAC Permission Matrix

| Role | Inherits | Permissions |
| :--- | :--- | :--- |
| `app-user` | — | CRUD on own notes within current team context. |
| `app-team-lead` | `app-user` | Read all notes within their assigned team. |
| `app-admin` | `app-team-lead` | Read and delete any note globally |
| `app-notes-exporter` | — *(non-composite by design)* | Read the full listing. No writes, no single-record access. |


*Design note: Team context overrides ownership. Moving from team-a to team-b immediately revokes access to team-a notes.*

---

## 4. Quick Start

**Stack:** Java 21 · Spring Boot 4 · Spring Security 7 · Keycloak 26 · PostgreSQL 17 · Terraform · Docker

1. **Start infrastructure** (copy `.env.example` to `.env` first):
   ```bash
   docker compose up -d
   ```
2. **Provision Keycloak realm** (copy `terraform.tfvars.example` to `terraform.tfvars` first):
   ```bash
   terraform init && terraform apply
   ```
   Creates the realm, roles, test users and all four clients.
3. **Run API:**
   ```bash
   cd notes-api && ./mvnw spring-boot:run
   ```

### Test Accounts (Auth Code + PKCE via `notes-web`)

| User | Team | Role |
| :--- | :--- | :--- |
| `maria.santos` | `team-a` | `app-user` |
| `joao.silva` | `team-a` | `app-team-lead` |
| `pedro.gomes` | `team-b` | `app-team-lead` |
| `ana.pinto` | `team-b` | `app-admin` |

### Service Client (no user present)

```bash
curl -s -d grant_type=client_credentials \
  -d client_id=notes-exporter \
  -d client_secret=$(terraform output -raw notes_exporter_secret) \
  http://localhost:8080/realms/notes-app/protocol/openid-connect/token
```

---

## 5. Security Verification

Test scenarios documented in `/security-tests`:
* **IDOR Blocked:** team-b note requested by a team-a user $\rightarrow$ `404 Not Found`.
* **Anti-Enumeration:** Requesting a hidden note vs. a deleted note returns `404 Not Found`.
* **Least Privilege:** `PUT` by an app-admin on another user's note $\rightarrow$ `403 Forbidden`.
* **Claim Integrity:** `POST /notes` binds owner_id and team_id from the JWT, ignoring payload values.
* **Identity-Type Isolation:** notes-reporter, same role and a different azp $\rightarrow$ `200 []`.
* **Breadth Without Depth:** `GET /notes/{id}` as notes-exporter $\rightarrow$ `403 Forbidden`.
* **Read-Only Enforcement:** `POST`, `PUT` and `DELETE` as notes-exporter $\rightarrow$ `403 Forbidden`.

---

## 6. Trade-offs & Scope
* **Local Lab:** No TLS and no frontend UI, so tokens are retrieved manually.
* **In-Code Authorization:** Policy rules live in service methods, and would be better on a centralized engine.
* **No IdP Sync:** Deleting a user in Keycloak does not cascade to PostgreSQL records, for lack of a deprovisioning webhook.

---

*Built with Claude Code as coder. Engineering related work, such as security invariants, access rules, and architectural decisions in [DESIGN.md](./DESIGN.md) are human-authored.*
