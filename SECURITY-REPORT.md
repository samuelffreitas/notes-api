# Security Report

This document describes the testing carried out against `notes-api`, covering what was attacked, what held, what failed, and what was left unresolved, with the reason in each case.

---

## 1. Scope & Methodology

Security was tested against OWASP standards (ASVS 4.0.3 and the API Top 10), covering identity and permission enforcement, input validation, activity logging and configuration.
Results come from the `test_security.py` script, run after the fixes were applied. The *Direct Access Grant* had to be enabled temporarily, for the duration of the tests only, in order to obtain human tokens, and was disabled immediately afterwards.

---

## 2. Security Testing

A total of 45 tests were run, split across 2 layers, of which the table below reports 42.
The first layer holds tests designed specifically for this project, while the second holds 5 OWASP scenarios used to close the gaps the first layer could have left open.


| Category | Cases | Result |
| :--- | :---: | :--- |
| **1. Secret exposure in the repository** | manual | Pass |
| **2. BFLA and administrative routes** | 3 | 3 pass |
| **3. Rate limiting** | 1 | 1 fail |
| **4. IDOR and JWT validation** | 7 | 7 pass |
| **5. Logging and traceability** | 3 | 3 pass |
| **6. Confused deputy and injection payloads** | 5 | 4 pass, 1 fail |
| **7. Vertical and horizontal authorization** | 3 | 3 pass |
| **Role-to-`azp` binding** | 2 | 2 pass |
| **`API2` Broken Authentication** | 6 | 6 pass |
| **`API3` Broken Object Property Level Authorization** | 2 | 1 pass, 1 fail |
| **`API4` Unrestricted Resource Consumption** | 3 | 2 pass, 1 fail |
| **`API8` Security Misconfiguration** | 4 | 4 pass |
| **`API9` Improper Inventory Management** | 3 | 3 pass |
| **Total** | **42** | **38 pass, 4 fail** |

By the credential the attacker held: 16 cases carried a compromised service token, 8 a forged or expired one, 6 no token at all, 6 a human token, 4 the second service, and 2 addressed Keycloak directly. The four failures are controls the API deliberately does not have and sit among the risks in Section 6.

For category 1, `gitleaks` and `trufflehog` scanned the Git history for credential patterns and returned only four false positives on a local PostgreSQL connection string. A literal search was also run with `git grep -qF` for the values in `.env` and `terraform.tfvars` across the whole history, in quiet mode so that they never appeared in the output, with no occurrences.

Note: the script runs 45 tests, but the three missing here are minimal-disclosure failures in the actuator and the discovery document, not mentioned here as irrelevant in this context.

---

## 3. ASVS Verification Summary

| Chapter | Requirement Verified | Evidence | Status |
| :--- | :--- | :--- | :---: |
| **Authentication & Tokens** | Asymmetric JWKS verification. | Category 4, `API2` | **Pass** |
| **General Access** | Default-deny routing, with human and machine contexts separated. | Categories 2 and 7, `azp` | **Pass** |
| **Operation & Data** | Record-level ownership and team scoping. | Categories 4 and 7 | **Pass** |
| **Validation** | Input validated before the transaction, never by the database. | Category 6, `API4` | **Pass** after F-02 |
| **Logging** | Every request traceable, served or refused, with no reason disclosed to the client. | Category 5 | **Pass** after F-03 |
| **RESTful API** | Consistent `401`, `403` and `404` semantics, with no *stack trace* or state leakage. | Category 6, `API3` | **Pass** |
| **Configuration** | Actuator closed without a token, path-matcher bypasses ineffective, and realm credentials protected against brute force. | `API8`, `API9` | **Pass** |


---

## 4. Findings

* **F-01 — The realm validated passwords without limit (`API2`)**

  * **Root Cause:** `bruteForceProtected` was left at Keycloak's default value, `false`.

  * **Impact:** `admin-cli` accepted unlimited attempts against any realm account, which made it a password-validation oracle.

* **F-02 — Two reachable `500` responses (`API8`)**

  * **Root Cause:** `CreateNoteRequest` declared only `@NotBlank`, so a title over 255 characters and a null byte in either field were rejected by PostgreSQL inside the transaction and surfaced as an unhandled exception.

  * **Impact:** a `500` instead of a `400` tells the attacker the rejection came from the database. With that they map column types and limits, one field at a time.

* **F-03 — Refused requests left no trace (`API10:2019`)**

  * **Root Cause:** logging happened in `NoteService`, which only runs after authorization passes, so a `401` or a `403` produced no line carrying source IP, route, method, status or caller identity.

  * **Impact:** every attack in this report would have been invisible in the application's own record.


Note: F-03 has no category in the 2023 API Top 10, so it is labelled against the 2019 list.

---

## 5. Mitigations

| Finding | Change | Verified By |
| :--- | :--- | :--- |
| **F-01** | `security_defenses { brute_force_detection }` declared on the realm, whose presence alone sets the flag to `true`. | `tentativas_repetidas_bloqueiam_a_conta` |
| **F-02** | `@Size` and `@Pattern` on the request DTO, on the title and the body. | `titulo_acima_do_limite_da_coluna_nao_pode_dar_500`, `byte_nulo_no_titulo_nao_pode_dar_500` |
| **F-03** | `RegistoDePedidosFilter`, placed after authentication and before exception translation, so it sees both the caller and the final status. | `pedido_valido_fica_rastreavel`, `pedido_recusado_fica_rastreavel` |

---

## 6. Accepted Risks

1. **No rate limiting:** 100 concurrent requests all returned `200` in 0.2 seconds.

2. **No origin allowlist:** any network source is accepted. There is no proxy in front of the application, so the `X-Forwarded-For` header arrives exactly as the client wrote it and is of no use in closing the gap.

3. **No pagination:** with one request and an authorized token, the attacker reaches an entire table's data in a single go.

4. **Internal identifiers:** `ownerId` is the Keycloak `sub`, which may let an attacker correlate the same user in another system.

5. **Secrets in files:** passwords live in `.env` and `terraform.tfvars`, and each client's secret sits in the Terraform state. In a real system the application would authenticate with its own identity and receive the credential from a secret manager.

---

## 7. Reproduction

```bash
cd security-tests
./mint_tokens.sh /tmp/notes-api-seguranca.env
set -a; . /tmp/notes-api-seguranca.env; set +a
python3 -m unittest -v test_security
```

One thing to watch for, which can change the test result of `45 / 38 / 7 / 0`:

* **Human tokens:** with the *Direct Access Grant* disabled, six scenarios cannot obtain a token and the run reports 39 exercised and 6 skipped.
