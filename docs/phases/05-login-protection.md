# Phase 05 · Lockout and login attempt history

[Password schema review](05-passwords.md) · [Keycloak compatibility](05-keycloak.md) · **Proposed for approval**

## Placement

| Phase | Responsibility |
|---|---|
| 05 · Password authentication | Introduce both Oracle tables, enforce temporary password lockout, record terminal outcomes and test concurrent decisions through the real authentication provider. Every caller of that provider gets the same protection. |
| 05A · Proposed migration phase | Carry forward source restrictions and temporary lockouts where trustworthy. Quarantine ambiguous restrictions. Import activity belongs in the migration reconciliation report. |
| 06 · Browser sessions | Rate-limit before expensive verification, supply trusted request context, display generic failures, and link session establishment or failure to the authentication attempt. Require these controls before opening login to traffic. |
| 06A · Enrollment | Track enrollment and recovery as separate kinds of security event. An expired Mofatesh handoff must never increment a password counter. |
| 07–08 · WebAuthn and Sokan hardware | Reuse the attempt history. Define method-specific abuse controls at each schema review. A canceled passkey prompt and an invalid password have different meanings. |
| Administration and operations | Add authorized unlock, history review, retention monitoring and security alerting. Basic retention and access controls are release prerequisites from the first deployment. |

Two workloads drive the split. An authentication decision needs one small row it can lock briefly. An investigation needs chronological records, including attempts where no account was found. Counting audit rows for each login would couple security decisions to purge schedules, make races harder to resolve and grow more expensive with traffic.

## Proposed Oracle model

```mermaid
erDiagram
    END_USER ||--o{ LOGIN_GUARD : "has per method"
    END_USER |o--o{ LOGIN_ATTEMPT : "identified when known"
    AUTHENTICATOR |o--o{ LOGIN_ATTEMPT : "used when known"
```

Use the DEZHBAN schema, UTC TIMESTAMP(6) WITH TIME ZONE and the [shared ordering conventions](../decisions/001-foundation.md). No common identity superclass is needed for a composite key.

### LOGIN_GUARD · mutable

| Column in order | Type | Rule |
|---|---|---|
| USER_ID | NUMBER(19,0) | Required FK to END_USER, first part of primary key |
| METHOD | VARCHAR2(30 CHAR) | Required second key component, PASSWORD only in Phase 05 |
| CREATED_AT, MODIFIED_AT | UTC instants | Creation required, modification nullable |
| VERSION | NUMBER(19,0) | Required, initially zero, bounded to nonnegative Java long values |
| FAILED_COUNT | NUMBER(9,0) | Required, nonnegative, initially zero |
| WINDOW_STARTED_AT | UTC instant | Present exactly when the count is positive |
| LOCKED_UNTIL | UTC instant | Nullable, requires an open window and a later time than its start |

The primary key covers owner lookups. State follows the account and method across password replacement. It cannot be bypassed by changing the username or obtaining a new authenticator ID. Create the guard atomically with the first password registration, including imports. A missing guard for an existing password is an integrity error. Never silently start with zero on that login. Runtime grants cover read, insert and update of mutable fields only.

**Starting policy for review.** Five wrong passwords in a fixed 15-minute window trigger a 15-minute password lock from the fifth failure. The first failure opens the window. At its exact end, a new failure starts a fresh window. An active lock takes precedence over window expiry. Blocked attempts are logged without extending the lock. At or after unlock, clear the old window before counting again. A successful password login resets the counter. A passkey login neither tests nor clears the password lock. A verified recovery or authorized unlock may reset it with an explicit audit record.

Only genuine wrong-password results for an eligible local password increment the counter. Unknown users, unavailable verification services, malformed stored verifiers and administrative suspension never count as wrong passwords. A temporary lock leaves END_USER.ENABLED, NOT_BEFORE, existing sessions and registration status unchanged. Administrative suspension still overrides every method. Separate source and identifier throttles plus a bounded verification queue limit abuse across accounts and in-flight work across nodes. An account threshold alone cannot stop spraying and can be abused to deny service.

### LOGIN_ATTEMPT · append-only

| Column in order | Type | Rule |
|---|---|---|
| ID | VARCHAR2(36 CHAR) | Server-generated attempt UUID, primary key and deduplication key |
| CREATED_AT | UTC instant | Required terminal decision time |
| STARTED_AT | UTC instant | Required start of this submitted proof |
| USER_ID | NUMBER(19,0) | Nullable account FK |
| AUTHENTICATOR_ID | NUMBER(19,0) | Nullable registration FK, requires USER_ID |
| METHOD | VARCHAR2(30 CHAR) | Required attempted method, PASSWORD initially |
| OUTCOME | VARCHAR2(20 CHAR) | Required constrained SUCCESS, FAILURE, BLOCKED or ERROR |
| REASON_CODE | VARCHAR2(48 CHAR) | Required bounded internal code consistent with outcome |
| CORRELATION_ID | VARCHAR2(36 CHAR) | Server-generated login flow UUID, distinct from Mofatesh identification |
| SOURCE_TAG | RAW(32) | Optional keyed, rotating source pseudonym derived only from trusted ingress information |

Derive ownership from the selected registration, never from caller-supplied IDs. Validate association in the service. Index (USER_ID, CREATED_AT), (AUTHENTICATOR_ID) for its FK and (CREATED_AT) for bounded purges. Add other indexes only for observed queries. Start unpartitioned. Revisit time range partitions with measured volume, licensed Oracle capabilities and a plan to preserve attempt ID uniqueness.

Record one outcome per admitted authentication submission, including unknown usernames, blocked attempts and internal errors. Session creation and OAuth grants are separate outcomes, linked later by a server-generated correlation ID. Do not double count Spring events, internal provider retries or browser redirects. Requests rejected before admission belong to ingress security logs. Keep unknown account keys null. Exclude raw usernames and national IDs, password material, request bodies, session IDs, tokens, arbitrary exception messages and untrusted forwarding headers. Return generic client errors and use bounded dummy verification and timing tests to reduce account disclosure.

Grant the runtime INSERT only on history. Use a restricted audit reader and separate purge authority. Propose a **90-day** initial online retention window subject to privacy and legal approval, with bounded cleanup and legal holds. Pseudonyms are still sensitive. For tamper evidence export to a separately controlled audit sink. Database append-only grants alone cannot constrain the schema owner.

## Transaction and race review

1. Assign a stable attempt ID at admission. Apply shared throttles, read the guard and eligible credential snapshot, and reject an existing lock before real password work. Keep slow password verification outside database locks.
2. In a short transaction recheck current account, guard, registration and credential in that lock order where applicable. Recheck the lock even after a valid match. Requests already verifying when the threshold was reached cannot bypass the new lock. Serialize finalization using the guard row. Avoid holding a pessimistic lock across a password hash.
3. Apply the counter change, any successful verifier replacement and one final audit insert atomically. For a wrong password commit a domain outcome **before** translating it into a Spring authentication exception. Otherwise a rollback can erase the failure. This transaction must own its commit independently of any caller that might roll back. Avoid an outer write transaction around the provider.
4. If the transaction fails, grant no authentication. After rollback record an ERROR in a separate short transaction when possible. On ambiguous commit, reconcile the unique attempt ID through a restricted reader before retrying. Never overwrite a recorded result or increment twice. If Oracle is unavailable, emit a sanitized operational event with the same ID to an independent durable sink and alert. A single unavailable database cannot guarantee exhaustive audit coverage.

Review cases include two failures at count four, a match racing the fifth failure, a boundary-time retry, a disabled account, a successful passkey during a password lock, an unknown account, a transaction rollback and a repeated attempt ID. Under concurrent submissions the first committed decision defines the ordering. Pre-admission throttles must separately limit how many guesses can be in progress.
