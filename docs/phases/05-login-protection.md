# Phase 05 · Lockout and login attempt history

[Password schema review](05-passwords.md) · [Keycloak compatibility](05-keycloak.md) · [Phase 05 walkthrough](05-walkthrough.md)

## Placement

| Phase | Responsibility |
|---|---|
| 05 · Password authentication | Introduce both Oracle tables, enforce temporary password lockout, record terminal outcomes and test concurrent decisions through the real authentication provider. Every caller of that provider gets the same protection. |
| 05A · Proposed migration phase | Carry forward source restrictions and temporary lockouts where trustworthy. Quarantine ambiguous restrictions. Import activity belongs in the migration reconciliation report. |
| 06 · Browser sessions | Rate-limit before expensive verification, supply trusted request context, display generic failures, and link session establishment or failure to the authentication attempt. Require these controls before opening login to traffic. |
| 06A · Enrollment | Track enrollment and recovery as separate kinds of security event. An expired Mofatesh handoff must never increment a password counter. |
| 07–08 · WebAuthn and Sokan hardware | Reuse the attempt history. Define method-specific abuse controls at each schema review. A canceled passkey prompt and an invalid password have different meanings. |
| 10 · Client registration | Align the registered public client identifier with the audit column size. Keep client identifiers stable and reserve retired identifiers against reuse. |
| 11 · Authorization Server | Populate OAUTH_CLIENT_ID from the validated authorization request for each associated login submission. Keep direct sign-ins unattributed. |
| Administration and operations | Add authorized unlock, history review, retention monitoring and security alerting. Basic retention and access controls are release prerequisites from the first deployment. |

Two workloads drive the split. An authentication decision needs one small row it can lock briefly. An investigation needs chronological records, including attempts where no account was found. Counting audit rows for each login would couple security decisions to purge schedules, make races harder to resolve and grow more expensive with traffic.

## Oracle model

```mermaid
erDiagram
    END_USER ||--o{ LOGIN_GUARD : "has per method"
    END_USER |o--o{ LOGIN_ATTEMPT : "identified when known"
    AUTHENTICATOR |o--o{ LOGIN_ATTEMPT : "used when known"
    LOGIN_ATTEMPT {
        VARCHAR2 ID PK
        NUMBER USER_ID FK
        NUMBER AUTHENTICATOR_ID FK
        VARCHAR2 OAUTH_CLIENT_ID "optional public client ID snapshot"
        VARCHAR2 CORRELATION_ID
        VARCHAR2 OUTCOME
    }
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

The primary key covers owner lookups. All clients share the same account and method counter. Changing client IDs cannot reset the counter or create another allowance. State follows the account and method across password replacement. It cannot be bypassed by changing the username or obtaining a new authenticator ID. Create the guard atomically with the first password registration, including imports. A missing guard for an existing password is an integrity error. Never silently start with zero on that login. Runtime grants cover read, insert and update of mutable fields only.

**Accepted password lockout policy.** Five wrong passwords in a fixed 15-minute window trigger a 15-minute password lock from the fifth failure. The first failure opens the window. At its exact end, a new failure starts a fresh window. An active lock takes precedence over window expiry. Blocked attempts are logged without extending the lock. At or after unlock, clear the old window before counting again. A successful password login resets the counter. A passkey login neither tests nor clears the password lock. A verified recovery or authorized unlock may reset it with an explicit audit record.

Only genuine wrong-password results for an eligible local password increment the counter. Unknown users, unavailable verification services, malformed stored verifiers and administrative suspension never count as wrong passwords. A temporary lock leaves END_USER.ENABLED, NOT_BEFORE, existing sessions and registration status unchanged. Administrative suspension still overrides every method. Separate source and identifier throttles plus a bounded verification queue limit abuse across accounts and in-flight work across nodes. An account threshold alone cannot stop spraying and can be abused to deny service.

### LOGIN_ATTEMPT · append-only

| Column in order | Type | Rule |
|---|---|---|
| ID | VARCHAR2(36 CHAR) | Server-generated attempt UUID, primary key and deduplication key |
| CREATED_AT | UTC instant | Required terminal decision time |
| STARTED_AT | UTC instant | Required start of this submitted proof |
| USER_ID | NUMBER(19,0) | Nullable account FK |
| AUTHENTICATOR_ID | NUMBER(19,0) | Nullable registration FK, requires USER_ID |
| OAUTH_CLIENT_ID | VARCHAR2(100 CHAR) | Nullable immutable snapshot of the registered public client_id for a validated OAuth login flow. Preserve exact case and reject blank values. |
| METHOD | VARCHAR2(30 CHAR) | Required attempted method, PASSWORD initially |
| OUTCOME | VARCHAR2(20 CHAR) | Required constrained SUCCESS, FAILURE, BLOCKED or ERROR |
| REASON_CODE | VARCHAR2(48 CHAR) | Required bounded internal code consistent with outcome |
| CORRELATION_ID | VARCHAR2(36 CHAR) | Server-generated login flow UUID, distinct from Mofatesh identification |
| SOURCE_TAG | RAW(32) | Optional keyed, rotating source pseudonym derived only from trusted ingress information |

Derive ownership from the selected registration, never from caller-supplied IDs. Validate association in the service. Index (USER_ID, CREATED_AT), (AUTHENTICATOR_ID) for its FK and (CREATED_AT) for bounded purges. Consider (OAUTH_CLIENT_ID, CREATED_AT) when client-specific investigations justify the added insert cost. Start unpartitioned. Revisit time range partitions with measured volume, licensed Oracle capabilities and a plan to preserve attempt ID uniqueness.

Record one outcome per admitted authentication submission, including unknown usernames, blocked attempts and internal errors. Session creation and OAuth grants are separate outcomes, linked later by a server-generated correlation ID. Do not double count Spring events, internal provider retries or browser redirects. Requests rejected before admission belong to ingress security logs. Keep unknown account keys null. Exclude raw usernames and national IDs, password material, request bodies, session IDs, tokens, arbitrary exception messages and untrusted forwarding headers. Return generic client errors and use bounded dummy verification and timing tests to reduce account disclosure.

The runtime has INSERT only on history. Use a restricted audit reader and separate purge authority. Plan for a **90-day** initial online retention window subject to privacy and legal approval, with bounded cleanup and legal holds. Pseudonyms are still sensitive. For tamper evidence export to a separately controlled audit sink. Database append-only grants alone cannot constrain the schema owner.

## Which client initiated this login?

OAUTH_CLIENT_ID records the registered client named by a validated authorization request. Use the public client_id, distinct from the internal registration primary key, display name and CORRELATION_ID. A public client ID can be supplied by anyone. The audit record identifies the authorization context. It cannot prove that a genuine mobile app initiated the request, that the client authenticated at the token endpoint or that a token was issued. Never grant access on the strength of the audit value.

Store the string directly without a foreign key or a JPA relationship. This preserves the value after a registration is retired, keeps the authentication module independent of client persistence and permits Phase 05 deployment before the client tables exist. Use the proposed client registration limit of 100 characters. Review both lengths together in Phase 10. Never truncate or lowercase this value.

### From authorization request to password submission

1. In Phase 05 the audit writer accepts an optional client ID from trusted server context. Phase 06 carries an opaque login flow reference through the browser. Direct logins and all current non-OAuth tests use null. No arbitrary HTTP parameter, hidden client field, Referer, OAuth state or unvalidated saved URL supplies this value.
2. In Phase 11 Spring Security 7.2.0 [installs a pre-validation filter](https://github.com/spring-projects/spring-security/blob/7.2.0/config/src/main/java/org/springframework/security/config/annotation/web/configurers/oauth2/server/authorization/OAuth2AuthorizationEndpointConfigurer.java#L316). For ordinary authorization code requests it [resolves the registered client](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/web/OAuth2AuthorizationEndpointFilter.java#L490), validates grant type, redirect URI, scopes and PKCE requirements, then [sets a request attribute and removes it when the chain returns](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/web/OAuth2AuthorizationEndpointFilter.java#L517). A login redirect starts a new HTTP request. Dezhban must retain the validated client ID before the first request ends. Requests using [request_uri](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/web/OAuth2AuthorizationEndpointFilter.java#L483) take a different path. Attribute those only after the corresponding server-side request has been resolved and validated.
3. When login is required, bind the canonical client ID and a server-generated correlation ID to the pending authorization request in short-lived server-side state. Key each flow independently by an unpredictable reference bound to the browser session. Use a matching saved destination per flow. A single session-wide last client or last request can mix two tabs. Preserve the binding across legitimate session ID rotation.
4. Resolve that binding on every admitted submission. Give each submission its own attempt ID. Preserve the client ID and correlation ID across retries. Clear the binding on completion, cancellation or expiry. Reject invalid or cross-session flow references and require a fresh authorization request. Never silently downgrade a broken OAuth flow to a standalone login. Recheck client eligibility before continuing authorization.

| Scenario | LOGIN_ATTEMPT result |
|---|---|
| Valid flow for mobile-app, username unknown | OAUTH_CLIENT_ID is mobile-app, USER_ID remains null, outcome FAILURE. |
| Wrong password, blocked attempt, internal error or success in the same flow | Each admitted submission carries the same client snapshot and flow correlation, with a distinct attempt ID. |
| Direct browser login with a fabricated client_id | The fabricated value has no effect. The client column remains null. |
| Two tabs start flows for different clients | Each attempt uses its own binding even when submitted in reverse order. |
| Invalid client or rejected redirect before login | Record a protocol rejection separately. There was no credential submission. |
| Existing session satisfies authorization without another proof | Record authorization or session reuse separately. Do not invent a successful login. |

Review the last two cases alongside [the Phase 03 request cache exercise](../security/04-decisions.md). A saved destination helps resume navigation. Server-side validation establishes attribution.

## Transaction and race review

1. Assign a stable attempt ID at admission. Apply shared throttles, read the guard and eligible credential snapshot, and reject an existing lock before real password work. Keep slow password verification outside database locks.
2. In a short transaction recheck current account, guard, registration and credential in that lock order where applicable. Recheck the lock even after a valid match. Requests already verifying when the threshold was reached cannot bypass the new lock. Serialize finalization using the guard row. Avoid holding a pessimistic lock across a password hash.
3. Apply the counter change, any successful verifier replacement and one final audit insert atomically. For a wrong password commit a domain outcome **before** translating it into a Spring authentication exception. Otherwise a rollback can erase the failure. This transaction must own its commit independently of any caller that might roll back. Avoid an outer write transaction around the provider.
4. If the transaction fails, grant no authentication. After rollback record an ERROR in a separate short transaction when possible. On ambiguous commit, reconcile the unique attempt ID through a restricted reader before retrying. Never overwrite a recorded result or increment twice. If Oracle is unavailable, emit a sanitized operational event with the same ID to an independent durable sink and alert. A single unavailable database cannot guarantee exhaustive audit coverage.

Review cases include two failures at count four, a match racing the fifth failure, a boundary-time retry, a disabled account, a successful passkey during a password lock, an unknown account, a transaction rollback and a repeated attempt ID. Under concurrent submissions the first committed decision defines the ordering. Pre-admission throttles must separately limit how many guesses can be in progress.
