# Phase 06 · Browser sessions and database review

**Awaiting design approval.** This is a proposal. The [current production chain](../../dezhban-server/src/main/java/com/khesam/server/config/SecurityConfiguration.java) still denies HTTP access. The [session lesson](../security/06-browser-sessions.md) walks through the proposed implementation using the framework sources and existing tests.

## 1. Decision to review

You chose **one Dezhban instance initially, with sessions lost on restart**. Use embedded Tomcat's in-memory HttpSession manager with a measured capacity limit, cookie-only tracking and Spring Security's servlet context repositories. Disable restart persistence explicitly. A fresh process has no knowledge of yesterday's browser cookies. Users sign in again, and unfinished login forms must start a fresh flow.

**Capacity review for 3 million-plus mobile accounts.** The estimate of more than 5,000 concurrent users does not tell us how many browser sessions remain resident. A mobile app making ordinary API requests with a locally validated JWT does not refresh Dezhban's browser session. The [capacity assessment and conditional Redis design](06-session-capacity.md) distinguishes those workloads, accounts for public-client reauthorization, and specifies how to size the instance. Keep local sessions for the initial build. Require a measured session budget and a successful load rehearsal before production. If the live set exceeds the budget or GC misses latency targets because of session retention, compare Redis under the same workload before release.

I recommend **zero live-session tables and one new audit table**, DEZHBAN.LOGIN_SESSION_RESULT. No Spring Session dependency, Redis service, sticky routing, new sequence or changes to existing business columns. Losing active sessions on redeployment is an accepted availability trade-off. Losing the history of what happened during login would violate a different requirement.

| Question | Authority | Lifetime |
|---|---|---|
| Did the submitted password match, and was the account eligible? | Existing LOGIN_ATTEMPT, written by [PasswordLogin](../../dezhban-authentication/src/main/java/com/khesam/authentication/application/PasswordLogin.java) | Durable, under the audit retention policy |
| Did the browser flow save authenticated state after that success? | Proposed LOGIN_SESSION_RESULT, linked to the exact successful attempt | Durable, aligned with its parent |
| Is the browser still signed in now? | A valid local session, current security context and fresh eligibility checks | Ends on logout, expiry, invalidation or process loss |
| Is an OAuth grant or token still usable? | Future authorization and token services | Independent of the browser session |

A concrete failure explains the extra table. Oracle commits a successful password verification and a silent Argon2id upgrade. The browser's session expires while the application is completing sign-in. The password decision remains true. Without a separate result, an investigator cannot distinguish that failure from a saved sign-in. Rewriting the attempt would also contradict its INSERT-only audit model.

## 2. Oracle 19c model

```mermaid
erDiagram
    END_USER o|--o{ LOGIN_ATTEMPT : "recognized account"
    AUTHENTICATOR o|--o{ LOGIN_ATTEMPT : "identified method registration"
    LOGIN_ATTEMPT ||--o| LOGIN_SESSION_RESULT : "browser completion"
    LOGIN_ATTEMPT {
        varchar2 ID PK
        varchar2 CORRELATION_ID
        varchar2 OAUTH_CLIENT_ID
        varchar2 OUTCOME
    }
    LOGIN_SESSION_RESULT {
        varchar2 ATTEMPT_ID PK,FK
        timestamp CREATED_AT
        varchar2 OUTCOME
        varchar2 REASON_CODE
    }
```

Only LOGIN_SESSION_RESULT is new. The diagram shows the relevant existing columns. There is deliberately no relationship from the audit row to a live HttpSession.

| Column in Oracle order | Type | Constraints and meaning |
|---|---|---|
| ATTEMPT_ID | VARCHAR2(36 CHAR) | Mandatory shared primary key and FK to LOGIN_ATTEMPT.ID. The server-generated UUID of the password decision. |
| CREATED_AT | TIMESTAMP(6) WITH TIME ZONE | Mandatory time of the browser decision, from the UTC application clock at microsecond precision. |
| OUTCOME | VARCHAR2(12 CHAR) | Mandatory. SAVED or FAILED. |
| REASON_CODE | VARCHAR2(32 CHAR) | Mandatory bounded code. Enforce the combinations below in one check. |

| Outcome | Permitted reason | Exact meaning |
|---|---|---|
| SAVED | CONTEXT_SAVED | ID rotation was confirmed and the expected authenticated context was stored in the valid local session. |
| FAILED | FLOW_INVALIDATED | The claimed flow or its browser binding was lost after the successful proof. |
| FAILED | SESSION_STRATEGY_FAILED | The required session transition, including fixation protection, did not complete. |
| FAILED | CONTEXT_SAVE_FAILED | The repository failed to save the expected context or read-back did not confirm it. |
| FAILED | EVIDENCE_REJECTED | Account, method, cutoff or session eligibility changed before completion. |

**SAVED is a server-side observation.** It does not assert that the browser received the cookie, followed the redirect, or kept a valid session. A later network failure, logout or restart leaves the row intact. Never use a history row to reauthenticate a browser.

### Keys, ownership and maintenance

- Use LOGIN_SESSION_RESULT_PK and LOGIN_SESSION_RESULT_ATT_FK on ATTEMPT_ID. The child primary key already indexes the FK and permits at most one terminal result per successful submission. Use LOGIN_SESSION_RESULT_STATE_CHK for outcome and reason. Add LOGIN_SESSION_RESULT_TIME_IX on CREATED_AT for bounded retention and time-window investigations. No cascading deletes, update timestamp, optimistic version or separate surrogate key.
- The FK confirms the parent exists. The application must enforce that it represents a successful browser proof by accepting only trusted evidence returned by the authentication pipeline. A simple FK cannot enforce the parent's outcome. A composite FK would require an additional parent unique index and repeated outcome column. I recommend keeping the existing hot audit table unchanged and testing the invariant explicitly. The restricted audit reader should report any violation.
- A flow can have many failed submissions and one winning proof. CORRELATION_ID therefore makes a poor result key. Use [PasswordPrincipal.attemptId](../../dezhban-authentication/src/main/java/com/khesam/authentication/api/PasswordPrincipal.java) for the join. Obtain the user, authenticator, method, flow correlation and validated OAuth client from the [parent](../../dezhban-authentication/src/main/resources/db/changelog/authentication/005-passwords/sql/06-attempt.sql). Direct browser login keeps OAUTH_CLIENT_ID null. No session ID, flow secret, CSRF token, address, username, national ID, error text or serialized Spring object belongs here.
- Keep the data in authentication's persistence package. Map an immutable entity with the scalar UUID key and common fields last. Use an insert operation for the assigned ID. The web module calls a narrow authentication API. It does not use a repository or a JPA relationship to inspect the parent.
- The DEZHBAN owner installs the table, constraints, index and DEZHBAN_APP INSERT-only grant in that order through a new XML include after 005a in the [master](../../dezhban-server/src/main/resources/db/changelog/db.changelog-master.xml). Separate Oracle SQL and rollback files follow approval. No importer grants. Rollback revokes the grant and removes dependent objects in reverse order only after evidence preservation has been addressed.
- Use the existing restricted audit reader and a separate purge authority. Follow the [Phase 05 retention proposal](05-login-protection.md), provisionally 90 days subject to approval. Purge children before parents in bounded batches, respecting legal holds and both timestamps. Avoid partitioning until volume, retention costs and Oracle licensing justify it.

### Why these boundaries?

| Alternative | Trade-off and decision |
|---|---|
| No schema change, rely on application logs | Lowest write cost, but missing or rotated logs weaken durable reconciliation. Suitable only if a separate durable audit sink already provides that guarantee. |
| Add browser status to LOGIN_ATTEMPT | Needs UPDATE on immutable credential history or delays its commit until after HTTP work. Reject. |
| Store every live session and attribute in Oracle | Adds writes, cleanup, serialization and sensitive data exposure. The selected deployment accepts loss of state on restart. Reassess before horizontal scaling. |
| Store live sessions in Redis | Reduces long-lived session objects in the JVM and supports shared sessions, at the cost of remote I/O, serialization and a new failure mode. [Reconsider on measured pressure or a shared-session requirement](06-session-capacity.md#4-redis-design-if-the-gate-is-crossed). |

## 3. What is atomic, and what cannot be atomic?

1. Requests rejected by ingress, CSRF or flow admission before password verification have no password attempt or session result. Record sanitized ingress security events and metrics separately.
2. The [Phase 05 decision service](../../dezhban-authentication/src/main/java/com/khesam/authentication/application/PasswordLogin.java) commits the guard, any verifier upgrade and LOGIN_ATTEMPT together. FAILURE, BLOCKED or ERROR ends that submission. No session result is expected. An accepted proof carries its attempt ID into the browser pipeline.
3. Before granting browser access, confirm that the original session and flow still belong to this request. Recheck the account and method. Rotate the ID and invalidate the pre-login CSRF token. Save the minimal authenticated context, then verify the session contains that context. Keep it unavailable to other requests until completion. See the [concurrency example](../security/06-browser-sessions.md#6-two-tabs-and-concurrent-requests).
4. Insert the terminal result in a short, independent Oracle transaction. Release the session for authenticated use only after SAVED commits. Then send the redirect. On a known session failure, discard partial state and record FAILED when possible. A password success never becomes a password failure because of this step.
5. On an uncertain audit commit, deny continuation, clear the holder and invalidate the affected session. Return a generic service error. Write a restricted emergency marker linked by attempt and correlation IDs, modeled on [AuditFallback](../../dezhban-authentication/src/main/java/com/khesam/authentication/application/AuditFallback.java). Never retry the password decision or guess a conflicting terminal outcome. Reconcile under audit-reader privileges.

**Oracle and Tomcat memory cannot commit together.** A crash after password success but before completion can leave a parent only. A crash after SAVED can lose the session. A successful attempt without a child means *unconfirmed or outside the browser flow*. Historical Phase 05 successes and direct provider calls also have no child. Restrict any missing-result alarm to known browser submissions using sanitized operational markers and an appropriate grace period. Do not count every missing child as a login failure.

## 4. In-memory policy proposed for approval

These are initial choices for the first mobile password flow. They are configurable security policy, separate from the [password lockout window](05-login-protection.md).

| Setting | Proposal | Rationale |
|---|---|---|
| Scope | One process, cookie-only sessions, no disk persistence, no remember-me | Session loss on restart is intentional. |
| Capacity | Limit pre-session admission and configure the Tomcat session manager maximum from the tested heap budget | Include anonymous sessions, burst traffic and expiry lag. Protect existing sessions and fail new admission cleanly when full. |
| Login flow | 5 minutes fixed, up to 5 outstanding forms per session, one active verification per session | Bounds abandoned state. Each tab has a different opaque reference. Reject excess rather than overwriting another tab. |
| Anonymous session | 10 minutes idle | Limits abandoned forms while allowing a fresh flow after expiry. |
| Authenticated mobile session | 15 minutes idle and 8 hours absolute from the original proof | Reduces unattended exposure and prevents periodic requests from keeping a login alive forever. Expire at the boundary. |
| Concurrent sessions | Allow multiple browsers or devices. One signed-in identity per browser session | No account-wide single-login requirement has been specified. An identity switch requires logout. |
| Sign-out | CSRF-protected POST for the current browser session | Invalidate server state and expire the cookie. Separate account-wide evidence invalidation already exists. |
| Transport | Host-only __Host-DEZHBAN cookie, Secure, HttpOnly, SameSite=Lax, Path=/, no Domain or persistent Max-Age | Requires HTTPS. Supports ordinary cross-site top-level GET navigation to a future authorization endpoint. Reassess cross-site POST or embedded flows separately. |

No dedicated Oracle tables for pending forms, source throttles or saved destinations in this deployment. Use bounded, expiring process-local controls and trusted ingress limits. Per-account lockout and login history remain durable across restarts. Memory-only throttles reset on restart and cannot enforce a cluster-wide budget.

The 30-minute Mofatesh registration deadline is independent of every timer above. Phase 06A must enforce the original deadline and one-time proof separately. A surviving session never extends a registration grant.

## 5. Approval requested

1. Confirm the one-table audit design with one result per successful browser proof and no persisted live sessions.
2. Approve or adjust the bounded single-instance policy, proposed timeouts, concurrent browsers and capacity rehearsal. Redis remains conditional on workload evidence or a change to deployment requirements.
3. Confirm that inability to establish or audit the browser login must fail closed even after a correct password.

After approval, the [implementation map and test plan](../security/06-browser-sessions.md#9-implementation-map-and-tests) guide the reference implementation. The current review includes no Java, DDL, changelog, dependency or runtime configuration changes.
