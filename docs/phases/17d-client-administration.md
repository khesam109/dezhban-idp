# Phase 17D · OAuth client administration

**Approved database design** · Based on [Phase 17C](17c-walkthrough.md) at `8f8bef9`. See the [implementation, deployment and tests](17d-walkthrough.md).

## 1. Decision

Let an authorized Sokan operator **request** a client change and see its outcome. Keep [ClientPublisher](../../dezhban-clients/src/main/java/com/khesam/clients/provisioning/ClientPublisher.java) as the sole normal writer to the live registry. An independent reviewer authorizes the exact request through the existing offline publication process. One publication transaction changes the registration and records the decision. There is no background polling service or new OAuth grant.

This is a tighter policy than [17C role delegation](17c-role-delegation.md). A single callback change can send future authorization codes to a different destination. Expanding one client’s scopes can affect every customer using it. The offline review also keeps client secret delivery outside the panel. The cost is a publication step even for routine edits. Preserve the existing privileged offline withdrawal path for urgent containment.

| Alternative | Trade-off |
|---|---|
| Give the web process the [publisher privileges](../../db/oracle/phase-10-publisher-grants.sql) | Fast edits, but it can replace callbacks, grants, scopes and confidential credentials, including its own registration. |
| Keep all changes in an external ticket | Minimal database work. The panel cannot show a reliable, versioned decision or detect that the published scope list differed from the request. |
| **Sokan requests and offline publication** | Provides an exact reviewable configuration and auditable outcome while retaining the existing trust boundary. Recommended for this phase. |

The [Phase 10 registry](10-clients.md) stays authoritative. Keep the existing single client authentication method, grant rows, redirect rows, scope links, TTL columns and verifier. Keep [Spring Security’s RegisteredClientRepository adapter](../../dezhban-clients/src/main/java/com/khesam/clients/security/DezhbanRegisteredClients.java) read-only. No second active registry, general settings JSON, public dynamic registration or new Maven module.

## 2. Scope of the first release

| Category | Registration and scope rules |
|---|---|
| FIRST_PARTY_MOBILE | Public, no secret, authorization code with S256 PKCE, reviewed HTTPS callbacks and delegated scopes. Standard browser registrations only. |
| SOKAN | New registrations use a confidential backend, client_secret_basic, authorization code with S256 PKCE, hardware login and delegated scopes. Existing public panel registrations remain under offline management. |
| APPLICATION_PROVIDER | Confidential, client_secret_basic and client_credentials, machine scopes only. No human, callback, consent flag or authorization code lifetime. Registration does **not** enable machine-token issuance. The current [token admission filter](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/TokenAdmissionFilter.java) still excludes that exchange. |
| THIRD_PARTY_MOBILE | Reserved. Reject publication until partner trust and consent are approved. [Registration.usableAt](../../dezhban-clients/src/main/java/com/khesam/clients/domain/Registration.java) already excludes it. |

**Protect special registrations.** Block the management client itself, all admin registrations and the admin audience, administrative scopes, resource-server identities and the reserved `rs-` namespace. Exclude native grants and both [Android](../../dezhban-clients/src/main/java/com/khesam/clients/security/AndroidPilot.java) and [Sokan renewal](../../dezhban-clients/src/main/java/com/khesam/clients/security/RenewalPilot.java) pilots. Check both current and proposed settings, including configured pilot IDs. These require coordinated deployment. A regular publication replaces the full grant collection and could otherwise remove a pilot grant. The [Android pilot](16c-walkthrough.md) also pins a specific registration revision.

**Scope management means assigning existing scopes to a client.** Creating a scope, altering its required permissions or changing its meaning stays with the offline catalog owner. The [runtime query](../../dezhban-clients/src/main/resources/clients/registration.sql) filters out disabled and ineligible scopes and inactive clients. A management lookup must instead load the full configured state in one Oracle snapshot, explicitly flag unusable entries and omit SECRET_HASH. Otherwise editing a name could accidentally remove a disabled scope. Read by exact registration UUID, with no global client directory. Display the public ID, current revision, status, profile, configured scopes, callbacks, policy settings and credential expiry only.

### State transitions

| Request | Required state | Effect on approval |
|---|---|---|
| CREATE | Unused public ID, expected version 0 | Server allocates a registration UUID at submission. [Stage disabled](../../dezhban-clients/src/main/resources/clients/operations/stage.sql) and publish revision 1 in the same transaction. No live row while pending. |
| REPLACE | ACTIVE at reviewed revision | Publish a complete replacement for name, callbacks, scope set, applicable consent and lifetimes. Preserve existing confidential credential and expiry. Reject an unchanged submission. |
| ROTATE | ACTIVE confidential client at reviewed revision | Replace only the verifier and expiry. Allow recovery from expired credentials after full registration validation. |
| DISABLE | ACTIVE | Advance revision and cutoff. Retain the identity and current verifier. |
| REACTIVATE | DISABLED | Revalidate the entire reviewed configuration. Preserve the cutoff and require a fresh secret for confidential clients. |
| RETIRE | ACTIVE or DISABLED | Advance revision and cutoff, clear verifier and expiry, retain identifiers and history permanently. No reactivation or ID reuse. |

An edit cannot change the internal UUID, public ID, category, audience, access mode or authentication method. A change to one of these needs a separately reviewed new registration. Keep secret rotation separate from ordinary edits. An ordinary edit must retain any existing consent requirement unless a documented exemption is explicitly reviewed. No action may implicitly reactivate a disabled client. Publication always checks the exact target revision.

## 3. Oracle 19c design

Add **four tables in DEZHBAN** under dezhban-clients. Two hold the exact requested collections. This avoids opaque serialized settings and keeps one decision per request. No alteration to the live tables, existing tokens, account schema or assignment history. No pending state is visible through SAS.

All UUIDs below use canonical VARCHAR2(36 CHAR). All timestamps use TIMESTAMP(6) WITH TIME ZONE with Oracle time for decisions. Revisions use NUMBER(19,0) bounded to nonnegative Java long values. Use explicit null checks for action-specific fields. Keep common columns first. No surrogate sequences, cascade deletes or partitioning initially. Volume depends on operator changes.

```text
END_USER (Sokan actor) ─────┐
OAUTH_CLIENT (caller) ──────┴── ADMIN_CLIENT_REQUEST
                                 ├── 0..n ADMIN_CLIENT_REQUEST_SCOPE
                                 ├── 0..n ADMIN_CLIENT_REQUEST_REDIRECT
                                 └── 0..1 ADMIN_CLIENT_DECISION
                                           └── OAUTH_CLIENT (applied target only)
```

A request may have no decision while it awaits review. A decision shares the request key because exactly one terminal result is allowed. The two child collections belong only to that request. Their composite keys enforce set membership without introducing an ID for each string.

### ADMIN_CLIENT_REQUEST

| Column group in declaration order | Oracle types | Purpose and rules |
|---|---|---|
| ID, CREATED_AT, EXPIRES_AT | UUID, timestamp, timestamp | Request PK, submission time and deadline. Propose a 24-hour review window. |
| COMMAND_ID, ACTOR_SUBJECT, ACTOR_AUTHENTICATED_AT | UUID, UUID, timestamp | Retry ID, FK to END_USER.SUBJECT and original hardware proof time. |
| CALLER_REGISTRATION_ID, CALLER_CLIENT_ID, CALLER_VERSION | UUID, VARCHAR2(100 CHAR), revision | FK to OAUTH_CLIENT.ID for the **calling Sokan backend** and its identity snapshot. |
| GRANT_ID, ACCESS_JTI | UUID each | Evidence references only. Grant cleanup remains independent. |
| TARGET_REGISTRATION_ID, TARGET_CLIENT_ID, EXPECTED_VERSION | UUID, VARCHAR2(100 CHAR), revision | **Client being managed**. No target FK here since CREATE has no live parent yet. |
| ACTION_CODE, REASON_CODE | VARCHAR2(16 CHAR), VARCHAR2(24 CHAR) | Exact action above. Closed reasons for onboarding, configuration review, credential rotation, security incident, recovery and decommissioning. No free text. |
| CLIENT_NAME, CLIENT_CATEGORY, RESOURCE_AUDIENCE, CLIENT_AUTH_METHOD | VARCHAR2(200 CHAR), VARCHAR2(30 CHAR), VARCHAR2(255 CHAR), VARCHAR2(64 CHAR) | Required for CREATE, REPLACE and REACTIVATE. Other actions carry target identity and revision only, plus expiry on ROTATE. |
| REQUIRE_AUTHORIZATION_CONSENT, AUTHORIZATION_CODE_TTL_SECONDS | NUMBER(1,0), NUMBER(3,0) | Required for delegated full configurations only. Consent is 0 or 1. Code lifetime 1–300 seconds. |
| ACCESS_TOKEN_TTL_SECONDS, ACCESS_TOKEN_FORMAT | NUMBER(4,0), VARCHAR2(20 CHAR) | Full configurations only. Recommend self-contained JWT and 1–300 seconds for this managed set. Leave other existing formats and longer lifetimes offline. |
| SECRET_EXPIRES_AT | Timestamp, nullable | Required only when issuing a fresh confidential credential. No secret, verifier, vault access token or delivery URL. |
| REQUEST_DIGEST | RAW(32) | Server-calculated SHA-256 over the versioned, canonical review data, including the target, actor, caller, action, deadline, settings and both collections. |

Enforce a unique retry key on (CALLER_REGISTRATION_ID, ACTOR_SUBJECT, COMMAND_ID). Index (ACTOR_SUBJECT, CREATED_AT) and (TARGET_REGISTRATION_ID, CREATED_AT). Use a separate (EXPIRES_AT, ID) index only if review queues need it. Never reserve a public client ID indefinitely through a pending request. The live unique key arbitrates competing creations.

### ADMIN_CLIENT_REQUEST_SCOPE and ADMIN_CLIENT_REQUEST_REDIRECT

| Table | Columns and constraints |
|---|---|
| ADMIN_CLIENT_REQUEST_SCOPE | REQUEST_ID UUID FK to request, SCOPE_CODE VARCHAR2(128 CHAR), SCOPE_VERSION revision. PK (REQUEST_ID, SCOPE_CODE). Capture the reviewed catalog revision. Historical values remain independent of subsequent catalog edits. |
| ADMIN_CLIENT_REQUEST_REDIRECT | REQUEST_ID UUID FK to request, REDIRECT_URI VARCHAR2(1000 CHAR). PK (REQUEST_ID, REDIRECT_URI). Apply the [existing Oracle URI checks](../../dezhban-clients/src/main/resources/db/changelog/clients/010-clients/sql/07-redirect-keys.sql) and stricter application validation. Preserve exact values. |

Full configurations require at least one scope. Delegated clients require at least one callback. Machines have none. All other actions have no child rows. Validate cross-row counts, category and scope mode at submission and publication. Derive access mode and the single permitted grant from the category. Reject duplicate values and unknown fields. Verify exact HTTPS callback ownership and absence of open redirects offline. Never fetch a submitted URL from the issuer.

### ADMIN_CLIENT_DECISION

| Columns | Oracle types | Purpose and rules |
|---|---|---|
| REQUEST_ID, CREATED_AT | UUID, timestamp | PK and FK to request. One terminal decision, recorded using Oracle time. |
| REVIEWER_REF, CHANGE_REF | VARCHAR2(128 CHAR) each | Authenticated offline operator reference and independent approval record, with no credentials or personal details. |
| REVIEWED_DIGEST | RAW(32) | Exact configuration approved or rejected. Must match the sealed request. |
| OUTCOME, REASON_CODE | VARCHAR2(16 CHAR), VARCHAR2(24 CHAR) | APPLIED, REJECTED or CONFLICT with a bounded reason. Infrastructure errors roll back for retry. |
| REGISTRATION_ID, RESULT_VERSION, RESULT_STATUS, RESULT_NOT_BEFORE | UUID, revision, VARCHAR2(20 CHAR), timestamp | Applied results only. FK to OAUTH_CLIENT.ID. Require the exact target, expected version plus one and action-appropriate status. Cutoff may be null before any withdrawal. |
| CREDENTIAL_REF | VARCHAR2(128 CHAR), nullable | Opaque non-secret version reference only for an applied credential issue. Never a retrieval capability. |

Unique (REGISTRATION_ID, RESULT_VERSION) covers the live FK and prevents two applied decisions for one revision. Index (REVIEWER_REF, CREATED_AT). Without a decision a request is PENDING until its deadline, then EXPIRED. Expiry needs no scheduled writer. A terminal decision takes precedence over elapsed time. The request and decision together provide the change history. They cannot reconstruct pre-17D configurations or exceptional offline edits. Retain the independent operator record.

## 4. Trust, publication and retries

**Sokan side.** Reuse the [17C administration boundary](17c-walkthrough.md#3-trace-the-spring-security-and-transaction-boundaries) with a separate confidential Sokan registration, authorization code with S256 PKCE, client_secret_basic, audience `urn:dezhban:admin`, sole scope `dezhban.clients.manage`, direct permission `OAUTH_CLIENT_MANAGE`, no refresh and an access lifetime at most five minutes. Require current hardware evidence under five minutes old. The panel backend submits the request with a bearer token. No cookie authority or caller-supplied actor. Restrict status lookup to the submitting operator and registration. Keep the route disabled by default.

The original proof authorizes submission. The offline review may happen later and has its own identity and authorization. Recheck that the requester remains enabled, holds the permission, and the calling registration is still active at the recorded revision. A revoked operator entitlement or replaced management client blocks publication. The 24-hour proposal lifetime never extends a login or bearer token. A fresh hardware login can authorize a status check. Send early authentication and validation failures to sanitized security telemetry. Record the request and outcome only for accepted submissions.

**Database privileges.** Grant DEZHBAN_APP insert access to the request and its two collections, with read access to request details and a narrow result projection for retry and status. No updates, deletes, decision inserts or live registry writes. The runtime already has [registry SELECT privileges](../../dezhban-clients/src/main/resources/db/changelog/clients/010-clients/sql/10-runtime.sql) for authentication. Use an explicit safe projection for the panel. Keep [DEZHBAN_PUBLISH](../../db/oracle/phase-10-publisher-grants.sql) normally locked. Add only the request and decision reads, request lock capability, minimal requester eligibility projection and decision insert needed during publication. No new general user profile or credential access. Validate Oracle row locking with the actual restricted login. Keep request and decision access inside dezhban-clients. The server depends on its public API. The offline publisher never becomes a web bean.

**What binds the approval.** Insert the header and both collections in one transaction. Encode strings as length-prefixed UTF-8, mark nulls explicitly, normalize instants to UTC microseconds, and sort exact scope and redirect values by binary order. Include a format version and collection counts. Record the request ID and digest in the independently authenticated approval record. A digest alone proves neither identity nor approval. Recompute from the exact immutable in-memory values being published and compare with both records. A late child insert must never expand an approved configuration. Display the exact diff against the current revision, including deleted values. Any mismatch stops publication and requires investigation. Recheck the digest when displaying a historical request so later inserts cannot misrepresent what was approved.

1. On a submission retry, authenticate again and compare the original operator-supplied fields, ignoring server-generated IDs, timestamps and proof metadata. Return the original request for an identical retry. A changed payload under the same key conflicts. A concurrent duplicate rolls back before the winner is read.
2. The independent reviewer checks the target, diff, scope meaning, audience, callbacks and secret delivery plan. Require separation of requester and reviewer through the offline approval system. Oracle cannot infer a person's identity from a shared publisher login. If independent approval cannot be established, leave publication disabled.
3. Lock the request, recheck any terminal decision, expiry and reviewer authorization, then check the target under its expected revision. Revalidate scope versions, active permissions, profile restrictions and the complete requested set. Recheck the deadline after waits. Stale data requires a new request. For concurrent CREATE collisions, roll back staged work before recording a verified conflict. Never silently rebase a change.
4. Use **one transaction manager and one connection** for the [existing publication and read-back](../../dezhban-clients/src/main/java/com/khesam/clients/provisioning/ClientPublisher.java) and the terminal receipt. The offline [review publisher](../../dezhban-clients/src/main/java/com/khesam/clients/provisioning/ClientReviewPublisher.java) shares its transaction template with the registry writer. An independently committed publication followed by a receipt insert would leave a dangerous retry window. Failure of either write undoes both. A timed-out publisher checks the stored decision before attempting any repeat.
5. The panel sees a historical result, never the secret. An applied receipt remains available after later edits or retirement. A rejected request cannot be edited into an approved one.

### Credentials and existing grants

Follow [Phase 10 secret handling](10-walkthrough.md). Generate at least 32 random bytes offline, encode with unpadded base64url and stage a single secret-manager version bound to the request ID. Use the existing [bcrypt cost 12 verifier profile](../../dezhban-clients/src/main/java/com/khesam/clients/domain/Registration.java) and a future expiry. Public clients never receive a secret. Unprivileged callers cannot supply a verifier. Do not copy secret material to the request, decision, logs, command line or browser.

The secret manager and Oracle do not share a transaction. Stage before taking database locks, reuse the same version on retry and reconcile ambiguous commits by request ID. Release through the protected delivery channel only after a confirmed commit. Cancel an unused staged version after definitive failure. If delivery fails after commit, resume delivery of the recorded version or rotate again. **One verifier means no overlap.** Coordinate the cutover with the client owner. If uninterrupted dual-secret rotation is required, review a separate credential model before implementation.

For example, replacing revision 7 with revision 8 invalidates the client's outstanding [codes](../../dezhban-grants/src/main/resources/grants/consume.sql) and [online JWT checks](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/TokenActivity.java), even for a name-only edit or secret rotation. [Remembered consent terms](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/ConsentPolicy.java) also include the revision. The [Sokan refresh](../../dezhban-grants/src/main/resources/grants/refresh/policy.sql) and [Android renewal](../../dezhban-grants/src/main/resources/grants/dpop/window.sql) checks bind grants to their registration revision. Plan a new authorization journey. A still-eligible browser session can participate again. No change to the customer's END_USER cutoff or unrelated clients is needed.

[Withdrawal](../../dezhban-clients/src/main/resources/clients/operations/withdraw.sql) also advances the client cutoff. Require it to be strictly later than evidence accepted before withdrawal, including the same Oracle microsecond. The statement preserves any later cutoff or adds one microsecond to SYSTIMESTAMP because the cutoff comparison is inclusive. Retirement clears the live verifier and expiry. Revoking a secret in the vault alone does not disable a registration in Oracle.

## 5. Migration and acceptance criteria

The [Liquibase changelog](../../dezhban-clients/src/main/resources/db/changelog/clients/017d-client-review/changelog.xml) runs separate Oracle SQL scripts after 17C for tables, constraints, indexes, restricted projections and runtime grants, in that order. Keep temporary publisher grants and operator provisioning outside migration. No data backfill, automatic registration, user assignments or new secret during upgrade. Disable submission and stop publication before rollback. Refuse destructive rollback with retained requests or decisions. Rolling back code cannot undo issued credentials or restore a previous revision.

| Test | Required observation |
|---|---|
| Fresh installation, 17C upgrade, repeat migration and empty rollback | Existing clients work unchanged. No pending proposal reaches SAS. Runtime cannot publish or decide. |
| Four categories and protected registrations | Reject machine callbacks, mixed scope modes, partner activation, pilot downgrade and edits targeting admin registrations. |
| Change a name while a configured scope is disabled | Show the disabled entry. Require an explicit correction or removal before publication. |
| Replay, competing revisions, expired request and a changed child collection | At most one applied revision. No stale or unreviewed content reaches the registry. |
| Rejected change, failed receipt insert and uncertain commit | No partial state. Recovery returns the original decision and never issues a second credential silently. |
| Rotation, disable, reactivation and retirement | Check real Spring authentication, old codes, online access, consent and cutoff boundaries. Keep another client's grants usable. |
| Outage or delivery failure | Reconcile the staged credential by request ID. No plaintext or verifier in responses, audit or diagnostics. |

See [OracleClientsIT](../../dezhban-server/src/test/java/com/khesam/OracleClientsIT.java) and [OracleClientAdministrationIT](../../dezhban-server/src/test/java/com/khesam/server/security/browser/OracleClientAdministrationIT.java). Verify on the deployed Oracle 19c release before production rollout.

**Deployment dependency.** The offline approval and secret-manager products are still unspecified. The [publisher contract](17d-walkthrough.md#3-build-the-offline-publication-boundary) requires an authenticated review record and a versioned secret store. No production integration has been selected.
