# Phase 17A · Sokan account lookup and audit

**Database and security proposal for review** · Based on [Phase 16C](16c-walkthrough.md) at `e4b1a40`. No application, schema or privilege changes in this branch yet.

## Database decision

I recommend **one new append-only table, DEZHBAN.ADMIN_ACCOUNT_READ**, and no changes to existing tables. The first administration operation lets an authorized Sokan operator look up **one mobile account by its opaque subject UUID** and see whether it is enabled and which roles are assigned. The only write records the lookup decision. The operator cannot change an account or its privileges.

A support engineer can now answer “Is this account enabled and is the expected role still assigned?” without seeing a national ID, password, contact details, device history or a list of other customers. This assumes Sokan already has the subject from a trusted support workflow. If operators only have national IDs or phone numbers, we need to review lookup authorization, logging and enumeration risk before adding that search.

The [learning sequence](../../README.md#learning-sequence) groups administration into Phase 17. I propose the following split so a read permission never implicitly grants write access.

| Review | Scope | Main Spring Security lesson |
|---|---|---|
| **17A, this proposal** | Individual mobile account status, assigned roles and a durable access record | Acting as a resource server, audience restriction and live authorization |
| 17B | Account disable and re-enable, review of cutoffs, session and token invalidation | Fresh authentication, method security, optimistic concurrency and retry safety |
| 17C | Grant and revoke approved roles within a limited delegation policy | Privilege escalation prevention and separation of duties |
| 17D | Client registration, scope administration and lifecycle operations | Separate operator privileges, approval and safe handling of client secrets |

Later rows require their own database reviews. Existing offline operators retain their duties. Machine-token issuance for application providers is a separate protocol task. A machine identity cannot act as the human administrator in this design.

### Existing sources of truth

| Question | Existing evidence |
|---|---|
| Who is acting? | [Online token verification](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/TokenActivity.java) resolves the Sokan subject, hardware credential, login attempt, grant, client revision, JWT identifier, audience and scopes. |
| Can that person perform the lookup? | [Effective access](../../dezhban-access/src/main/resources/access/effective-access.sql) evaluates current role assignments, active permissions and every scope requirement. |
| What can we return? | [END_USER](../../dezhban-identity/src/main/resources/db/changelog/identity/002-accounts/sql/03-end-user.sql) contains the subject, account type and enabled flag. [USER_ROLE_ASSIGNMENT](../../dezhban-access/src/main/resources/db/changelog/access/009-access/sql/06-user-role-assignment.sql) and [ACCESS_ROLE](../../dezhban-access/src/main/resources/db/changelog/access/009-access/sql/03-access-role.sql) supply assignment and role status. |
| Why a new table? | A login attempt records authentication. [OAUTH_ADMIN_REVOCATION](../../dezhban-grants/src/main/resources/db/changelog/grants/013-lifecycle/sql/01-table.sql) records a terminal operator action on a grant. Neither can express repeated reads of different accounts using one valid token. |

Use the [unique subject key](../../dezhban-identity/src/main/resources/db/changelog/identity/002-accounts/sql/06-account-constraints.sql) and [assignment index](../../dezhban-access/src/main/resources/db/changelog/access/009-access/sql/16-user-role-account-ix.sql). No second user directory, administrator flag, precomputed role list or JSON snapshot. Read the target and current assignments in one Oracle statement with an outer join so an account with no roles is still visible. Match both account ID and type, exclude future and revoked assignments, and include the status of each assigned role. A disabled role can remain assigned without contributing permissions. A disabled account must also remain visible to authorized support.

### Proposed ADMIN_ACCOUNT_READ

All fields are mandatory. One row represents one decision on an authenticated, well-formed request to this operation. Use the existing DEZHBAN schema. Keep common columns first.

| Column | Oracle 19c type | Meaning and constraint |
|---|---|---|
| ID | VARCHAR2(36 CHAR) | Server-generated canonical UUID, primary key and response correlation ID. Every retry gets a new ID. |
| CREATED_AT | TIMESTAMP(6) WITH TIME ZONE | Oracle decision time from SYSTIMESTAMP. Never taken from the caller. |
| ACTOR_SUBJECT | VARCHAR2(36 CHAR) | Verified operator subject, FK to END_USER.SUBJECT. No cascading delete. |
| CLIENT_REGISTRATION_ID | VARCHAR2(36 CHAR) | Verified registration, FK to OAUTH_CLIENT.ID. No cascading delete. |
| CLIENT_ID | VARCHAR2(100 CHAR) | Public client identifier snapshot as validated at the decision. |
| CLIENT_VERSION | NUMBER(19,0) | Registration revision used for the decision, within the nonnegative Java long range. |
| GRANT_ID | VARCHAR2(36 CHAR) | Verified grant UUID for correlation. |
| ACCESS_JTI | VARCHAR2(36 CHAR) | Verified access JWT ID. Repeats are legitimate. Never store the compact JWT. |
| TARGET_SUBJECT | VARCHAR2(36 CHAR) | Canonical UUID requested, including an unknown or out-of-scope subject. |
| OUTCOME | VARCHAR2(16 CHAR) | Closed set of ALLOWED, NOT_FOUND and DENIED. |

**Relationships and retention.** One operator and one registration can each have many reads. The actor FK proves existence. The live authorization decision must establish Sokan status and hardware evidence. The two parent FKs prevent physical deletion while evidence is retained. Disabling users and retiring registrations remain possible. No target FK because an unknown target must still be auditable. Keep GRANT_ID and ACCESS_JTI as immutable snapshots without FKs. Linking their lifetimes would obstruct [routine grant cleanup](../../db/oracle/phase-12-expired-grants.sql). Do not copy role lists, usernames, support notes, raw headers, certificate data or credentials into the audit.

**Integrity and indexes.** Validate canonical UUID syntax on the UUID fields, the existing client identifier format, the numeric range and the outcome set. Use indexes beginning with (ACTOR_SUBJECT, CREATED_AT), (CLIENT_REGISTRATION_ID, CREATED_AT) and (TARGET_SUBJECT, CREATED_AT). The first two also cover the FKs. A UUID per event avoids a second external identifier and Oracle sequence. The cost is a larger random-insert PK. Start unpartitioned and measure actual operator traffic and retention before considering range partitions. No entity inheritance or version column for immutable JDBC inserts.

**Privileges.** Grant DEZHBAN_APP INSERT only on this new table. Keep audit reporting and archival outside the web account. No new runtime privileges on identity, role, client, token or consent tables. This protects history against routine updates through the application credential. It cannot prevent a compromised writer from inventing rows or a privileged DBA from modifying evidence. Regulated production use needs restricted independent export and an approved retention and legal-hold policy. Treat even opaque subjects as sensitive. No automatic purge in 17A.

### Provisioning and migration

- Place the audit writer and narrow read projection in the existing access module. Add one XML include after [016c-dpop](../../dezhban-grants/src/main/resources/db/changelog/grants/016c-dpop/changelog.xml) in the [master](../../dezhban-server/src/main/resources/db/changelog/db.changelog-master.xml). After approval provide separate Oracle SQL files and corresponding XML changesets in dependency order. Create the table, add PK, checks and FKs, add indexes, then grant INSERT. No sequence, backfill, change to historical checksums or Hibernate DDL.
- Use explicit reviewed provisioning outside schema migration. Define permission `MOBILE_ACCOUNT_READ`, delegated scope `dezhban.accounts.read` requiring that permission, and a SOKAN_USER role such as `SOKAN_SUPPORT_READER`. Provision a dedicated Sokan registration and explicitly assign the role only to reviewed operators. The [assignment writer](../../db/oracle/phase-09-assignment-grants.sql) and [client publisher](../../db/oracle/phase-10-publisher-grants.sql) stay offline. No grants to existing administrators by default.
- Deploy with the route disabled. To back out, turn it off and withdraw the dedicated registration and assignments. Quiesce writers and check for retained audit rows **before the first rollback DDL**. Refuse destructive rollback if any exist. On an empty installation reverse the grants, indexes, constraints and table in order. Retain historical assignment records.

## Security and application boundaries

**Recommended caller.** The confidential Sokan backend obtains a delegated access token through authorization code, S256 PKCE and hardware login. Keep the token and Basic secret on the backend. Use a separate reviewed registration with one audience `urn:dezhban:admin`, only `dezhban.accounts.read`, explicit consent, no refresh grant and a JWT lifetime of at most five minutes. Pin the registration and revision in the opt-in configuration. Consent does not confer business permissions.

**Recommended operation.** A bounded HTTPS POST to `/admin/accounts/lookup` carries a single subject in its body and a single bearer header. A body keeps the customer identifier out of ordinary URL logs. Reject cookies, query parameters, ambiguous inputs and caller-supplied actor metadata. Suppress body and credential logging, rate-limit by source and verified actor, and send no-store responses. Sokan must protect its own browser session against CSRF. Keep Dezhban's browser cookies, consent UI and logout routes separate.

1. A dedicated stateless Spring Security chain handles only the administration API. Default to deny. Adapt the existing [TokenActivity.inspect](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/TokenActivity.java) locally through Spring Security’s opaque token introspection contract. This uses the same signed JWT and current Oracle evidence as online status without an HTTP call from Dezhban to itself or an extra introspector secret. The independent banking API continues using HTTPS introspection.
2. Require the exact administration audience, approved Sokan registration and revision, a live SOKAN_USER and current hardware trust. Accept session reuse only while the original hardware authentication is less than five minutes old. Recheck that timestamp on every lookup, even for newly minted tokens. Older browser evidence must prompt an explicit restart and fresh hardware login. No automatic logout on a GET. A captured bearer remains usable during this window, so keep the pilot isolated and review sender constraints before production.
3. Enforce both the granted scope and the live permission. A scope limits the token. The permission limits the operator, even if a scope mapping changes. Reject an unauthorized operator before reading the target. Use an application service for the decision and audit transaction. Gate the target projection on the operator’s current local permission and scope eligibility in the same Oracle statement. Distinguish a failed operator gate from an absent target without returning any target data on denial. Run remote certificate validation before opening that transaction. A revocation after the decision cannot retract an already released response.
4. Commit the decision record **before** releasing any account information. Return a decision from the transactional service and map it to HTTP outside the transaction so an expected denial does not roll back its own audit. ALLOWED records authorization to release a result. Network delivery can still fail after commit. On audit or trust-service failure return 503 without account data. Never retry by silently skipping audit.

| Situation | HTTP and evidence |
|---|---|
| Absent, invalid, expired or inactive token, wrong audience or untrusted client | 401 and sanitized security telemetry. Never attribute an unverified claim to an operator. |
| Verified caller but missing operation authority | 403 and DENIED. No target lookup. If the underlying token is already inactive the earlier 401 applies. |
| Valid lookup for unknown or Sokan subject | Same 404 and NOT_FOUND. Do not reveal whether a Sokan account exists. |
| Authorized mobile subject | 200 and ALLOWED. Return only subject, enabled flag and assigned role codes with their status. |
| Malformed request or throttle rejection | 400 or 429 and bounded operational telemetry. No account data. |

Under `com.khesam`, keep HTTP policy in `server.security`, the controller in `server.web`, orchestration in `server.application` and JDBC behind `access.api` and `access.data`. Use immutable projections. Preserve [module boundaries](../decisions/001-foundation.md). The existing browser-session option would be simpler for a panel hosted by Dezhban, but it would couple Sokan to issuer cookies and omit the dedicated audience and client checks. A separate administration deployment would add a trust boundary and operational cost. Start with an isolated chain in the existing application.

**Framework review.** The resolved Spring Security 7.2.0 resource-server JAR exposes [OpaqueTokenIntrospector](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-resource-server/src/main/java/org/springframework/security/oauth2/server/resource/introspection/OpaqueTokenIntrospector.java) and [OpaqueTokenAuthenticationProvider](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-resource-server/src/main/java/org/springframework/security/oauth2/server/resource/authentication/OpaqueTokenAuthenticationProvider.java). Declare the resource-server dependency explicitly in the server when implementing. Keep the existing SAS token issuance and introspection protocols unchanged.

## Acceptance and approval

Test with a disposable Sokan backend and synthetic hardware trust. Exercise anonymous, cookie-only, mobile, machine, wrong-client and banking-audience requests. Check explicit assignments, permission withdrawal, disabled roles, no assignments, cross-type lookup, expired hardware evidence, revoked grants and audit storage failure. Prove a request cannot supply its own actor identity. Verify migration from 16C, rerun, empty rollback, rollback refusal with retained evidence, runtime privileges and cleanup independence.

**Requested approval** covers only this read operation, one audit table, the dedicated confidential Sokan registration and the five-minute hardware evidence window. The design assumes a reviewed support operator may inspect any mobile account whose subject they know. If operators must be limited by branch, institution or assigned case, define that relationship before implementation. Knowing a subject does not establish entitlement.
