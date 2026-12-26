# Phase 13 · Grant lifecycle, revocation and introspection

**Database proposal for review · Oracle 19c · DEZHBAN · No migration applied**

[Phase 12](12-authorization-code.md#1-storage-decision) brought token persistence forward so code consumption and token creation could commit together. [Phase 12A](12a-native-oauth.md#c-native-grant-provenance) added device grants with no code or browser session. This proposal covers both. The core question is whether a particular API may accept a particular issued access token **now**.

## 1. Recommended database changes

Keep the existing grant, historical scope set, authorization code and access token. Add **two small tables** for facts the current schema cannot represent and widen **one check constraint**. No grant backfill, raw bearer storage, JSON, second schema or new session store. Continue with at most one access token per grant. Review that cardinality again before introducing refresh.

```text
OAUTH_CLIENT  1 ─── * OAUTH_GRANT 1 ─── 1..32 OAUTH_GRANT_SCOPE
                         │
                         ├── 0..1 OAUTH_AUTHORIZATION_CODE   browser only
                         ├── 0..1 OAUTH_ACCESS_TOKEN         unique JTI
                         └── 0..1 OAUTH_ADMIN_REVOCATION     new, successful operator action

OAUTH_INTROSPECTOR  * ─── 1 permitted API audience per credential
                         exact match to OAUTH_GRANT.RESOURCE_AUDIENCE
```

A grant records what was authorized. The code and token have separate validity windows. A mutable parent status would duplicate those windows and require a scheduled job to keep expiry current. Compute expiry from the database clock at read time. Retain the [existing expiry indexes](../../dezhban-grants/src/main/resources/db/changelog/grants/012-authorization-code/sql/03-indexes.sql) and the grant ID primary keys. JTI uniqueness comes from [the token constraints](../../dezhban-grants/src/main/resources/db/changelog/grants/012-authorization-code/sql/02-keys.sql).

### A. OAUTH_ADMIN_REVOCATION

One row records the first effective administrative action on a grant. A shared primary key enforces the optional one-to-one relationship and indexes the foreign key. Use a scalar reference in the grants module. No collection on a user or client entity is needed.

| Column in declaration order | Oracle type | Meaning and constraints |
|---|---|---|
| GRANT_ID | VARCHAR2(36 CHAR) | Primary key and FK to OAUTH_GRANT.ID. No cascading delete. |
| CREATED_AT | TIMESTAMP(6) WITH TIME ZONE | UTC database instant of the successful change. Use the same instant for the affected child. |
| CREATED_BY | VARCHAR2(128 CHAR) | Nonblank immutable operator identity from the authenticated administrative environment. Never derive it from a mobile request. |
| REQUEST_ID | VARCHAR2(36 CHAR) | Unique canonical lowercase UUID for the administrative operation. Retries reuse it. |
| TARGET_KIND | VARCHAR2(12 CHAR) | CODE or ACCESS_TOKEN, determined under lock. |
| REASON_CODE | VARCHAR2(32 CHAR) | Proposed closed set of SECURITY_INCIDENT, USER_REQUEST and OPERATOR_CORRECTION. Keep case details outside this table. |

All fields mandatory. Validate lengths and reject whitespace-only actor identifiers. A request ID reused for a different grant, operator or reason is a conflict. An exact retry returns the prior outcome. A different request against an already terminal grant makes no change. Record denied and ineffective operator requests in the protected operations audit, separately from successful state transitions.

**Why a separate row?** Most grants expire naturally. Only an administrative intervention needs an operator, a request identifier and a business reason. Existing terminal timestamps remain the enforcement fields. Require the child change and audit insert to commit together. A missing or contradictory audit record for an administrative token revocation is an integrity incident and must never reactivate a token.

The primary and unique keys cover point lookups. Start without a timestamp index on this sparse table. Revisit if investigations require frequent time-range searches. Keep the entire linked grant history under hold until approved archival or retention disposal. A 24-hour lab cleanup interval is insufficient grounds for deleting an operator audit record.

### B. OAUTH_INTROSPECTOR

An API checking a bearer token needs its own credential. A mobile client requests tokens. An API consumes them. Even when both belong to the same organization, possession of the mobile client ID or an application provider's machine credential must confer no introspection rights.

| Column in declaration order | Oracle type | Meaning and constraints |
|---|---|---|
| ID | VARCHAR2(100 CHAR) | Primary key. Immutable service credential identifier, reserved prefix rs- and restricted ASCII letters, digits, dot, underscore and hyphen. |
| CREATED_AT | TIMESTAMP(6) WITH TIME ZONE | UTC creation time. |
| EXPIRES_AT | TIMESTAMP(6) WITH TIME ZONE | Mandatory finite expiry strictly after creation. Equality is expired. |
| DISABLED_AT | TIMESTAMP(6) WITH TIME ZONE | Only nullable field. One-way withdrawal at or after creation. |
| RESOURCE_AUDIENCE | VARCHAR2(255 CHAR) | One exact case-sensitive audience, no whitespace or control characters. |
| SECRET_DIGEST | RAW(32) | Exactly 32 bytes. Unique SHA-256 digest of the canonical ASCII representation of a random service secret. |

Provision a fresh 32-byte cryptographically random secret per identity, encoded as unpadded base64url. Deliver it once through the organization's secret manager. Compare digests in constant time. This fast verifier is appropriate only for generated high-entropy secrets. Human passwords retain their adaptive password hashing. Rotate by adding a new ID with the same audience, switching the API and disabling the old ID after a bounded overlap. Never recycle IDs. No update to a credential's audience or secret.

This is a dedicated resource-server credential registry in the clients module. It grants no token issuance, administration or revocation rights. Use an endpoint-specific lookup and separate authentication path. Keep the existing four OAuth client categories unchanged. Reject ID collisions during provisioning and never fall back to the ordinary client registry. The prefix aids operations. It supplies no authentication. One audience may have several API replicas or deployment credentials. The existing grant audience is an immutable value, with no audience catalog to reference. Creating a synthetic OAuth client with a grant type just to inspect tokens would confer unrelated privileges.

**Trade-off for approval.** This adds credential rotation work. If the organization already operates an authenticated API gateway or workload identity service, delegating caller authentication there could remove this table. The proposed baseline works with direct TLS and Oracle without assuming that infrastructure. No shared mobile secret and no new mTLS prerequisite.

### C. Existing code and token records

| Existing object | Proposed rule |
|---|---|
| OAUTH_AUTHORIZATION_CODE | Preserve INVALIDATED_AT for cancellation before redemption. It remains mutually exclusive with CONSUMED_AT. Never undo consumption. |
| OAUTH_ACCESS_TOKEN | Replace OAUTH_ACCESS_TOKEN_REVOKE_CHK to allow CODE_REUSE, ADMIN_REVOKED and CLIENT_REQUEST. Preserve paired nullability, explicit non-null reason when revoked and REVOKED_AT at or after CREATED_AT. First terminal reason wins. |
| OAUTH_GRANT and OAUTH_GRANT_SCOPE | Keep immutable, including the originally authorized scopes and client version. No new status column. |
| OAUTH_GRANT_EVIDENCE and OAUTH_NATIVE_EVIDENCE | Retain separate projections. Require exactly one matching proof through the appropriate path. No new read permission on login history. |

CODE_REUSE retains its [Phase 12 behavior](../../dezhban-grants/src/main/resources/grants/replay.sql). CLIENT_REQUEST identifies the authenticated issuing registration through the grant. ADMIN_REVOKED identifies an operator through the new audit row. Do not copy the token, code, session ID, personal profile, certificate or device evidence into the audit.

## 2. State changes and concurrency

| Situation | Durable effect |
|---|---|
| Browser grant, live unused code | Administrative revocation writes INVALIDATED_AT and one CODE audit row. Redemption fails. |
| Browser grant, exchanged code | Preserve CONSUMED_AT. Revoke its live access token and record ACCESS_TOKEN for an operator action. |
| Device grant | Lock its access token directly. There is no authorization code or browser session. |
| Expired with no pending enrollment, previously revoked or invalidated | No new terminal transition. Never overwrite the original cause. |
| Browser logout | Ends that browser session. Other credentials and previously issued grants keep their independent lifetimes. |
| Missing token after a consumed code or committed device grant | Deny use and flag inconsistent state. A missing or inaccessible database must never produce an active answer. |

Use the same bounded code-row lock as [redemption](../../dezhban-grants/src/main/resources/grants/lock.sql) for a browser grant. Acquire the token row second if issued. For native grants acquire only the token row. Re-read state and sample database time in a **new statement after the wait**. Check exact affected-row counts. A revoker that loses to redemption must follow the committed token, even if the original code expired while waiting. A revoker that wins first prevents [consumption](../../dezhban-grants/src/main/resources/grants/consume.sql). Never release a success response before commit. No external verification under locks.

A browser token can still authorize a pending phone enrollment through the separately bounded password window. Preserve the [Phase 12A enrollment lock](../../dezhban-grants/src/main/resources/grants/native/lock-enrollment.sql) and [revocation check](../../dezhban-grants/src/main/resources/grants/native/current-enrollment.sql). The operator must also be able to cancel **an expired browser token that still backs an unfinished, unexpired enrollment**. In that case set the token revocation fields and audit it as ACCESS_TOKEN. Use the [enrollment password window](../../dezhban-grants/src/main/resources/grants/native/password.sql) and the linked flow deadline as a conservative bound. A consumed device challenge alone cannot prove enrollment finished because the service claims it before verification. Do not extend access-token validity. If enrollment already committed, credential removal is separate. A grant ID alone cannot revoke every phone or every grant of a user.

**Example.** A code expires at 10:01:30 UTC and is exchanged at 10:01:29. Its JWT expires at 10:06:29. At 10:02 an operator revokes the grant. An authorized API introspecting after that commit receives an inactive answer. An API validating the JWT entirely offline may accept it until 10:06:29, plus any verifier clock tolerance. Disabling a session or writing an Oracle row cannot interrupt an in-flight API operation.

## 3. Who may ask Dezhban about a token?

| Caller | Proposed authority |
|---|---|
| Registered API with valid dedicated service credential | HTTPS POST /oauth2/introspect for its own audience only, under [RFC 7662](https://www.rfc-editor.org/rfc/rfc7662). |
| Active confidential Sokan client using its registered Basic method | HTTPS POST /oauth2/revoke for its own access JWT only, under [RFC 7009](https://www.rfc-editor.org/rfc/rfc7009). |
| Public mobile, public Sokan, partner, machine client or browser cookie alone | No access to either endpoint. Public-client self-revocation needs its own proof design. A copied client ID proves no ownership. |
| Authorized operator | Restricted offline grant-ID action, covering both browser and native grants. No new web admin API. |

For example, the payments API may inspect a token issued to the mobile application for the payments audience. A statement service with a different audience receives no token details. In the successful response, client_id still identifies the mobile application.

The confidential-client endpoint is an explicit proposal for review in addition to the planned administrative path. It covers the confidential Sokan configuration that already exists. If all deployed Sokan registrations are public, leave that route disabled. Machine issuance, refresh grants, consent, opaque issuance, resource-server deployment and OIDC remain separate reviews.

### Online activity decision

1. Authenticate the API first using HTTP Basic over direct TLS. Enforce bounded form bodies, one token value, no credentials in URLs, no cookies, no duplicate parameters and per-source and per-caller throttles. An absent, disabled, expired or invalid credential fails authentication. Never return token metadata to an unauthenticated caller.
2. Require the actual compact access JWT. Verify the configured issuer, approved local verification key by kid, RS256 signature, at+jwt type, times and exact audience. No caller-supplied key URL. Retain previous public verification keys through the last possible token expiry unless compromised. Treat the configured issuer as immutable for this schema while any of its tokens can remain valid. Never accept a raw JTI as proof.
3. Use the verified JTI to join to the existing token, grant, scopes and correct evidence view. Compare kid, subject, client ID, audience, issued and expiry seconds and the full exact scope set against persisted values. Require an unrevoked token within its own lifetime. The code deadline and browser session timeout are irrelevant here.
4. Require the original client registration and revision to remain usable. Recheck account and client cutoffs against the original authentication time, active factor ownership, applicable trust policy and native key version. Require all issued scopes to remain permitted by both the client and the [effective permissions](../../dezhban-access/src/main/resources/access/effective-access.sql). A partial match is inactive. A temporary policy denial can lift before expiry. Use explicit revocation or a cutoff for a permanent withdrawal.
5. Perform slow trust checks outside transactions. Recheck local status, caller eligibility, expiry and revocation immediately before answering. Use the primary Oracle service. Start with no positive-result caching. A request already in flight can observe an earlier committed snapshot. Measure latency and throughput before routing high-volume APIs through this path.

For valid callers, unknown, malformed, expired, wrong-audience or revoked tokens return only `active=false`. A successful answer includes active, token_type, client_id, sub, aud, iss, scope, iat, exp and jti. No username, national ID, operator identity, factor, account roles or denial reason. A database or required trust-service outage returns a service error and callers must fail closed. Do not cache failures or misreport an outage as a definitive token verdict.

For revocation, authenticate the confidential client independently and verify the submitted access JWT and issuing registration. Never revoke based on JTI alone. Return an empty success for an unknown or already inactive token without disclosing ownership. Deny a verified cross-client request without changing state. On persistence failure return an error. The endpoint never accepts a grant UUID as a bearer token.

## 4. Framework and operational boundaries

The following behavior was checked against the locally resolved Spring Security 7.2.0 authorization server and config JARs. The current [CodeLookup](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/CodeLookup.java) answers only typed code lookups. The [introspection provider](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/authentication/OAuth2TokenIntrospectionAuthenticationProvider.java) uses a general token lookup and the stored token's active state. The [revocation provider](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/authentication/OAuth2TokenRevocationAuthenticationProvider.java) checks registration ownership and saves an invalidated authorization. Neither supplies Dezhban's audience policy or conditional Oracle transition.

Keep the [token exchange chain](../../dezhban-server/src/main/java/com/khesam/server/config/IssuingConfiguration.java) isolated. Use Spring's endpoint configuration and provider extension points for the new routes. Preserve the existing default-deny chain, stateful browser CSRF protection and non-issuing lab. No persistence of Spring security contexts. A resource server authenticated to introspect must never become the JWT subject or gain issuance privileges.

### Schema ownership and maintenance

- Keep all objects in DEZHBAN. Put the API credential definition in the clients changelog and administrative evidence and token rules in grants. Preserve the [existing module boundaries](../decisions/001-foundation.md). Shared columns lead SQL declarations and appear last in any mapped entity. Neither new table needs a sequence, partition key or background status job.
- The proposed XML master order after 012a is tables, keys and checks, replacement token check, then privileges. Install the wider check before dropping the old one. Supply forward and rollback Oracle scripts separately after approval. Keep both new endpoints off by default. Existing tokens need no rewrite.
- Give DEZHBAN_APP read-only access to the introspector registry. Keep its narrow existing code and token update privileges. No runtime admin audit writes. Use a separate offline provisioning identity for service credentials. Use a dedicated revocation operator role with read access to required grant facts and prior administrative outcomes, column-limited terminal updates and insert-only audit writes. Bind the actor to an individually authenticated operator. The operational job must enforce one-way updates, and DBA auditing must cover direct privileged changes.
- Update [owner maintenance](../../db/oracle/phase-12-expired-grants.sql) to exclude grants with retained administrative evidence on both paths before any child deletion. Preserve source attempts. Archive or delete held records only under an approved retention policy. No runtime deletes.
- Rollback requires quiesced writers and a check before the first Oracle DDL. Refuse rollback while administrative evidence, new reason values or provisioned API identities would be lost. Prefer disabling the routes and rolling forward. Test clean migration, upgrade from 012a and rollback on a disposable Oracle 19c service.

## 5. Review criteria

- Race revocation against redemption, verified code replay, a second operator and pending enrollment. Require one terminal cause, no partial audit, no duplicate grant and no reactivation after a retry.
- Exercise interactive, reused and native evidence. Check cutoff boundaries, stale client revision, factor removal, lost scope, disabled API credential, wrong audience, incorrect signature, unknown key and key rotation.
- Confirm a revoked JWT remains cryptographically verifiable offline while authorized introspection returns inactive. Check the API fails closed on timeout. Confirm logs contain no token, code, service secret or personal identity data.
- Verify old client registrations, browser login, mobile activation and the non-issuing lab remain unchanged by default. Validate privileges, execution plans, cleanup holds and time comparisons on Oracle 19c.

**Approval requested** for the two tables, widened token reason constraint, offline operator action, audience-specific introspection and optional confidential-client revocation. No Java, SQL or Liquibase changes are part of this review.
