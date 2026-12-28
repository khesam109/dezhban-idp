# Phase 16A · Refresh token families and rotation

**Database and architecture proposal for approval.** The baseline is [Phase 15](15-walkthrough.md) on main at ee7f05a. This branch contains documentation only. No schema, endpoint, client or production policy has changed.

## 1. Database decision

I recommend **two new tables in DEZHBAN**. Reuse OAUTH_GRANT.ID as the family identifier. Keep every access token under its original grant, with its own JTI. Extend the existing client grant-type row to hold the two renewal limits. Keep the existing audit table and add a family target.

An example explains the cardinality. A Sokan backend exchanges a code at 09:00. It receives a five-minute JWT A0 and opaque refresh token R0. At 09:04, it presents R0 and receives A1 plus R1. A0 may finish requests during its remaining minute. R0 has been spent. At 09:04:30 a second authenticated presentation of R0 closes the family. Both JWTs now fail online and R1 cannot be used. An unrelated sign-in has its own grant and remains unaffected.

```text
OAUTH_CLIENT 1 ── * OAUTH_CLIENT_GRANT_TYPE   optional refresh_token row
      │
      └── * OAUTH_GRANT 1 ── * OAUTH_GRANT_SCOPE
                 │       └── 0..1 OAUTH_AUTHORIZATION_CODE
                 │       └── 0..1 OAUTH_REFRESH_FAMILY
                 │                       └── 1..* OAUTH_REFRESH_TOKEN
                 └── 0..* OAUTH_ACCESS_TOKEN           │
                                └── optional link ─────┘
                                     same grant and generation
```

Every family belongs to one grant. That grant already fixes the subject, internal registration, client revision, authentication evidence, audience, exact issued scopes and optional consent decision. A new interactive sign-in creates a new grant. No separate family UUID, copied profile, password, raw token, session ID, JSON authorization object or new Maven module is needed.

**Why change the current key?** [Phase 12](../../dezhban-grants/src/main/resources/db/changelog/grants/012-authorization-code/sql/02-keys.sql) uses GRANT_ID as the access-token primary key. Replacing the token in place would erase the first JTI and its terminal cause. Creating a grant per rotation would duplicate the authorization and obscure the code, consent and withdrawal relationships. Keeping the original grant and adding token generations preserves both the permission boundary and the history.

### A. OAUTH_REFRESH_FAMILY

All times below use TIMESTAMP(6) WITH TIME ZONE with UTC instants. Use Oracle time sampled after acquiring locks. Common columns lead the DDL. Unless marked optional, fields are mandatory.

| Column | Oracle 19c type | Meaning |
|---|---|---|
| GRANT_ID | VARCHAR2(36 CHAR) | Primary key and FK to OAUTH_GRANT.ID. One family at most per grant. |
| CREATED_AT | TIMESTAMP(6) WITH TIME ZONE | Initial code exchange time |
| MODIFIED_AT | TIMESTAMP(6) WITH TIME ZONE | Optional last rotation or closure time |
| VERSION | NUMBER(19,0) | Starts at zero. Increment under lock on rotation or closure. |
| ABSOLUTE_EXPIRES_AT | TIMESTAMP(6) WITH TIME ZONE | Immutable ceiling anchored to the original authentication time |
| IDLE_TTL_SECONDS | NUMBER(10,0) | Snapshot of the client's maximum interval between successful exchanges |
| CURRENT_GENERATION | NUMBER(10,0) | Zero initially. Advance by one only after spending the current token. |
| REVOKED_AT | TIMESTAMP(6) WITH TIME ZONE | Optional instant of explicit family termination |
| REVOCATION_REASON | VARCHAR2(24 CHAR) | Optional first terminal cause |
| REPLAYED_GENERATION | NUMBER(10,0) | Optional spent generation that triggered a reuse closure |

- Limit VERSION to 0 through Long.MAX_VALUE and generations to 0 through 2,147,483,647. Use Java long for the version and int for the bounded counter. Fail closed on exhaustion. No sequence is needed.
- Require positive idle TTL within the approved policy ceiling, creation before absolute expiry, and modification and revocation times at or after creation. Store both revocation fields together. Allowed reasons are REFRESH_REUSE, CODE_REUSE, CLIENT_REQUEST and ADMIN_REVOKED. Only REFRESH_REUSE requires a replayed generation, strictly below CURRENT_GENERATION. All other cases require it to be null.
- Expiration is derived. Keep the idle deadline on each issued refresh token. No scheduled job needs to mark a row expired. The family has one authoritative closure record. Consent withdrawal and changing live permissions remain separate checks.
- Index (ABSOLUTE_EXPIRES_AT, GRANT_ID) for bounded maintenance. The primary key is the serialization point. Resolve CURRENT_GENERATION against the child primary key in the transaction. Avoid a circular FK on first issue. Reject a missing or inconsistent current row.

### B. OAUTH_REFRESH_TOKEN

| Column | Oracle 19c type | Meaning |
|---|---|---|
| GRANT_ID | VARCHAR2(36 CHAR) | FK to the family |
| GENERATION | NUMBER(10,0) | Zero for R0, one for R1 and so on |
| CREATED_AT | TIMESTAMP(6) WITH TIME ZONE | Issue instant |
| EXPIRES_AT | TIMESTAMP(6) WITH TIME ZONE | Earlier of issue plus idle TTL and the absolute ceiling |
| CONSUMED_AT | TIMESTAMP(6) WITH TIME ZONE | Optional instant of successful rotation |
| TOKEN_DIGEST | RAW(32) | Unique SHA-256 digest of the exact opaque wire value |

Use primary key (GRANT_ID, GENERATION), unique TOKEN_DIGEST and an Oracle function-based unique index on GRANT_ID only when CONSUMED_AT is null. An all-null index entry is omitted, so spent generations can coexist while only one remains unspent. An expired or revoked family may still have an unspent row. Validity also requires a live family, the current generation, matching owner and current authorization.

Require an exact 32-byte digest, the same generation bounds as the family, creation before expiry, and consumption in the half-open interval from creation to expiry. Cross-row ceilings and contiguous numbering belong to the locked writer. Consume the old row before inserting its successor in the same transaction. Retain all spent digests throughout the family lifetime so a replay of R0 remains detectable after R20.

Generate at least 32 cryptographically random bytes using an established secure generator. Encode once as opaque, unpadded base64url. Use a fast digest for lookup because these are high-entropy server-generated values. Human passwords keep their adaptive encoders. Keep raw values out of Oracle, logs, traces, URLs, exception messages and audit exports. Return a new secret once, after commit, over TLS with no-store. Only the confidential backend stores its copy in protected server-side storage.

### C. OAUTH_ACCESS_TOKEN

1. Promote the existing mandatory, globally unique JTI to primary key. Preserve its uniqueness while changing constraints. Reuse the backing unique index where supported and rehearse the DDL on 19c. Retain the grant FK and existing expiry index. The repository has no declared child FK targeting the old access-token PK. Check the target database for external dependencies too.
2. Add nullable REFRESH_GENERATION NUMBER(10,0) with the same bounds. Null identifies a standalone JWT, including every existing row. Zero links the original renewable JWT to R0. A1 links to R1. Add FK (GRANT_ID, REFRESH_GENERATION) to OAUTH_REFRESH_TOKEN and a unique key on that pair. The grant remains mandatory. A non-null generation must be between zero and 2,147,483,647.
3. Oracle enforces uniqueness of matching non-null components of a partially null composite key. Thus a given grant can have only one standalone row. Test this directly on Oracle. The writer must also prohibit mixing standalone and renewable rows for one grant. Reject inconsistent combinations during introspection. Never infer an exemption from a missing family when a generation is present.
4. Keep each JWT’s own expiry at most five minutes and at or before the family absolute ceiling. An already issued JWT can finish its bounded lifetime after idle expiry. Explicit family revocation invalidates all generations online immediately. Rotation alone allows a short overlap for requests in flight. Preserve existing per-JTI revocation reasons.

### D. Client publication and administrative audit

Extend [OAUTH_CLIENT_GRANT_TYPE](../../dezhban-grants/src/main/resources/db/changelog/grants/012a-native/sql/01-profiles.sql) with nullable REFRESH_IDLE_SECONDS and REFRESH_ABSOLUTE_SECONDS, both NUMBER(10,0). The existing composite PK already allows one row per grant type and registration. Extend CLIENT_NATIVE_MODE_CHK to admit refresh_token only in DELEGATED mode with NATIVE_CATEGORY null, preserving both original branches. Require both TTLs on that row, neither on any other. Use explicit null checks because Oracle accepts an UNKNOWN check result. No second enable flag or configurable token reuse switch.

**Suggested lab policy for review** is 900 seconds idle and 3,600 seconds absolute, with 300 ≤ idle ≤ absolute ≤ 3,600 seconds for this first profile. No default opt-in. The idle clock advances only on a successful rotation. It measures token renewal activity, which background requests can also generate. Enforce separate user-inactivity limits in the panel. Require the initial and renewed JWT to fit within the remaining absolute window. A reused login already past that window must reauthenticate before a renewable grant is issued. Cap expiry to the remaining whole seconds and reject an exhausted window. Never update AUTHENTICATED_AT during refresh.

[ClientPublisher](../../dezhban-clients/src/main/java/com/khesam/clients/provisioning/ClientPublisher.java) must publish the complete grant set and advance the registration revision atomically. [Registration](../../dezhban-clients/src/main/java/com/khesam/clients/domain/Registration.java) must reject incomplete combinations even after direct database edits. Require authorization_code, S256, a confidential Sokan backend using client_secret_basic and a supported JWT profile. Reject public Sokan, mobile, native extension, machine and partner configurations for this first release. A valid but disabled refresh feature must never accidentally issue credentials.

Widen [ADMIN_REVOCATION_TARGET_CHK](../../dezhban-grants/src/main/resources/db/changelog/grants/013-lifecycle/sql/02-keys.sql) to include FAMILY. Keep the existing one-row-per-grant operator audit and unique request ID. For renewable grants copy the family closure timestamp into the audit atomically, even when all access JWTs have expired. Keep the original CODE and ACCESS_TOKEN behavior for standalone grants.

## 2. Lifecycle rules that the schema must support

**Authentication, session, consent and renewal have different clocks.** An authenticated Tomcat session can help complete an authorization request. A refresh request comes from the client to the stateless token endpoint and carries no browser cookie. The original hardware authentication time still matters. Browser logout alone cannot reliably terminate a backend credential. The panel must revoke its family when the user explicitly signs out, clear its own session and discard local credentials. A consent disconnect invalidates all linked grants for that client and subject. An administrator can close one grant independently.

| Event | Proposed behavior |
|---|---|
| Initial code exchange | Authenticate client, verify S256 and callback, check eligible grant and live evidence. Consume code and insert family, R0 digest and A0 metadata atomically. Only explicitly enabled registrations receive a family. |
| Normal renewal | Authenticate the client again. Require the exact owning registration, revision, valid secret, unexpired family and current unspent token. Check original subject, factor, account and client cutoffs, permissions, audience, scopes and consent. Generate a fresh JTI and new refresh secret. |
| Requested scope | Initially support omitted scope or the exact original granted set. Reject duplicates, extra scopes and subset changes with the appropriate OAuth error. A new authorization can narrow access. Supporting per-token subsets later would need corresponding scope evidence for introspection. |
| Client or permissions change | Fail closed if the registration is disabled, retired or republished, factor revoked, account disabled, evidence too old, effective scopes reduced or the Phase 15 approval no longer applies. Never expand an existing grant after permissions increase. |
| Wrong client or unknown token | Fail without changing the owner’s state. Invalid client authentication yields invalid_client. Return invalid_grant for a failed grant check without revealing the owner, generation or expiry. |
| Confirmed replay | After authenticated ownership is established, a known spent digest on a live family closes it even if that predecessor’s own idle deadline passed. Commit REFRESH_REUSE and the replayed generation before returning invalid_grant. Preserve the first terminal cause. |
| Two concurrent requests for R0 | Exactly one rotation can commit. The loser sees spent R0 after locking and closes the family. The winner’s credentials can therefore already be inactive. |
| Lost response | A committed successor cannot be reconstructed from its digest. Require a fresh authorization after an ambiguous failure. Serialize renewals per family across backend instances and disable automatic transport retries. |
| Revocation | A valid owner presenting a refresh token for revocation closes the family. An access-token revocation targets that JTI only. Panel sign-out must target the refresh token. Administrative withdrawal and confirmed authorization-code replay close the whole family. |
| Outage or timeout | Return a temporary failure without publishing credentials. Roll back partial writes. An unavailable dependency alone cannot prove token reuse. |

**Strict rotation has a UX cost.** A racing legitimate retry can look exactly like theft. I recommend strict closure for this financial system. A general grace window would permit replay and returning the same new secret would require recoverable secret storage. A separate idempotency design would require approval.

### Consent must cover the longer lifetime

The [Phase 15 notice](15-walkthrough.md) describes one issuance by default. A remembered decision allows a future authorization request to bypass a prompt, while a refresh token extends one existing grant. The 30-day remember window gives no permission to refresh. Never upgrade existing grants or approvals in place.

For a consent-required renewable client require a **new explicit decision**, a versioned notice explaining background renewal, the maximum duration and how to disconnect. Bind it to the new registration revision. No silent reuse of earlier notices. Sokan still has no remember checkbox. Denying a later request leaves already issued grants governed by their own decisions. Disconnect still overrides all of them. For a registration explicitly exempt from consent, require a separate reviewed refresh opt-in.

Check [OAUTH_CONSENT_VALID_GRANT](../../dezhban-grants/src/main/resources/db/changelog/grants/015-consent/sql/06-views.sql) at issue, rotation and introspection. Extend [the management query](../../dezhban-grants/src/main/resources/grants/consent/outstanding.sql) so a customer can see a renewable grant even between JWTs. Present the renewal deadline separately from the remembered-consent deadline.

### Transaction boundaries and races

1. Resolve the incoming digest and verify the authenticated owner. Check for an already spent credential before treating a stale scope or expired predecessor as an ordinary failed refresh. Never revoke merely because a different client supplied a digest.
2. Perform slow certificate validation and candidate generation outside Oracle locks. Keep candidates in memory. An invalid or ambiguous result produces no success response.
3. For the browser grant, use a single lock order across rotation, replay, operator withdrawal and revocation. Acquire the authorization code first when needed, then the consent pair when linked, then the family, then the generation and JTI rows as needed. A path can skip locks but must never reverse this order. A disconnect locks just the pair. Keep the existing bounded waits. At first issuance the code lock protects creation of the unique family.
4. After any wait, read again in a separate statement under READ COMMITTED. Compare database time, live local authorization, the presented digest, version and current generation. Handle confirmed replay in a transaction whose commit survives the OAuth error. A trusted remote result must still be fresh. No network call under these locks.
5. For an eligible rotation, conditionally spend exactly one predecessor, insert the successor digest and JWT metadata, then advance CURRENT_GENERATION and VERSION with a conditional update. Roll back the entire transition if a row count, uniqueness check or policy check fails. Return credentials only after commit.
6. If withdrawal commits first, rotation fails. If rotation commits first, the next online check after withdrawal is inactive. [TokenActivity](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/TokenActivity.java) must include family closure in both reads around slow trust checks. An API request already accepted cannot be recalled. Offline signature verification can still accept an unexpired JWT.

## 3. Spring Security 7.2.0 and client choices

I checked the resolved spring-security-oauth2-authorization-server 7.2.0 JAR against the Phase 15 source. Spring provides protocol components, but enabling a grant in the database alone will not enable this endpoint.

- [OAuth2RefreshTokenGenerator](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/token/OAuth2RefreshTokenGenerator.java) skips an authorization-code grant for a public client authenticated with NONE. This is a framework default. OAuth allows public-client renewal subject to protections described in [RFC 9700 §4.14](https://www.rfc-editor.org/rfc/rfc9700#section-4.14).
- [IssuingConfiguration](../../dezhban-server/src/main/java/com/khesam/server/config/IssuingConfiguration.java) explicitly replaces the token endpoint converters and providers. [TokenAdmissionFilter](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/TokenAdmissionFilter.java) limits request shapes. [CodeExchangeProvider](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/CodeExchangeProvider.java) currently rejects a refresh token in the response. [CodeLookup](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/CodeLookup.java) reconstructs authorization codes only.
- Study the [refresh converter](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/web/authentication/OAuth2RefreshTokenAuthenticationConverter.java) and [refresh authentication provider](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/authentication/OAuth2RefreshTokenAuthenticationProvider.java). The provider checks client association, grant type, active refresh token and scopes, invokes DPoP verification when available, consults TokenSettings.isReuseRefreshTokens() and saves through the authorization service. Selecting rotation alone does not provide our historical spent-token lookup or Oracle concurrency guarantee.
- In 16B retain Spring’s converter and provider validation with a per-request adapter like [ProtocolAuthorization](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/ProtocolAuthorization.java). Resolve the submitted secret by digest, reconstruct trusted authorization state for that invocation, and stage the provider result. Dezhban owns replay handling and the final atomic write. The client must authenticate at every renewal. Reject duplicate parameters, query-string credentials and unexpected response scopes. See [RFC 6749 §6](https://www.rfc-editor.org/rfc/rfc6749#section-6) and [RFC 7009](https://www.rfc-editor.org/rfc/rfc7009).

### Why start with a confidential Sokan backend?

A backend can protect a client credential and keep the refresh secret outside browser JavaScript. That makes it possible to test the complete rotation and revocation path using existing client authentication. The risk is extending an administrator’s access beyond the last hardware interaction. Begin with a synthetic confidential registration in the lab. Keep real panel registrations disabled for renewal unless the business accepts the hardware reauthentication interval. If Sokan runs entirely in a browser, treat it as public and leave refresh disabled. Never place a client secret in the panel bundle.

### Mobile decision reserved for 16C

| Approach | Benefit | Cost |
|---|---|---|
| Rotation with opaque bearer refresh tokens | Smaller client change. Can detect a spent token. | A copied current secret can be used first. Requires deliberate public-client support. |
| DPoP with rotation | Binds use to proof of a private key. Preferred candidate for the first-party Android evaluation. | Requires key lifecycle, proof replay protection, token binding, client integration and changes to API verification. |
| Confidential backend | Keeps refresh credentials server-side. | Adds a service and requires an equally careful app-to-backend session and recovery design. |

Keep mobile renewal disabled until the separate review. For Android evaluate a dedicated non-exportable signing key distinct from the user-presence login credential. Requiring biometrics on every proof would interfere with unattended renewal. A key usable without biometrics proves possession, with no assurance of fresh user presence. DPoP alone proves neither app identity nor hardware backing. Retain the [installation trust requirements](12a-walkthrough.md). No shared secret belongs in an APK.

[RFC 9449](https://www.rfc-editor.org/rfc/rfc9449) requires the full proof lifecycle for DPoP-bound resources. Review proof freshness, unique identifiers, replay storage, authorization-code binding, key thumbprints, key loss and resource-server enforcement, including introspection confirmation data. The current [banking API](14-walkthrough.md) handles bearer tokens. Reserve binding fields and replay storage for that review. Third-party mobile remains disabled. Application providers can authenticate again with client credentials and receive no refresh token.

## 4. Migration, operations and approval boundary

**16A after approval** covers Oracle persistence, lifecycle transitions, client policy storage, compatibility changes to readers and maintenance, and tests. No web issuance during 16A. **16B** adds opt-in confidential-client issuance, revised notice, token exchange and revocation. **16C** evaluates mobile proof and API changes with its own database review. Each milestone has its own branch and approval gate.

### Migration order

1. Inventory registrations, external FK dependencies, code replay jobs, grant cleanup and current operator accounts. Rehearse on an isolated Oracle 19c PDB. Allow downtime for the access-token key change. Oracle DDL commits implicitly.
2. After 015-consent, use the Liquibase XML master with separate Oracle forward and rollback SQL files. Create family and generation tables, parent keys, child keys, checks and indexes. Add the nullable access-token link, migrate the primary key and verify historical JTI lookups and standalone uniqueness.
3. Extend the client grant-type checks and audit target, then apply runtime privileges. No old grant gets a family. No client receives refresh by default. Keep old writers drained until all compatible readers, operator jobs and cleanup scripts are installed.
4. DEZHBAN_APP needs SELECT and INSERT on both new tables. Limit UPDATE to consumption time on token history and the mutable version, generation, timestamp and closure fields on the family. No runtime deletes or digest edits. Update the separate [revoker grants](../../db/oracle/phase-13-operator-grants.sql) for family lookup and closure without exposing token digests. Review [publisher privileges](../../db/oracle/phase-10-publisher-grants.sql) for the extended grant row. Keep maintenance credentials separate.
5. Before any rollback DDL, refuse rollback if any family, generation, renewable JWT, refresh registration or FAMILY audit remains, or if duplicate grant IDs prevent restoring the old key. Quiesce writers and reverse the dependencies only for an empty feature. With retained evidence, stop issuance and roll forward while continuing introspection and revocation.

### Existing assumptions to change

- [GrantRevoker](../../dezhban-grants/src/main/java/com/khesam/grants/operations/GrantRevoker.java), [token locks](../../dezhban-grants/src/main/resources/grants/lifecycle/lock-token.sql) and [audit selection](../../dezhban-grants/src/main/resources/grants/lifecycle/audit.sql) assume one JWT per grant. Use a single family transition for renewable grants. Lock a specific JTI for individual revocation. Preserve idempotent operator requests.
- Extend [code replay handling](../../dezhban-grants/src/main/resources/grants/replay.sql) to terminate a family even after the initial JWT expires. Keep [online status](../../dezhban-grants/src/main/resources/grants/lifecycle/status.sql) keyed by JTI. Never filter invalid scopes and return a smaller active token.
- Limit [native enrollment evidence](../../dezhban-grants/src/main/resources/grants/native/password.sql) and the associated enrollment locks to the original standalone browser grant. A renewed JWT must never establish fresh password evidence.
- Replace the [Phase 12 cleanup assumptions](../../db/oracle/phase-12-expired-grants.sql) before enabling refresh. Keep the original code, grant, scopes, login evidence and all spent digests while a family can renew or a JWT can be active. Respect legal holds, consent evidence and operator audit. Purge in bounded locked batches after the agreed retention window, deleting JWT children before refresh generations, then family, code and other eligible grant rows. Keep historical decisions independent.
- Start unpartitioned. At 5,000 continuously active sessions renewing every four minutes, the illustrative steady workload is about 21 renewals per second and 1.8 million generations per day. Each adds two token rows plus indexes. Actual Sokan demand remains unmeasured. Measure peak bursts, rows retained and cleanup cost before proposing time partitions. A globally unique digest lookup makes local-only partition indexes difficult. Three million registered mobile users alone cannot size this store.

### Acceptance tests

- Migrate an empty PDB and a Phase 15 PDB with standalone JWTs. Check key uniqueness, runtime grants, migration reruns, empty rollback and refusal with retained state.
- Race two independent connections using one secret. Prove a single successor and committed family closure. Force a duplicate JTI and prove the predecessor remains unspent after rollback. Test a lost response and replay of an older generation.
- Exercise exact idle and absolute boundaries using database time, lock waits, original authentication age, stale client revisions, revoked factors, permission loss, consent withdrawal, operator races and wrong-client isolation.
- Verify old standalone, native and consent flows remain unchanged. Test a family with expired A0 and usable R0. Ensure cleanup preserves it. Verify revocation rejects every generation online while a different grant stays usable.
- In 16B repeat the banking journey through renewal, check the exact response and JWT scopes and verify no raw credentials reach logs or storage.

**Decision requested.** Approve the two-table family model, JTI primary key, per-client limits, strict rotation with family closure on confirmed reuse, short overlap of JWTs, and staged rollout beginning with an opt-in confidential Sokan backend. The proposed 15-minute idle and one-hour absolute limits are lab settings for review. Production activation and Android DPoP require separate decisions.
