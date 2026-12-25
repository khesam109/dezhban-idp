# Phase 12 · Authorization Code and S256 PKCE

**Approved database design · Oracle 19c · DEZHBAN**

See the [implementation walkthrough](12-walkthrough.md) and [migration](../../dezhban-grants/src/main/resources/db/changelog/grants/012-authorization-code). [Phase 11](11-walkthrough.md) ends at a local decision. This phase lets an approved client receive a real authorization code and exchange it once for a short-lived access JWT. Keep issuance off by default and isolated from the existing non-issuing lab.

## 1. Storage decision

I recommend **four tables and one read-only view** in the existing schema, owned by [dezhban-grants](../../dezhban-grants). Keep pending browser interactions in the existing bounded session. Make Oracle authoritative from the moment a code is issued. A client can redeem a code without the original browser, even after a server restart. No Redis dependency, second schema or change to the existing tables.

This brings a **small part of Phase 13 persistence forward**. Oracle must record code consumption and the resulting JWT together, even if the client loses the HTTP response. Code-only storage would lose that link. Phase 13 retains the broader grant lifecycle, administrative revocation and introspection work. Refresh tokens, consent, machine issuance, partner onboarding, resource-server deployment and OIDC stay outside this review.

| Record | Lifetime and purpose |
|---|---|
| Browser interaction | Per tab until completion or the original five-minute default deadline. Losing the session before issuance requires a new request. |
| Grant and its scopes | Immutable record of who delegated exactly which scopes to which client revision and audience. One grant per successful authorization, even when reusing a login. |
| Authorization code | Short-lived, one-use exchange credential. Recommend 90 seconds within the existing 1–300 second client policy. |
| Access token | A signed bearer JWT returned only to the redeemer. Recommend 300 seconds, with a five-minute ceiling in this first issuing profile. Retain its identity and lifecycle in Oracle. |

A 90-second code redeemed at second 89 can still produce a five-minute token. Deleting the code record at second 90 would lose the link needed to investigate reuse while that token is valid.

### Relationships

```text
OAUTH_CLIENT          1 ────── * OAUTH_GRANT * ────── 1 END_USER
LOGIN_SESSION_RESULT  1 ────── *      │
                                      ├── 1..32 OAUTH_GRANT_SCOPE * ── 1 OAUTH_SCOPE
                                      ├── 1     OAUTH_AUTHORIZATION_CODE
                                      └── 0..1  OAUTH_ACCESS_TOKEN

OAUTH_GRANT_EVIDENCE  reads grant → saved session result → successful login attempt
```

The two one-to-one children have different creation times, access rights and expiration rules. Keeping them separate avoids a partially populated token record for every abandoned code. The scope collection is a historical set of codes. It has no independent identity or mutable permission rules. A single serialized Spring object would make constraints, safe lookups and upgrades harder to review.

## 2. Physical model

Tables below follow declaration order. All values are mandatory unless marked optional. **UUID** means canonical lowercase VARCHAR2(36 CHAR), **instant** means TIMESTAMP(6) WITH TIME ZONE normalized to UTC at microsecond precision, and **digest** means RAW(32) with an exact 32-byte check. Use binary comparisons, named constraints and no cascading deletes. Keep shared fields first in SQL and last in any mapped entity, following the [foundation conventions](../decisions/001-foundation.md). These UUIDs identify distributed protocol records. The shared child keys avoid sequences and independent numeric IDs.

### OAUTH_GRANT

| Column | Type | Rule |
|---|---|---|
| ID | UUID | Primary key, the Spring authorization identifier. Distinct from the code, client and login attempt. |
| CREATED_AT | instant | Grant creation at code issuance. |
| CLIENT_REGISTRATION_ID | UUID | Internal registered client ID. The public client ID remains available through the immutable registration identity. |
| CLIENT_VERSION | NUMBER(19,0) | 0 through Long.MAX_VALUE. Snapshot of the approved registration revision. |
| ACCESS_MODE | VARCHAR2(12 CHAR) | Only DELEGATED. Composite FK with CLIENT_REGISTRATION_ID to OAUTH_CLIENT(ID, ACCESS_MODE). |
| SUBJECT | UUID | FK to the unique END_USER.SUBJECT. The stable public account identifier supplies the JWT subject. |
| LOGIN_ATTEMPT_ID | UUID | FK to LOGIN_SESSION_RESULT.ATTEMPT_ID. Many grants may refer to the same saved login. |
| AUTHENTICATED_AT | instant | From the server's factor proof, at or before CREATED_AT. Never refresh this time during session reuse. |
| LOGIN_MODE | VARCHAR2(12 CHAR) | INTERACTIVE or REUSED. Persist how this authorization obtained the proof. |
| RESOURCE_AUDIENCE | VARCHAR2(255 CHAR) | Exact nonblank approved API audience copied from the registration. |

Index (CLIENT_REGISTRATION_ID, ACCESS_MODE, CREATED_AT), (SUBJECT, CREATED_AT) and LOGIN_ATTEMPT_ID for parent maintenance and investigations. Reuse the [client keys](../../dezhban-clients/src/main/resources/db/changelog/clients/010-clients/sql/02-client-keys.sql) and [subject key](../../dezhban-identity/src/main/resources/db/changelog/identity/002-accounts/sql/06-account-constraints.sql). Keep historical access available through [ClientRegistry.identify](../../dezhban-clients/src/main/java/com/khesam/clients/api/ClientRegistry.java) after retirement. Historical lookup never permits issuance.

### OAUTH_GRANT_EVIDENCE

A foreign key to [LOGIN_SESSION_RESULT](../../dezhban-authentication/src/main/resources/db/changelog/authentication/006-browser/sql/02-constraints.sql) proves a row exists. A failed context save also has a row. Use a read-only projection patterned on [DEVICE_PASSWORD_PROOF](../../dezhban-authentication/src/main/resources/db/changelog/authentication/010a-device/sql/05-password-view.sql) to distinguish the outcomes without giving the web account general read access to login history.

- Join only grants to their saved session results and successful [login attempts](../../dezhban-authentication/src/main/resources/db/changelog/authentication/005-passwords/sql/06-attempt.sql). Require SAVED with CONTEXT_SAVED, SUCCESS, a non-null account and authenticator, and PASSWORD, WEBAUTHN or HARDWARE_TOKEN. Verify the account owns the factor and matches the grant subject and recorded method. For INTERACTIVE require the attempt's client ID to match the grant's client. REUSED may originate from a direct login or a different compatible client.
- Expose only GRANT_ID, USER_ID, AUTHENTICATOR_ID, METHOD and CORRELATION_ID. No source tags, usernames, failure history, passwords or session cookies. The immutable grant supplies the remaining proof fields. Require exactly one match before committing issuance and again at exchange. Check live status, cutoffs, trust and permissions separately.
- A saved login may support several grants. Retain the referenced audit rows at least as long as those grants. Never rewrite their original client attribution or manufacture a new attempt on reuse.

### OAUTH_GRANT_SCOPE

| Column | Type | Rule |
|---|---|---|
| GRANT_ID | UUID | FK to OAUTH_GRANT.ID. |
| SCOPE_CODE | VARCHAR2(128 CHAR) | Exact case-sensitive code. Composite primary key with GRANT_ID. |
| ACCESS_MODE | VARCHAR2(12 CHAR) | Only DELEGATED. Pair with SCOPE_CODE for the existing OAUTH_SCOPE(SCOPE_CODE, ACCESS_MODE) FK. |

Index (SCOPE_CODE, ACCESS_MODE, GRANT_ID). Enforce one to 32 distinct scopes in the grant transaction. Oracle row checks alone cannot count siblings. Retain the issued scope set even if an operator later removes a client-scope assignment. A foreign key to that mutable assignment would prevent withdrawal. Recheck the entire set against current permissions at exchange. Deny a changed or ineligible request instead of silently issuing fewer scopes.

### OAUTH_AUTHORIZATION_CODE

| Column | Type | Rule |
|---|---|---|
| GRANT_ID | UUID | Shared primary key and FK to OAUTH_GRANT.ID. Exactly one code per grant in Phase 12. |
| CREATED_AT | instant | Code issue time. |
| EXPIRES_AT | instant | Strictly after creation, at most 300 seconds later. Use the actual registered lifetime. |
| CONSUMED_AT | instant, optional | Set once by a successful exchange. At or after creation and strictly before expiry. |
| INVALIDATED_AT | instant, optional | Terminal cancellation of an unspent code, at or after creation. Mutually exclusive with CONSUMED_AT. |
| CODE_DIGEST | digest | Unique SHA-256 digest of the exact high-entropy opaque code returned by Spring. Indexed lookup without storing the redeemable value. |
| REDIRECT_URI | VARCHAR2(1000 CHAR) | Exact, nonblank, validated HTTPS callback from authorization. No normalization at exchange. |
| PKCE_CHALLENGE | digest | Decoded 32 bytes of the canonical S256 challenge. Re-encode as unpadded base64url for Spring. S256 is the only supported method. |

Index (EXPIRES_AT, GRANT_ID) for cleanup. The digest unique key already supports redemption. Derive expiry from time. No scheduled status update or optimistic version is needed. A conditional transition on an unspent, unexpired row decides the winner. The code digest serves a different purpose from the PKCE challenge. One locates the record and the other binds it to the initiating client's verifier. Neither is a human password.

### OAUTH_ACCESS_TOKEN

| Column | Type | Rule |
|---|---|---|
| GRANT_ID | UUID | Shared primary key and FK to OAUTH_GRANT.ID. At most one access token per grant until renewal is separately designed. |
| CREATED_AT | instant | Issuance time matching the JWT iat at whole-second precision. |
| EXPIRES_AT | instant | Matches exp, after creation and at most 300 seconds later. Reject registrations outside this profile before issuing a code. |
| REVOKED_AT | instant, optional | At or after creation. A confirmed code replay marks the result revoked. |
| JTI | UUID | Unique token identifier in the signed JWT. Distinct from the grant ID. |
| SIGNING_KEY_ID | VARCHAR2(128 CHAR) | Nonblank public key identifier used for verification and rotation investigations. |
| REVOCATION_REASON | VARCHAR2(24 CHAR), optional | Both revocation fields absent or both present with CODE_REUSE. Check nulls explicitly in Oracle. |

Index (EXPIRES_AT, GRANT_ID). Store neither the compact JWT nor its private key. The validated issuer and signed jti identify the record. A supplied jti alone is never authentication. The token inherits the exact scope set, subject, client and audience of its immutable grant. Renewal will require a separate migration to support more than one token per grant. No generic token payload or JSON settings column.

## 3. What the database must guarantee

### Before a code exists

Keep [Phase 11's per-tab, one-use continuation](../../dezhban-server/src/main/java/com/khesam/server/security/browser/LoginFlowStore.java) and the existing CSRF, session rotation and capacity limits. The issuing profile additionally retains the validated client state and S256 challenge in that server-side interaction until it is spent. The client creates fresh unpredictable state and a fresh verifier, keeps both locally and checks the returned state against its pending transaction. Dezhban returns the original state unchanged. Never store it in the grant. The verifier travels only in the TLS token request.

### Issue

After login or compatible session reuse, revalidate the registration revision, exact callback, subject, proof, account cutoff and all requested scopes. Let Spring authorize the request. One Oracle transaction must save the grant, confirm the evidence projection, save the scope set and persist the digest of Spring's generated code. Only after commit may the browser receive a redirect with the code and state. No arbitrary return URL or callback on an untrusted request. A failed commit returns no code. A lost redirect leaves an expiring unused code.

### Redeem

1. The client sends an HTTPS form POST to the token endpoint with the authorization code, identical redirect URI and verifier. Require the registered client authentication method and S256 for every client. Reject duplicate parameters, query credentials, unsupported grants, extra scope requests, missing verifiers and malformed verifier syntax. No browser cookie or session participates.
2. Spring looks up the authorization for PKCE and again during grant authentication. Reads are side-effect free. The incoming code can reconstruct the transient Spring code object after matching its digest. Resolve the persisted callback, client, challenge, exact scopes and principal evidence from controlled fields. Never serialize a security context into Oracle.
3. Before generating a candidate JWT, require the same authenticated registration and revision, still-valid proof, active user and authenticator, current scope eligibility and audience. Reuse the [live policy](../../dezhban-clients/src/main/java/com/khesam/clients/api/ClientPolicy.java). Do certificate and signing-service I/O outside the code row lock. Repeat local eligibility checks close to the write. A policy or external trust change after the last read cannot be atomically observed across services.
4. In a short transaction, claim the row by digest and grant ID, with both terminal times absent and the database clock strictly before expiry. Require exactly one changed row and insert the matching JWT metadata in the same commit. Lock the code row first with a bounded wait, then sample the database time in a separate statement so a wait cannot extend the deadline. Reject an already expired candidate JWT as well. A zero-row result cannot produce a token response. No raw bearer value leaves the server before commit.
5. A competing valid request can produce a candidate in memory. Only the winner can commit. Discard every losing candidate. A database or signing failure before commit leaves no usable response. On uncertain commit or a lost response the client starts a fresh authorization. Never return the first token a second time.

**Replay policy.** After verifying client binding, callback and verifier, a second presentation of a consumed code returns `invalid_grant`. Record CODE_REUSE and revoke the associated token in a transaction that survives the error response. Handle both an already consumed lookup and a race lost at the final write. Wrong credentials or a guessed code must never revoke another client's token. Avoid echoing raw values in errors. Rate-limit failures. The same replay policy may revoke the winner after a legitimate network retry, so clients must avoid parallel submissions and automatic retries.

**Revocation limit.** An API verifying the JWT offline can still accept it until expiry. A database flag cannot interrupt that path. Immediate enforcement requires an online status check or equivalent revocation distribution. Keep this release isolated from production traffic until that trade-off and the key lifecycle have been reviewed. Browser logout alone ends the session. It does not recall an issued code or bearer JWT. An account or client cutoff can block an outstanding exchange.

## 4. Spring Security 7.2.0 implications

The relevant behavior was checked against the resolved Spring Security 7.2.0 authorization server JAR managed by Boot 4.2.0. These source links are pinned to that release.

| Spring component | Storage consequence |
|---|---|
| [Authorization code request provider](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/authentication/OAuth2AuthorizationCodeRequestAuthenticationProvider.java) and [code generator](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/authentication/OAuth2AuthorizationCodeGenerator.java) | The provider generates a code and saves the authorization before returning success. The generator uses the registration lifetime and random URL-safe material. Keep the existing lab's issuance barrier intact. |
| [Public client](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/authentication/PublicClientAuthenticationProvider.java), [Basic client](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/authentication/ClientSecretAuthenticationProvider.java) and [verifier authenticator](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/authentication/CodeVerifierAuthenticator.java) | Client authentication may need the stored authorization request before grant redemption. Enforce verifier presence even on the confidential path. Preserve the [read-only secret rotation policy](10-clients.md). |
| [Authorization service](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/OAuth2AuthorizationService.java) and [exchange provider](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/authentication/OAuth2AuthorizationCodeAuthenticationProvider.java) | The SPI has lookup, save and remove operations. It has no atomic redemption operation. Spring can also save invalidations on error paths. Distinguish cancellation, success and verified replay explicitly. A read followed by an unconditional save permits double issuance. |
| [JWT generator](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/token/JwtGenerator.java) | Its default audience uses the client ID. Use the approved API audience, stable subject, explicit client_id, exact scope, issuer, iat, exp and unique jti. Require a signed access token with typ at+jwt and an explicit allowlisted key and algorithm. Exclude national ID, contacts, roles, credential identifiers and device evidence. |

Keep Spring integration in `server.security.authorization`. Use a narrowly scoped authorization service adapter and a guarded exchange provider around Spring's protocol handling. A digest-only store cannot reproduce the original bearer value by grant ID. Only the supported code lookup may rebuild a redeemable object using the presented code. Unsupported lookups, grant mutations and grant types must fail closed. Verify Spring's invalidation and replay branches against the real filter chain before enabling the profile.

The [existing module boundary](../../dezhban-server/src/test/java/com/khesam/ModuleBoundariesTest.java) stays intact. The server composes authentication, client and access APIs. The grants module owns its scalar facts, transaction boundaries and conditional Oracle writes. Keep SQL in separate resources. Explicit JDBC is appropriate for the affected-row guarantee and restricted column grants. No new cross-module JPA associations or dependency on browser classes in grants.

### Client boundaries

| Registration | Phase 12 policy |
|---|---|
| FIRST_PARTY_MOBILE | System browser, password or approved WebAuthn, verified app-claimed HTTPS callback, public client with no embedded secret and S256. |
| SOKAN | Hardware sign-in and S256. A confidential backend uses client_secret_basic. An explicitly public registration uses none. No automatic fallback or broad browser CORS permission. |
| APPLICATION_PROVIDER | Reject on both Phase 12 endpoints. Its separate client_credentials grant has no human, callback or PKCE code. |
| THIRD_PARTY_MOBILE | Keep disabled pending partner onboarding and consent. |

Require an active self-contained registration with explicit permission to skip consent. Fail closed for reference-token clients and unsupported lifetimes. Use one stable canonical issuer per schema and an externally provisioned signing key with a stable key ID. Preserve both across restarts. An issuer change requires draining outstanding codes and tokens. No production key material in source, database rows or fixtures. Require explicit verification-key distribution and rotation before deploying to APIs.

**Device enrollment remains separate.** A verified HTTPS return, state and S256 link a code to the transaction holding the verifier. They cannot establish that a specific approved installation generated the request. Preserve the [Phase 10A requirement](10a-device-bound.md) for a fresh interactive password, transaction-bound installation key and approved platform evidence. A valid JWT, a recent SSO session or possession of a verifier cannot enroll a phone. Keep the enrollment handoff closed pending its own binding review alongside [Phase 12A](../decisions/002-native-device-enrollment.md).

## 5. Migration, operations and approval criteria

The XML changelog lives under `db/changelog/grants/012-authorization-code` in the grants module, after 010a-device in the [master](../../dezhban-server/src/main/resources/db/changelog/db.changelog-master.xml). The existing [owner view privilege](../../db/oracle/phase-10a-grants.sql) is sufficient for the projection. No new DBA privilege is proposed.

1. Create the parent and three child tables. Apply primary, unique and check constraints, then foreign keys to the existing parents and grant. Add supporting indexes independently.
2. Create the read-only evidence view. Grant DEZHBAN_APP SELECT and INSERT on the new tables, SELECT on the view, and UPDATE only on the two terminal code columns and two token revocation columns. No runtime deletes, DDL, raw audit reads or changes to grant identity, scopes or token content.
3. Keep the profile disabled through migration. The migration includes separate Oracle scripts, XML changesets and rollback files. Oracle DDL commits implicitly. Roll back in reverse dependency order only on an empty installation. With issued records, disable issuance, preserve data and roll forward.
4. Retain the graph through the later of code and token expiry plus clock tolerance and the approved investigation window. For a disposable lab, propose 24 hours beyond that later expiry. Production retention and legal holds need an explicit policy. A maintenance account purges eligible graphs child-first in bounded batches. Preserve referenced login history. Start without partitioning. Size by daily authorization volume, scopes per grant and retention. Measure redo, cleanup time and index pressure before adding UTC range partitions. Three million registered users alone gives no write rate.

### Required evidence before acceptance

- Prove with the real Spring chain that the default profile and Phase 11 lab still issue nothing. Exercise password, WebAuthn, Sokan, compatible reuse, wrong population, consent-required registrations and excluded grants.
- Verify callback and state continuity across tabs, retries and session rotation. Verify signed claims, audience, issuer, key ID and expiry with an independent validator. Test a new cookie-free client after a restart.
- Against Oracle, race two valid exchanges on separate connections. Require one consumption, one token row and at most one successful response. Verify replay revocation persists despite the OAuth error. Test a deadline crossed while waiting, forced insert failure and loss of the HTTP response after commit.
- Reject mismatched clients, callbacks, PKCE inputs, changed registration versions, disabled accounts, stale factors, lost permissions and expired codes. Confirm that invalid proofs cannot revoke an unrelated token. Test unavailable hardware validation and signing services.
- Check runtime grants, audit visibility, missing evidence, null checks, cleanup and rollback guards on Oracle 19c. Inspect logs, proxy configuration and database rows for accidental code, state, verifier, client secret or bearer retention.

**Approved scope.** Four tables and a view, limited durable grant storage, opt-in JWT-only exchange with a five-minute ceiling and the replay policy. Production rollout, enrollment binding, refresh and broader token management remain separate decisions.

Relevant standards include [authorization code exchange and reuse](https://www.rfc-editor.org/rfc/rfc6749#section-4.1), [S256 verification](https://www.rfc-editor.org/rfc/rfc7636#section-4.6), [native app redirects](https://www.rfc-editor.org/rfc/rfc8252#section-7.2), [JWT access token profile](https://www.rfc-editor.org/rfc/rfc9068#section-2) and [OAuth security best current practice](https://www.rfc-editor.org/rfc/rfc9700).
