# Phase 13 · Can the API still use this token?

A mobile customer signs in, receives a five-minute JWT and closes the browser. One minute later the bank withdraws the grant. The JWT still has four minutes left and a valid signature. How can the payments API learn about the withdrawal before allowing another payment?

**The API asks Dezhban on every protected request.** Online introspection adds a current authorization decision to the signature check. A revocation committed before the check becomes visible on the primary database. The API must still check the operation's required scopes and its own business rules. A request already in flight may have passed the check.

Read the [approved design and data model](13-grant-lifecycle.md) for the schema rationale. The server implements the two protocol routes and an offline operator action. Resource-server integration and enforcement in the bank's APIs belong to Phase 14.

## 1. Follow the three identities

| Identity | Example | How it is established |
|---|---|---|
| Customer | Opaque UUID in `sub` | Browser or native authentication at grant issuance |
| Issuing client | Bank's public mobile registration in `client_id` | Original grant with PKCE or [verified installation and device proof](12a-walkthrough.md) |
| Calling API | `rs-payments-v2` | Dedicated expiring Basic credential mapped to exactly one audience |

The mobile app presents its bearer token to the API. Only the API has the introspection secret. An API credential never goes in the APK. The four OAuth client categories stay unchanged. Sokan's confidential client secret serves a different purpose and cannot query token status.

```text
Mobile app           Payments API            Dezhban                      Oracle primary
    | Bearer JWT          |                       |                             |
    |-------------------->|                       |                             |
    |                     | POST /oauth2/introspect                             |
    |                     | Basic API credential  |                             |
    |                     | token=<compact JWT>   |                             |
    |                     |---------------------->| authenticate API ---------->|
    |                     |                       | verify JWT locally          |
    |                     |                       | find verified JTI --------->|
    |                     |                       | check original evidence,    |
    |                     |                       | current trust and policy    |
    |                     |                       | recheck token and caller -->|
    |                     |<----------------------|                             |
    |                     | require active, intended audience and scopes         |
    |<--------------------| enforce operation-specific business rules          |
```

The browser's session cookie never enters this exchange. Closing a browser, logging out, disabling a single credential and withdrawing a grant each have different effects. Logout ends a session. Factor withdrawal affects grants backed by that factor when checked online. Grant withdrawal permanently cancels one pending code or revokes the associated token. It leaves other grants and enrolled devices intact.

## 2. Trace the Spring Security 7.2 request

Start in [LifecycleConfiguration](../../dezhban-server/src/main/java/com/khesam/server/config/LifecycleConfiguration.java). Spring's FilterChainProxy selects the first matching chain. Each new chain matches one POST path. The earlier [exchange chain](../../dezhban-server/src/main/java/com/khesam/server/config/IssuingConfiguration.java) continues to own /oauth2/token. The browser continues to use CSRF protection and a saved SecurityContext. The new paths are stateless, have no request cache and reject cookies.

1. [LifecycleAdmissionFilter](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/LifecycleAdmissionFilter.java) requires direct HTTPS on the configured issuer origin, one Basic header, a known body length of 1–16,384 bytes and form encoding. Send one `token` and optionally one `token_type_hint`. No query string, duplicate fields, body credentials or chunked requests. Responses are marked no-store. Never put tokens in URLs.
2. Spring's [client authentication filter](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/web/OAuth2ClientAuthenticationFilter.java) invokes the Basic converter. On introspection, [IntrospectionProvider.callerAuthentication](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/IntrospectionProvider.java) authenticates the API with [OracleIntrospectors](../../dezhban-clients/src/main/java/com/khesam/clients/data/OracleIntrospectors.java). The request's authenticated principal represents the API. There is no fallback to the OAuth client repository.
3. Spring's [introspection filter](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/web/OAuth2TokenIntrospectionEndpointFilter.java) converts the form into a second Authentication object. Its principal is the API. Its token is the bearer under examination. The Dezhban provider replaces the default provider for this endpoint. The original [code lookup](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/CodeLookup.java) only understands authorization codes. A generic active flag would also miss audience and current policy checks.
4. [AccessTokenVerifier](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/AccessTokenVerifier.java) accepts the issuer's own compact RS256 access JWT profile. It checks encoding, header, local key, signature, issuer, time limits, canonical JTI and exact audience before querying grants. A JTI alone proves nothing. A JWT cannot supply a key URL. Compare the signed subject, client, audience, complete sorted scopes, key ID and timestamps with the stored issuance. Never send the bearer to SQL.
5. [OracleTokenLifecycle](../../dezhban-grants/src/main/java/com/khesam/grants/data/OracleTokenLifecycle.java) reads [one projection](../../dezhban-grants/src/main/resources/grants/lifecycle/status.sql) using the unique JTI. Browser evidence requires a consumed code and successful session save. Reused logins may originate at a different client. Native evidence links a successful device attempt and has no code. Exactly one evidence path must match. Database time must precede token expiry.
6. [TokenActivity](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/TokenActivity.java) checks the original authentication method. Hardware certificates require a fresh [trust decision](../../dezhban-authentication/src/main/java/com/khesam/authentication/application/HardwareLogin.java). WebAuthn rechecks the credential trust policy. Native checks include the approved [device profile and trust anchor](../../dezhban-authentication/src/main/java/com/khesam/authentication/application/DeviceService.java), registration and key version. No database lock is held during remote validation. The account, factor, client registration, revision, cutoffs and [effective scopes](../../dezhban-access/src/main/resources/access/effective-access.sql) must still permit the whole grant. Losing one scope denies the entire token. Restoring eligibility can make it usable again before expiry. Use revocation for permanent withdrawal.
7. Read token state again after the slow path and recheck the caller. Spring writes the [RFC 7662 response](https://www.rfc-editor.org/rfc/rfc7662#section-2.2). The active response contains only `active`, `token_type`, `sub`, `client_id`, `aud`, `iss`, `scope`, `iat`, `exp` and `jti`. Separate reads reduce the race window. They cannot provide an atomic transaction spanning Dezhban and the business API.

| Introspection result | Interpretation and API action |
|---|---|
| 200 with active true | Validate expected issuer, audience, time and required scopes. Apply API policy. |
| 200 with only `{"active":false}` | Deny. Unknown, malformed, expired, wrong-audience, revoked and ineligible credentials disclose the same information. |
| 400, 401 or 403 | Deny. Check the API request, HTTPS origin and service credentials. A 401 here concerns the API's identity. |
| 429 | Deny, honor Retry-After and investigate load or caller budgets. |
| 503, timeout, malformed response or network failure | Deny the operation. Treat it as service unavailability. Never fall back to accepting an offline signature or caching an earlier success. |

## 3. Withdraw a grant

**Confidential Sokan client.** With the optional route enabled, send a form POST to /oauth2/revoke using the registered client_secret_basic credential and the full access JWT. Spring's [revocation filter](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/web/OAuth2TokenRevocationEndpointFilter.java) delegates to [ClientRevocationProvider](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/ClientRevocationProvider.java). The client must own the verified issuance. A live token from another registration is denied. Unknown and already revoked tokens receive the same empty 200 as a successful withdrawal, following [RFC 7009](https://www.rfc-editor.org/rfc/rfc7009#section-2.2). The [conditional update](../../dezhban-grants/src/main/resources/grants/lifecycle/client-token.sql) rechecks the caller after locking. A client can withdraw its token even if the user's permissions have changed or a trust service is down. No public mobile self-revocation is enabled.

**Operator.** Use [GrantRevoker](../../dezhban-grants/src/main/java/com/khesam/grants/operations/GrantRevoker.java) in a restricted offline job with a named database login. Supply the grant UUID, a fresh operation UUID and a reason. Keep that operation UUID for retries. Oracle supplies the actor using USER. Record the authenticated requester, authorization, ticket and job outcome separately in the protected operations audit, including denials, failures and no-ops. The library records successful transitions in Oracle. It supplies no operator UI or job authorization system.

| Starting state | Under the lock |
|---|---|
| Unspent live code | Set INVALIDATED_AT and audit CODE. A later redemption cannot consume it. |
| Consumed code | Keep CONSUMED_AT. Follow the token even if the code expired while waiting. |
| Device grant | Lock its access token directly. |
| Expired browser token within a live enrollment window | [Cancel the remaining enrollment authority](../../dezhban-grants/src/main/resources/grants/lifecycle/admin-token.sql). A claimed challenge cannot prove the device was enrolled. A completed enrollment needs separate device removal. |
| Prior terminal cause or ordinary expiry | Preserve the first cause. A new request returns NO_CHANGE. |

Compare [redemption](../../dezhban-grants/src/main/java/com/khesam/grants/data/OracleGrantStore.java) and the [revocation SQL](../../dezhban-grants/src/main/resources/grants/lifecycle). Both start with the browser code lock. Revocation then locks the token if needed. Each lock waits at most three seconds. The following statement samples database time after the wait. Pending enrollment [locks the same token](../../dezhban-grants/src/main/resources/grants/native/lock-enrollment.sql) and [checks it again](../../dezhban-grants/src/main/resources/grants/native/current-enrollment.sql) before committing. A withdrawal that wins this race prevents confirmation.

The [audit insert](../../dezhban-grants/src/main/resources/grants/lifecycle/audit.sql) copies the exact child timestamp. If it fails, the terminal update rolls back. Successful first withdrawal returns REVOKED. An exact committed retry returns ALREADY_APPLIED. A conflicting request ID fails. An absent grant returns NOT_FOUND. A missing mandatory child, lock timeout or database failure requires investigation or a bounded retry with the same request ID. Never report success after an uncertain commit.

## 4. Configure and operate the server

### Migration and identities

1. Use a disposable Oracle 19c PDB first. Follow the [owner and runtime setup](../../README.md#connect-to-oracle-19c). Apply the [XML master](../../dezhban-server/src/main/resources/db/changelog/db.changelog-master.xml) through the migration process. Do not separately execute its SQL files. The [clients changelog](../../dezhban-clients/src/main/resources/db/changelog/clients/013-introspectors/changelog.xml) creates the registry, constraints and a read-only projection of existing client IDs for collision checks. The provisioner needs no client password hashes. The [grants changelog](../../dezhban-grants/src/main/resources/db/changelog/grants/013-lifecycle/changelog.xml) creates the audit table and constraints, widens the terminal reason check and grants registry SELECT to DEZHBAN_APP. Existing token rows remain unchanged.
2. The DBA creates DEZHBAN_RS_PROVISION and DEZHBAN_REVOKER roles separately and applies the [offline grants](../../db/oracle/phase-13-operator-grants.sql). Assign them to distinct named accounts. Never grant them to the application. Use individual sessions for attribution. Restrict direct SQL, audit privileged DML and protect job execution. Column grants alone cannot enforce the job's one-way state transitions. The web account cannot insert administrative evidence.
3. In the provisioning job, construct [IntrospectorPublisher](../../dezhban-clients/src/main/java/com/khesam/clients/provisioning/IntrospectorPublisher.java) with the provisioner DataSource. Call `provision(id, audience, expires)` with a new reserved `rs-` ID, exact grant audience and finite UTC expiry. Use a dedicated auto-commit connection or finish the surrounding transaction before releasing the credential. Deliver the returned secret once through a secret manager. Store no plaintext copy in configuration files or logs. If delivery fails, disable the ID and issue another. Rotate by provisioning a second ID for the same audience, switching callers and calling `disable(oldId)` after a short overlap. Never recycle IDs.
4. [ServiceSecret](../../dezhban-clients/src/main/java/com/khesam/clients/domain/ServiceSecret.java) hashes a canonical encoding of 32 random bytes. A fast digest is appropriate because the service generates every secret at high entropy. Human passwords still require adaptive hashing. Neither registry entries nor operator actions should appear in customer-facing audit details.

### Profiles and keys

Apply the [Phase 12 signing and direct HTTPS setup](12-walkthrough.md). Keep issuer and database time synchronized. Use one immutable issuer per schema while tokens can be active. Select the existing authentication profiles needed for the issued grants. The [Android deployment prerequisites](12a-walkthrough.md) still apply.

| Configuration | Effect |
|---|---|
| `spring.profiles.active=authorization-code,token-lifecycle` | Enables the issuing endpoints and online introspection. Add the relevant hardware, WebAuthn or native profiles when required. |
| `dezhban.lifecycle.client-revocation=true` | Additionally exposes confidential Sokan withdrawal. Off by default. |
| `dezhban.authorization.previous-key-ids=jwt-v1,jwt-v2` | Optional comma-separated previous public certificate aliases in the signing PKCS12. No spaces or duplicate aliases. The active key keeps its own key ID. |
| `dezhban.lifecycle.source-per-minute` and `dezhban.lifecycle.caller-per-minute` | Independent introspection limits. Both default to 6,000 per process per minute. |
| `dezhban.lifecycle.revocations-per-minute` | Revocation limit per source and separately per authenticated client. Defaults to 60 per process per minute. |

Rotate before certificate expiry. Prepare the new public verification key on every validator before issuing with it. Keep each previous signing certificate as a certificate-only entry under its original kid through the last possible expiry, then remove it. Reload configuration when changing the store. A compromised key requires prompt removal and incident handling. Never follow token-supplied key locations. Disabling a route or changing the verifier cannot invalidate an offline verifier's local key cache.

### Capacity and failure handling

Three million registered customers tell us little about the number of online checks per second. Measure protected API calls, including retries. For example, 5,000 active users making one protected call every ten seconds produce about **500 checks per second**, even if nobody is logging in. A single API identity would hit the default 6,000-request minute budget after 12 seconds at that rate. These defaults are lab limits. Size both budgets from measured traffic and account for shared source addresses. The [local limiter](../../dezhban-server/src/main/java/com/khesam/server/security/browser/BrowserThrottle.java) has fixed minute windows and resets on restart. Enforce deployment-wide admission at the infrastructure boundary.

Use the primary Oracle service. Measure database round trips, pool waits, signature CPU, external certificate latency and p95/p99 end-to-end time under burst and sustained load. Each successful check includes two credential reads, two grant projections and live policy queries. Reuse TLS connections, restrict network exposure, bound connection and response times, limit retries and shed overload. No positive-result cache is enabled. Caching introduces a window in which withdrawal can be missed. Never log Authorization headers, request bodies, raw JWTs, signing material, SQL bind values or customer identifiers. Monitor aggregate rates for inactive decisions, caller failures, throttling, lock waits and dependency outages.

### Retention and rollback

Use the [updated owner-only cleanup](../../db/oracle/phase-12-expired-grants.sql) only after migration. It excludes held grants and linked enrollment flows before deleting children. Review linked attempts and challenge retention together. The example's 24-hour limit applies only to the lab. Do not purge administrative evidence to make a rollback pass.

Prefer disabling the optional routes and rolling forward. For a clean rollback stop all writers, drain traffic and check the [rollback guard](../../dezhban-grants/src/main/resources/db/changelog/grants/013-lifecycle/rollback/guard.sql) before any DDL. It refuses to discard provisioned identities, operator history or new terminal reasons. Remove optional [role grants](../../db/oracle/phase-13-operator-revoke.sql) if installed. With the reviewed 012a baseline immediately preceding this migration, undo the seven Phase 13 changesets in reverse order through Liquibase. Oracle DDL commits implicitly. Rehearse on an isolated copy and keep a recovery plan. Restore the matching maintenance script along with the application version.

## 5. Test and debug

Run with Java 25 and Maven 3.9.x from the repository root.

```sh
mvn -pl dezhban-server -am test -Dtest=NativeHttpsTest,AccessTokenVerifierTest,LifecycleAdmissionTest -Dsurefire.failIfNoSpecifiedTests=false
mvn clean verify
```

| Breakpoint or test | What to observe |
|---|---|
| [NativeHttpsTest](../../dezhban-server/src/test/java/com/khesam/server/security/browser/NativeHttpsTest.java) | Embedded HTTPS Tomcat, disposable signing keys and selected SQL on H2. Change scope eligibility, client revision, cutoff and device version. Watch the same token become inactive. A synthetic Sokan grant with no hardware service produces an expected sanitized 503 and can still be withdrawn. |
| [NativeLab.lifecycle](../../dezhban-server/src/test/java/com/khesam/server/security/browser/NativeLab.java) | Step over the two simultaneous requests with one operation UUID. Expect one successful transition and one retry. Check the original signature again and observe only active false online. The independent device token survives withdrawal of the browser grant. |
| [NativeLab.raceRedemption](../../dezhban-server/src/test/java/com/khesam/server/security/browser/NativeLab.java) | Compare cancellation first, exchange first and a simultaneous attempt. Check [the terminal-state assertion](../../dezhban-server/src/test/resources/oracle/grants/terminal.sql). A forced local audit failure preserves the unspent code. Replaying a consumed code preserves the original revocation cause. |
| [AccessTokenVerifierTest](../../dezhban-server/src/test/java/com/khesam/server/security/authorization/AccessTokenVerifierTest.java) | Wrong key, issuer, audience and time fail before any grant lookup. An old approved key can verify a live issuance. Even a trusted signature cannot change stored scopes or identity. |
| [LifecycleAdmissionTest](../../dezhban-server/src/test/java/com/khesam/server/security/authorization/LifecycleAdmissionTest.java) | Check TLS, cookies, multiple fields, request size, independent budgets and absence of sessions. |
| [SecurityBaselineTest](../../dezhban-server/src/test/java/com/khesam/SecurityBaselineTest.java) and [AuthorizationLabTest](../../dezhban-server/src/test/java/com/khesam/AuthorizationLabTest.java) | Both routes stay closed without deliberate activation. |

For a [dedicated test PDB](../../README.md#3-run-the-oracle-integration-test) with test-only owner and runtime credentials, run the opt-in suite.

```sh
mvn -pl dezhban-server -am -Poracle-it -Dit.test=OracleNativeIT,OracleHardwareIT verify
```

[OracleNativeIT](../../dezhban-server/src/test/java/com/khesam/server/security/browser/OracleNativeIT.java) uses the real migration and client registration with synthetic Android proof. [OracleHardwareIT](../../dezhban-server/src/test/java/com/khesam/server/security/browser/OracleHardwareIT.java) uses a test company CA, HTTPS validator and confidential Sokan client. The tests use the disposable owner connection for operator setup. They cannot validate the deployed roles, actual handset evidence or company services.

Before rollout, independently test clean installation, upgrade with existing 012a grants, clean rollback and refusal with retained state. Run both jobs under the named least-privilege accounts. Verify runtime denial of audit writes, grant retention, database time boundaries, concurrent enrollment and revocation, actual Oracle execution plans and behavior during a primary outage. Check application, proxy, APM and database logs for sensitive data. Test fail-closed behavior in each consuming API before enabling production traffic.
