# Phase 12 · From a saved browser login to a signed access token

Start with [the approved design](12-authorization-code.md). Imagine a customer signing in on the bank's site, returning to the mobile app and immediately closing the browser. The app can still redeem the code. Dezhban can even restart between those events. The important boundary is the **first Oracle commit**, when a pending browser interaction becomes a durable grant with one redeemable code.

This release is for an isolated HTTPS environment. It issues genuine bearer tokens. Keep it separate from production clients, keys, API audiences and accounts. The default profile and the [Phase 11 lab](11-walkthrough.md) still issue nothing.

## 1. Follow the real exchange first

Use Java 25 and Maven 3.9.x. These tests run without Oracle.

```sh
mvn -pl dezhban-server -am -Dtest=IssuingPolicyTest,TokenAdmissionTest,AuthorizationLabTest,BrowserFlowTest,SecurityBaselineTest -Dsurefire.failIfNoSpecifiedTests=false test
```

For the complete exercise provision a [disposable Oracle PDB](../../README.md#3-run-the-oracle-integration-test) and supply its test URL, owner and runtime credentials. The tests commit synthetic clients, accounts, assignments, grants and token metadata. The JDK must include keytool.

```sh
mvn -pl dezhban-server -am -Poracle-it -Dit.test=OracleCodeIT,OracleWebAuthnIT,OracleHardwareIT verify
```

Open [OracleCodeIT.passwordGrant](../../dezhban-server/src/test/java/com/khesam/server/security/browser/OracleCodeIT.java) beside [HttpsCodeLab](../../dezhban-server/src/test/java/com/khesam/server/security/browser/HttpsCodeLab.java). Two independent HTTPS clients simulate the browser and the app. The test stops at the Location header instead of contacting the example callback. It checks state, submits the returned code without cookies, verifies the signature with a separately loaded public key and compares the JWT ID with Oracle. The [fixture](../../dezhban-server/src/test/java/com/khesam/server/security/browser/AuthorizationFixture.java) uses the RFC 7636 verifier and challenge for repeatability. A real app must generate a fresh high-entropy verifier and unrelated unpredictable state for each transaction.

### Request sequence

```text
App         Keep state and verifier locally. Open the system browser with the S256 challenge.
Browser     GET /oauth2/authorize → 303 to a local form or a compatible session continuation
Browser     POST /login, /webauthn/login or /sokan/login if needed → rotated session
Browser     GET /authorization/result?flow=… → spend continuation and recheck delegation
Oracle      Commit grant, scope snapshot and code digest
Browser     303 to the exact registered HTTPS callback with code and original state
App         Match callback and state to one outstanding transaction
App         POST /oauth2/token with code, identical redirect URI and verifier
Oracle      Commit one code consumption and one JWT record together
App         Receive the signed access token over TLS
```

The client must reject unsolicited callbacks and mismatched or repeated state. Verify control of app-claimed HTTPS links on each platform. State correlates the return. S256 demonstrates possession of the verifier. Neither establishes the identity of an installed app. Preserve the [separate native enrollment rules](../decisions/002-native-device-enrollment.md).

| Token request field | Public native app | Confidential Sokan backend |
|---|---|---|
| grant_type | authorization_code | authorization_code |
| client_id | Required once in the form | Supplied through HTTP Basic only |
| code, redirect_uri | Returned code and exact original callback | Same |
| code_verifier | Required, 43–128 unreserved ASCII characters | Required even with a client secret |
| Authorization header | Absent | HTTP Basic using the registered client credential |

Use an application/x-www-form-urlencoded POST with a known content length up to 8 KiB. No query parameters, duplicate fields, extra scopes or secret in the body. Public Sokan registrations use the public method, still with hardware login. This server does not enable cross-origin browser token requests. A confidential backend keeps panel tokens out of JavaScript. Application providers and partner mobile clients remain excluded.

## 2. Debug Spring Security 7.2.0

Spring's [FilterChainProxy](https://docs.spring.io/spring-security/reference/7.2/servlet/architecture.html) chooses one chain per request. There are four chains in the issuing profile. The order number chooses a chain. The filters within it have their own order.

| Order | Request | What to inspect |
|---|---|---|
| 4 | HTTPS POST /oauth2/token | [IssuingConfiguration](../../dezhban-server/src/main/java/com/khesam/server/config/IssuingConfiguration.java) installs a stateless SAS chain with a strict form filter, two client methods and one guarded grant provider. |
| 5 | HTTPS GET /oauth2/authorize | [AuthorizationServerConfiguration](../../dezhban-server/src/main/java/com/khesam/server/config/AuthorizationServerConfiguration.java) still stops after pre-validation. Its noGrants and noTokens guards prevent a second path to issuance. |
| 10 | Browser forms, local result and logout | [BrowserSecurityConfiguration](../../dezhban-server/src/main/java/com/khesam/server/config/BrowserSecurityConfiguration.java) retains CSRF, explicit context saving and session fixation protection. |
| Last | Everything else | [SecurityConfiguration](../../dezhban-server/src/main/java/com/khesam/server/config/SecurityConfiguration.java) denies unexposed endpoints, including metadata, JWKS and introspection. |

### Stop A · Why is there still a local result URL?

Inspect [AuthorizationRequestPolicy.validate](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/AuthorizationRequestPolicy.java). Phase 11 discards state and the challenge. The issuing profile preserves just those extra values in the server-side [AuthorizationFlow](../../dezhban-server/src/main/java/com/khesam/server/security/browser/AuthorizationFlow.java). The verifier remains with the client. A callback with preexisting OAuth response field names is refused. Reference tokens, consent-required registrations and lifetimes over 300 seconds are ineligible.

Follow [LoginFlowStore](../../dezhban-server/src/main/java/com/khesam/server/security/browser/LoginFlowStore.java) through claim, publication and consumption. A retry stays bound to its original client. The winning login clears competing forms. Reuse preserves the original attempt and authentication time. The [result controller](../../dezhban-server/src/main/java/com/khesam/server/web/AuthorizationLabController.java) consumes the reference exactly once before checking [live delegation](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/DelegationDecision.java). Failure has no client redirect. This prevents a second navigation from issuing another code.

### Stop B · Where does Spring generate the code?

[CodeIssuer.issue](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/CodeIssuer.java) builds a fresh Spring request from the consumed server-side values and current browser principal. It lets [Spring's request provider](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/authentication/OAuth2AuthorizationCodeRequestAuthenticationProvider.java) validate again and use the registered code lifetime. A change to the client revision aborts issuance. The browser chain runs outside SAS's endpoint context filter, so CodeIssuer temporarily installs the explicit issuer context and restores the previous thread state in a finally block.

Set a breakpoint on [ProtocolAuthorization.save](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/ProtocolAuthorization.java). This tiny adapter is created per provider invocation. It stages a single Spring result until the provider returns successfully. It cannot serve requests from another thread or act as a grant cache. Spring can also call save during an error path. Treating every save as a successful exchange would be unsafe. Consent storage is unused because the registry rejects registrations requiring a prompt.

[OracleGrantStore.issue](../../dezhban-grants/src/main/java/com/khesam/grants/data/OracleGrantStore.java) writes the [grant](../../dezhban-grants/src/main/resources/grants/issue.sql), [scope collection](../../dezhban-grants/src/main/resources/grants/scope.sql) and [code digest](../../dezhban-grants/src/main/resources/grants/code.sql) in one transaction. Reading through the evidence projection proves the exact saved login is present. A failed save, different factor or client substitution rolls back the transaction. Only then can the controller send the callback. A lost redirect leaves an expiring unused code.

### Stop C · Why is the code looked up twice?

Follow [TokenAdmissionFilter](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/TokenAdmissionFilter.java) into [Spring's client authentication filter](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/web/OAuth2ClientAuthenticationFilter.java). The authenticated principal at this point is the client. For a public client the identifier is public. Spring's [CodeVerifierAuthenticator](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/authentication/CodeVerifierAuthenticator.java) retrieves the original challenge and verifies the submitted verifier. The confidential path also checks the operator-managed bcrypt verifier. Both paths require S256 here.

[CodeLookup](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/CodeLookup.java) performs a [digest lookup](../../dezhban-grants/src/main/resources/grants/find.sql) and reconstructs only the Spring fields this grant needs. The submitted code supplies the raw value transiently. A database ID cannot recover it. The principal from the evidence view represents the original human, with its original factor timestamp. The token endpoint never writes that principal to a browser session.

The second lookup belongs to [CodeExchangeProvider](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/CodeExchangeProvider.java). It checks client identity and callback before classifying a replay. It rechecks active registration, revision, audience, account, factor and effective scopes for a new exchange. It then delegates protocol processing to [Spring's code exchange provider](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/authentication/OAuth2AuthorizationCodeAuthenticationProvider.java). Both reads must be harmless. Consuming the code on the first read would make the second read see a spent code.

### Stop D · Does a signed JWT mean the exchange succeeded?

[JwtGenerator](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/token/JwtGenerator.java) signs a candidate before Oracle takes the code lock. Inspect only synthetic test claims. The customizer sets typ to at+jwt, selects the configured RSA key ID, uses the registered API audience and keeps the public client ID in client_id. The stable account UUID is sub. The scope claim is a space-delimited set. The response carries no refresh or ID token. The signing certificate must cover the token lifetime.

At [redeem](../../dezhban-grants/src/main/java/com/khesam/grants/data/OracleGrantStore.java), pause two simultaneous requests just before the [bounded lock](../../dezhban-grants/src/main/resources/grants/lock.sql). The [conditional update](../../dezhban-grants/src/main/resources/grants/consume.sql) samples Oracle time after waiting. The winner must insert [JWT metadata](../../dezhban-grants/src/main/resources/grants/token.sql) in the same transaction. An insert failure rolls back consumption. The losing request discards its candidate. A [verified replay](../../dezhban-grants/src/main/resources/grants/replay.sql) commits revocation before the outer provider raises invalid_grant. The explicit transaction boundary matters because throwing inside that transaction could undo revocation.

| Event | Client outcome | Durable result |
|---|---|---|
| Wrong verifier, wrong client or wrong callback | Rejected | No new consumption or revocation |
| Signing or metadata failure before commit | No access token delivered | No committed exchange |
| Lost response after commit | Start a new authorization | The existing code is spent |
| Verified second redemption | invalid_grant | Original token marked CODE_REUSE, including a racing valid retry |
| Browser logout | Local session ends | An existing code or JWT retains its independent lifetime |

Do not automatically retry exchanges. Oracle cannot retract a bearer JWT held by an offline API. The replay marker will matter to future online checks. Current policy checks apply at their last read. A concurrent permission change or an external certificate decision cannot be part of a global atomic snapshot.

## 3. Migrate and run safely

Follow [the DBA and account instructions](../../README.md#connect-to-oracle-19c). Keep the Phase 10A CREATE VIEW privilege for the owner. The [master changelog](../../dezhban-server/src/main/resources/db/changelog/db.changelog-master.xml) applies [012-authorization-code](../../dezhban-grants/src/main/resources/db/changelog/grants/012-authorization-code/changelog.xml) immediately after 010a-device. The five changesets need no data backfill. Run the migrator separately, twice on a disposable PDB. The second pass should have zero pending changes.

| Order | Oracle scripts | Reason |
|---|---|---|
| 1 | [Tables](../../dezhban-grants/src/main/resources/db/changelog/grants/012-authorization-code/sql/01-tables.sql) | One grant, its exact scope set, one code and at most one JWT record. |
| 2 | [Keys and checks](../../dezhban-grants/src/main/resources/db/changelog/grants/012-authorization-code/sql/02-keys.sql) | Link existing account subject, client, scope and session result. Enforce temporal bounds and mutually exclusive terminal states. |
| 3 | [Indexes](../../dezhban-grants/src/main/resources/db/changelog/grants/012-authorization-code/sql/03-indexes.sql) | Support parent maintenance and expiry scans. Unique keys already index code digests and JWT IDs. |
| 4 | [Evidence view](../../dezhban-grants/src/main/resources/db/changelog/grants/012-authorization-code/sql/04-evidence.sql) | Expose successful saved evidence only for linked grants. Reused sessions retain their original login client. |
| 5 | [Runtime privileges](../../dezhban-grants/src/main/resources/db/changelog/grants/012-authorization-code/sql/05-runtime.sql) | No runtime deletes, arbitrary history reads, callback edits or signing-key changes. |

The [rollback guard](../../dezhban-grants/src/main/resources/db/changelog/grants/012-authorization-code/rollback/guard.sql) refuses rollback with ORA-20112 once grants exist. Stop issuance and check the ledger before rollback. On an empty schema reverse the XML changesets in dependency order. With real grants, disable the profile, keep the evidence and roll forward. Oracle DDL commits implicitly.

[Lab cleanup](../../db/oracle/phase-12-expired-grants.sql) runs under the owner account after reviewing holds. It deletes at most 500 eligible graphs child-first per invocation and commits. Both code and token must be expired by at least 24 hours. Never use that lab retention window as a production policy. Retain the source session and attempt as long as a grant references them. Schedule maintenance separately and measure purge time, undo and index growth.

### Manual HTTPS exercise

Use an isolated account, [published test registration](10-walkthrough.md) and [role assignment](09-walkthrough.md). Allow only a callback under your control. Choose self-contained tokens, an explicit first-party policy allowing no prompt, a 90-second code and a 300-second access lifetime. Use a single stable issuer per schema. Preserve it and the signing key on restart. A changed issuer requires draining outstanding codes and tokens.

Start from the [Phase 06 TLS instructions](06-walkthrough.md). Configure the runtime datasource and audit directory. Use a separate, access-controlled PKCS12 file containing an RSA signing key of at least 3072 bits. Its alias is the key ID, using 1–128 ASCII letters, digits, dot, underscore or hyphen. The store and private key use the same password. For an isolated exercise, keytool can generate a test key interactively in a private directory. Keep all keystores outside the repository.

```sh
keytool -genkeypair -alias lab-2026 -keyalg RSA -keysize 3072 -storetype PKCS12 \
  -keystore /secure/dev/dezhban-signing.p12 -dname "CN=Dezhban OAuth Lab" -validity 30
```

Supply `DEZHBAN_AUTHORIZATION_SIGNINGPASSWORD` through secret injection. The name follows Spring Boot's environment mapping for `dezhban.authorization.signing-password`. Keep the separate TLS password under `SERVER_SSL_KEY_STORE_PASSWORD`. Never pass either password as a command argument. For a trusted HTTPS listener on localhost port 8443, start the packaged server as follows.

```sh
export DEZHBAN_AUTHORIZATION_ISSUER=https://localhost:8443
java -jar dezhban-server/target/dezhban-server-0.1.0-SNAPSHOT.jar \
  --spring.profiles.active=authorization-code \
  --dezhban.authorization.signing-store=/secure/dev/dezhban-signing.p12 \
  --dezhban.authorization.key-id=lab-2026
```

Serve the root context over direct TLS. The origin must match the configured HTTPS host and port. Forwarded headers remain untrusted. Do not combine authorization-code and authorization-lab. Add the separate hardware or WebAuthn profile only with the [required company integration](08-walkthrough.md) or [approved platform trust configuration](07-walkthrough.md).

Use a client that implements [RFC 7636](https://www.rfc-editor.org/rfc/rfc7636) and [RFC 8252](https://www.rfc-editor.org/rfc/rfc8252). Generate a fresh verifier, its S256 challenge, and fresh state. Send the seven fields in the [Phase 11 request example](11-walkthrough.md) with your own registered values. Keep secrets out of terminals, shell history, access logs, tracing, crash reports, reverse proxies and callback analytics. Do not paste a JWT into an online decoder.

The server publishes no discovery or JWKS document. Supply the trusted public verification key through a controlled channel. API verification must pin the expected issuer, audience, token type, algorithm and trusted key IDs, then enforce time, scope and business policy. Follow [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068) and [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700). Plan key rotation with overlapping verification keys before production. An access JWT conveys neither fresh password evidence nor permission to register a biometric key.

## 4. Verification map

The reference run of `mvn -Poracle-it clean verify` passed 127 ordinary tests and 65 Oracle integration tests with zero skips. It used JDK 25.0.5, Maven 3.9.16, Spring Boot 4.2.0, Spring Security 7.2.0 and Oracle Free 23.26.4. Liquibase reported 111 changesets after migration. A separate HTTPS check of the executable JAR confirmed that the login page responds, an unsupported token request is rejected and JWKS stays closed.

| Exercise | Evidence |
|---|---|
| Token shape, origin, throttling and forbidden callback fields | [TokenAdmissionTest](../../dezhban-server/src/test/java/com/khesam/server/security/authorization/TokenAdmissionTest.java) and [IssuingPolicyTest](../../dezhban-server/src/test/java/com/khesam/server/security/authorization/IssuingPolicyTest.java) |
| Keep non-issuing deployments closed | [SecurityBaselineTest](../../dezhban-server/src/test/java/com/khesam/SecurityBaselineTest.java) and [AuthorizationLabTest](../../dezhban-server/src/test/java/com/khesam/AuthorizationLabTest.java) |
| Wrong proof, rollback after a duplicate JWT ID, race, lock wait, policy loss, cleanup, restart and runtime grants | [OracleCodeIT](../../dezhban-server/src/test/java/com/khesam/server/security/browser/OracleCodeIT.java) and [assertion SQL](../../dezhban-server/src/test/resources/oracle/grants) |
| Platform assertion, key revocation before exchange and lab compatibility | [OracleWebAuthnIT](../../dezhban-server/src/test/java/com/khesam/server/security/browser/OracleWebAuthnIT.java) |
| Sokan hardware, client secret, incorrect verifier and validator outage | [OracleHardwareIT](../../dezhban-server/src/test/java/com/khesam/server/security/browser/OracleHardwareIT.java) |

The HTTPS tests use generated credentials, simulated authenticators and a synthetic certificate validator. They do not prove an installed mobile app owns a callback, establish interoperability with company middleware, or test a production signing service. Repeat the migration and race suite on the target Oracle 19c patch level. Before rollout, rehearse key rotation, loss of a response after commit, signer failure, time synchronization, audit retention and revocation enforcement at the actual API.
