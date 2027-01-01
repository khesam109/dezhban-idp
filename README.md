# Dezhban

Dezhban is a Java authorization server reference built one phase at a time. **Phase 18B adds private health checks and Prometheus metrics for the issuer.** Client administration, role delegation, support lookups, account changes, Android proof-bound access and both renewal pilots are off by default. The independent banking API checks every token online. No production device attestation verifier or native endpoint is enabled. The hardware and WebAuthn profiles are off by default. The company middleware and certificate-validation contracts still need verification. No consumer WebAuthn device has been approved. The [Phase 06A lab](docs/phases/06a-walkthrough.md) still covers Mofatesh identity verification and first-password setup. Browser sessions stay bounded in Tomcat. Keep the issuing profile isolated from production traffic pending key management, Oracle validation and resource-server review.

## Start here

- [Phase 18B monitoring walkthrough](docs/phases/18b-walkthrough.md) · [Approved design](docs/phases/18b-health-observability.md) · [HTTPS and outage tests](dezhban-server/src/test/java/com/khesam/server/security/browser/OracleOperationsIT.java)
- [Phase 18A signing-key walkthrough](docs/phases/18a-walkthrough.md) · [Approved design and roadmap](docs/phases/18-operational-hardening.md) · [HTTPS rotation test](dezhban-server/src/test/java/com/khesam/server/security/browser/OracleSigningRotationIT.java)
- [Phase 17D walkthrough](docs/phases/17d-walkthrough.md) · [Approved database design](docs/phases/17d-client-administration.md) · [HTTPS client administration tests](dezhban-server/src/test/java/com/khesam/server/security/browser/OracleClientAdministrationIT.java)
- [Phase 17C walkthrough](docs/phases/17c-walkthrough.md) · [Approved database design](docs/phases/17c-role-delegation.md) · [HTTPS role delegation tests](dezhban-server/src/test/java/com/khesam/server/security/browser/OracleRoleDelegationIT.java)
- [Phase 17B walkthrough](docs/phases/17b-walkthrough.md) · [Approved database design](docs/phases/17b-account-controls.md) · [HTTPS account control tests](dezhban-server/src/test/java/com/khesam/server/security/browser/OracleAccountControlIT.java)
- [Phase 17A walkthrough](docs/phases/17a-walkthrough.md) · [Database review](docs/phases/17a-sokan-administration.md) · [Audited Sokan lookup over HTTPS](dezhban-server/src/test/java/com/khesam/server/security/browser/OracleAdminIT.java)
- [Phase 16C walkthrough and debugger guide](docs/phases/16c-walkthrough.md) · [Approved database review](docs/phases/16c-android-dpop.md) · [Android HTTPS journey](dezhban-server/src/test/java/com/khesam/server/security/browser/OracleDpopIT.java)
- [Phase 16B walkthrough and debugger guide](docs/phases/16b-walkthrough.md) · [Approved database review](docs/phases/16b-refresh-http.md) · [Sokan HTTPS journey](dezhban-server/src/test/java/com/khesam/server/security/browser/OracleRenewalIT.java)
- [Phase 16A walkthrough and debugger guide](docs/phases/16a-walkthrough.md) · [Approved refresh design](docs/phases/16a-refresh-tokens.md) · [Oracle rotation tests](dezhban-server/src/test/java/com/khesam/server/security/browser/OracleRefreshIT.java)
- [Phase 15 walkthrough and debugger guide](docs/phases/15-walkthrough.md) · [Approved consent design](docs/phases/15-authorization-consent.md) · [Oracle concurrency test](dezhban-server/src/test/java/com/khesam/server/security/browser/OracleConsentIT.java)
- [Phase 14 walkthrough and debugger guide](docs/phases/14-walkthrough.md) · [Approved design](docs/phases/14-resource-server-lab.md) · [Standalone banking API](dezhban-resource-server-lab) · [Two-process HTTPS test](dezhban-server/src/test/java/com/khesam/server/security/browser/BankingJourney.java)
- [Phase 13 walkthrough and tests](docs/phases/13-walkthrough.md) · [Approved design](docs/phases/13-grant-lifecycle.md) · [API credentials](dezhban-clients/src/main/resources/db/changelog/clients/013-introspectors) · [Revocation SQL and Liquibase](dezhban-grants/src/main/resources/db/changelog/grants/013-lifecycle)
- [Phase 12A walkthrough and test guide](docs/phases/12a-walkthrough.md) · [Approved design](docs/phases/12a-native-oauth.md) · [Oracle SQL, rollback and XML](dezhban-grants/src/main/resources/db/changelog/grants/012a-native)
- [Phase 12 walkthrough, tests and signing configuration](docs/phases/12-walkthrough.md) · [Approved Oracle design](docs/phases/12-authorization-code.md) · [SQL, rollback and XML changelog](dezhban-grants/src/main/resources/db/changelog/grants/012-authorization-code)
- [Phase 11 authorization walkthrough, debugger stops and tests](docs/phases/11-walkthrough.md) · [Approved design and database decision](docs/phases/11-authorization-server.md)
- [Phase 10 walkthrough, tests and operator workflow](docs/phases/10-walkthrough.md) · [Approved client design](docs/phases/10-clients.md) · [Oracle scope changes](dezhban-access/src/main/resources/db/changelog/access/010-scope-mode) · [Client SQL and Liquibase](dezhban-clients/src/main/resources/db/changelog/clients/010-clients)
- [Phase 10A walkthrough, code and tests](docs/phases/10a-walkthrough.md) · [Approved database design](docs/phases/10a-device-bound.md) · [Approved native enrollment policy](docs/decisions/002-native-device-enrollment.md)
- [Phase 09 walkthrough and debugger exercises](docs/phases/09-walkthrough.md) · [Approved access design](docs/phases/09-access.md) · [Oracle SQL, rollback and Liquibase](dezhban-access/src/main/resources/db/changelog/access/009-access)
- [Phase 08 walkthrough and integration contracts](docs/phases/08-walkthrough.md) · [Approved hardware design](docs/phases/08-sokan-hardware.md) · [Oracle SQL, rollback and Liquibase](dezhban-authentication/src/main/resources/db/changelog/authentication/008-hardware)
- [Phase 07 walkthrough, configuration and tests](docs/phases/07-walkthrough.md) · [Device policy and limits](docs/phases/07-webauthn.md) · [Oracle SQL and Liquibase](dezhban-authentication/src/main/resources/db/changelog/authentication/007-webauthn)
- [Phase 06A interactive lab, service contract and tests](docs/phases/06a-walkthrough.md) · [Approved enrollment design](docs/phases/06a-mofatesh-enrollment.md) · [Oracle SQL and Liquibase](dezhban-authentication/src/main/resources/db/changelog/authentication/006a-enrollment)
- [Phase 06 approved schema](docs/phases/06-browser-sessions.md) · [How browser sessions work in Spring Security 7.2](docs/security/06-browser-sessions.md) · [Session capacity and when to use Redis](docs/phases/06-session-capacity.md) · [Code, HTTPS lab and test evidence](docs/phases/06-walkthrough.md).
- [Phase 05A guided migration and rehearsal](docs/phases/05a-walkthrough.md) · [Approved schema](docs/phases/05a-keycloak-migration.md) · [Oracle SQL and Liquibase](dezhban-server/src/main/resources/db/changelog/import/005a-keycloak) · [Offline executable](dezhban-import)
- [Phase 05 hands-on guide](docs/phases/05-walkthrough.md) · [Passwords](docs/phases/05-passwords.md), [login protection](docs/phases/05-login-protection.md) and [Keycloak migration](docs/phases/05-keycloak.md).
- [Phase 04 registry design, transaction walkthrough and race tests](docs/phases/04-authenticators.md)
- [Authenticator management API](dezhban-authentication/src/main/java/com/khesam/authentication/api/Authenticators.java) and [Oracle SQL, rollback files and XML changelog](dezhban-authentication/src/main/resources/db/changelog/authentication/004-authenticators)
- [Phase 03 guided security lab, test commands and debugger walkthroughs](docs/phases/03-security.md)
- [Production security policy](dezhban-server/src/main/java/com/khesam/server/config/SecurityConfiguration.java) and [embedded container tests](dezhban-server/src/test/java/com/khesam/SecurityBaselineTest.java)
- [Phase 02 identity model, transactions and exercises](docs/phases/02-identity.md)
- [Identity Java contracts](dezhban-identity/src/main/java/com/khesam/identity/api)
- [Phase 02 Oracle SQL, rollbacks and XML changelog](dezhban-identity/src/main/resources/db/changelog/identity/002-accounts)
- [Phase 01 walkthrough and debugger guide](docs/phases/01-foundation.md)
- [Module boundaries and database conventions](docs/decisions/001-foundation.md)
- [DBA bootstrap grants](db/oracle/phase-01-grants.sql)
- [Liquibase master changelog](dezhban-server/src/main/resources/db/changelog/db.changelog-master.xml)

Use a JDK 25 and Maven 3.9.x. The reference build used JDK 25.0.5 and Maven 3.9.16. Boot 4.2.0 manages Spring Security 7.2.0, Hibernate, the Oracle JDBC driver and Liquibase. Maven resolves the exact versions in the Boot dependency management POM. OAuth protocol endpoints remain disabled by default. Phase 12A adds six Oracle changesets after the Phase 12 code grant tables.

From the repository root, check the JDK Maven actually uses and run the build.

```sh
mvn --version
mvn clean verify
```

The default tests need no database service. They check identity and authenticator policies, HTTP access, migration startup, persistence wiring and module boundaries. Oracle changesets are skipped on H2 and the H2 test profile disables schema validation. Oracle integration tests validate the actual mappings. The server and the offline importer are separate executable JARs. Deploy only the server JAR on the web tier.

## Phase 18B · Private health checks and metrics

Enable `operations` alongside `authorization-code` and `token-lifecycle` only after [preparing the deployment](docs/phases/18b-walkthrough.md#4-prepare-the-deployment). A local monitoring agent authenticates with its own TLS certificate on `127.0.0.1:9444`. The listener is off by default. It accepts three GET routes.

| Route | What it tells you |
|---|---|
| `/actuator/health/liveness` | Can the process keep running? An Oracle outage alone should never trigger a restart. |
| `/actuator/health/readiness` | Can the issuer accept traffic? Boot must be ready and the cached Oracle check must be fresh and healthy. |
| `/actuator/prometheus` | How are logins, token operations, sessions and the connection pool performing? Only fixed metric names and labels are exported. |

The sampler uses [one read-only query](dezhban-server/src/main/resources/operations/readiness.sql) with existing grants. No schema migration is required. Review the [scrape configuration](ops/prometheus/scrape.yml) and [alert rules](ops/prometheus/alerts.yml). Audit evidence needs independent protected storage and incident routing even if Prometheus is unavailable.

## Phase 18A · Rotate signing keys safely

The opt-in `signing-guard` profile checks the active key and previous public certificates against an independently approved file and [one read-only Oracle query](dezhban-grants/src/main/resources/grants/lifecycle/signing-key-usage.sql) before the issuer serves traffic. No schema migration or new grants are required. A missing key can otherwise invalidate every outstanding JWT signed by that key at the next online check.

Use the [release guide](docs/phases/18a-walkthrough.md) for the approval format, profile requirements and rollback. Require both the guard and `dezhban.authorization.signing-approval` in your deployment. Stop old writers before starting the replacement. A single-instance restart loses browser sessions and temporarily interrupts introspection. The [rotation test](dezhban-server/src/test/java/com/khesam/server/security/browser/OracleSigningRotationIT.java) uses its own disposable PDB via `DEZHBAN_ROTATION_TEST_DB_URL`.

## Phase 17D · Review OAuth client changes from Sokan

A dedicated Sokan backend can look up a registration, submit a change and check its outcome through `POST /admin/clients`. **Leave `dezhban.admin.management-client-id` unset to keep the route disabled.** Submissions expire after 24 hours. An independent offline reviewer approves the exact settings. The live registration and decision commit together. Even a name change invalidates that registration’s old codes and online access tokens. Rotation replaces the only active secret immediately.

Read the [walkthrough](docs/phases/17d-walkthrough.md) before enabling the endpoint. Production requires independent approval and versioned secret-store adapters. The [Oracle tests](dezhban-server/src/test/java/com/khesam/server/security/browser/OracleClientAdministrationIT.java) use synthetic integrations and temporarily alter a constraint. Run only on a disposable test PDB with the [documented grants](docs/phases/17d-walkthrough.md#4-deploy-and-verify).

```sh
mvn -Poracle-it clean verify -Dit.test=OracleClientAdministrationIT,OracleClientsIT,OracleRoleDelegationIT,OracleAccountControlIT,OracleAdminIT
```

## Phase 17C · Manage mobile roles from Sokan

A separately authorized Sokan backend can send one grant or revoke to `POST /admin/accounts/roles`. The [lookup](docs/phases/17a-walkthrough.md) now includes an exact decimal `assignmentId` for each role. Review that ID and the account version before revocation. A delayed request cannot remove a replacement assignment. **Leave `dezhban.admin.role-client-id` unset to keep the endpoint disabled.** The policy starts empty.

Only an enabled mobile account belonging to a different verified person is eligible. Every applied change advances the account cutoff, requiring fresh sign-in on all devices. The operator needs a hardware proof under five minutes old, a dedicated registration and current permission. See the [walkthrough](docs/phases/17c-walkthrough.md) for provisioning, the [Oracle procedure](dezhban-access/src/main/resources/db/changelog/access/017c-role-change/sql/05-procedure.sql), transaction rollback and session behavior.

Use the [isolated Oracle settings](#3-run-the-oracle-integration-test) and the additional [owner privilege](db/oracle/phase-17c-grants.sql) before running the HTTPS tests.

```sh
mvn -pl dezhban-server -am test -Dtest=OracleRoleDelegationIT,OracleAccountControlIT,OracleAdminIT,OracleDpopIT -Dsurefire.failIfNoSpecifiedTests=false
```

## Phase 17B · Suspend and restore a mobile account

The [lookup](docs/phases/17a-walkthrough.md) adds `X-Account-Version` to successful responses. A separately authorized Sokan backend sends that version and a unique command ID to `POST /admin/accounts/change`. Changes require a hardware login less than five minutes old. The reader retains the ordinary session policy. **Leave `dezhban.admin.control-client-id` unset to keep writes disabled.**

An account and its [audit receipt](dezhban-access/src/main/resources/db/changelog/access/017b-account-change/changelog.xml) commit together. Only the exact suspension recorded by support can be restored. An unfinished enrollment stays disabled. Old authentication evidence stays invalid after restoration, including for online JWT inspection and Android renewal. The customer signs in again.

Use the [walkthrough](docs/phases/17b-walkthrough.md) for client settings, request examples, rollback behavior and debugger exercises. With the [isolated Oracle test settings](#3-run-the-oracle-integration-test), run the end-to-end checks from the root.

```sh
mvn -pl dezhban-server -am test -Dtest=OracleAccountControlIT,OracleDpopIT -Dsurefire.failIfNoSpecifiedTests=false
```

## Phase 17A · One Sokan support lookup

An operator with `MOBILE_ACCOUNT_READ` can check any mobile account whose subject UUID they know. The response contains only the subject, enabled flag and assigned roles with their status and assignment ID. No role is granted automatically. **Leave `dezhban.admin.client-id` unset to keep the lookup route closed.**

The dedicated confidential Sokan client can reuse a valid hardware login without a second prompt or consent screen. The panel backend sends a short-lived access token to `POST /admin/accounts/lookup`. Dezhban checks current trust and permissions and commits an audit record before returning data. The [walkthrough](docs/phases/17a-walkthrough.md) explains the limits of this relaxed policy, the [four migration changesets](dezhban-access/src/main/resources/db/changelog/access/017a-account-read/changelog.xml) and offline provisioning.

Run this exercise with the [isolated Oracle test settings](#3-run-the-oracle-integration-test). It provisions disposable data and needs no physical token or Sokan installation.

```sh
mvn -pl dezhban-server -am test -Dtest=SupportIntrospectorTest,SupportControllerTest,OracleAdminIT -Dsurefire.failIfNoSpecifiedTests=false
```

## Phase 16C · Follow an Android proof from the phone to the banking API

A copied access token should be useless without the phone’s grant key. The Android lab binds each JWT to a fresh P-256 key and requires a signed request at both servers. Browser password enrollment gives the app a short access token. A subsequent device sign-in can start a refresh family. Sign-out closes that family. The Sokan pilot stays independent.

**Upgrade the schema before starting the new server**, even with the pilot disabled. The [six XML changesets](dezhban-grants/src/main/resources/db/changelog/grants/016c-dpop/changelog.xml) extend the native flow and grant, and add the shared proof replay table. Deploy the [grant cleanup](db/oracle/phase-12-expired-grants.sql) and [proof cleanup](db/oracle/phase-16c-expired-proofs.sql) separately. The [walkthrough](docs/phases/16c-walkthrough.md) covers the trust boundary, Spring providers, shared verifier, nonce challenges and two different replay outcomes.

Use the [isolated Oracle test settings](#3-run-the-oracle-integration-test) and run from the root. This launches two real HTTPS processes with synthetic Android evidence. No APK, physical phone or production attestation verifier is included.

```sh
mvn -pl dezhban-resource-server-lab -am package
mvn -pl dezhban-server -am test -Dtest=OracleDpopIT -Dsurefire.failIfNoSpecifiedTests=false \
  -Dbanking.lab.jar="$PWD/dezhban-resource-server-lab/target/dezhban-resource-server-lab-0.1.0-SNAPSHOT.jar"
```

## Phase 16B · Renew a grant after the browser closes

The confidential Sokan backend can exchange a hardware-authenticated code for a short JWT and an opaque refresh credential. An explicit approval covers background access. A successful renewal replaces the refresh credential. The original hardware authentication time still caps both lifetimes. This Sokan setting never enables mobile or machine refresh.

**Keep the pilot disabled outside the isolated lab.** The server needs the Phase 16A schema. There is no 16B migration. The [walkthrough](docs/phases/16b-walkthrough.md) explains the profiles, the single-client allowlist, the renewal notice, Oracle checks and how to stop issuance while keeping revocation available. Never put the client secret or refresh token in a browser bundle. Serialize renewal across backend instances. Retrying a spent token closes its family.

To run the complete journey, supply the [isolated Oracle test settings](#3-run-the-oracle-integration-test) and run these commands from the repository root. The test creates a synthetic CA, validator and Sokan account, then starts the independent banking API. No company token or live certificate service is required.

```sh
mvn -pl dezhban-resource-server-lab -am package
mvn -pl dezhban-server -am test -Dtest=OracleRenewalIT -Dsurefire.failIfNoSpecifiedTests=false \
  -Dbanking.lab.jar="$PWD/dezhban-resource-server-lab/target/dezhban-resource-server-lab-0.1.0-SNAPSHOT.jar"
```

## Phase 16A · Refresh-token families in Oracle

One authorization grant can now retain multiple JWT identifiers. A confidential Sokan backend in the lab can exercise rotation through [RefreshStore](dezhban-grants/src/main/java/com/khesam/grants/api/RefreshStore.java). Each successful rotation spends one opaque token. Presenting a spent token again as the owning client closes the live family. The banking API checks this decision online. A local JWT signature check alone cannot see it.

**Keep existing client registrations unchanged.** The web client repository hides renewable registrations unless they qualify for an explicitly configured pilot. No existing client gains a refresh token. The 15-minute idle and one-hour absolute limits are lab settings. Only the separate Phase 16C pilot permits public mobile renewal.

Read the [migration and rollback notes](docs/phases/16a-walkthrough.md#oracle-rollout) before upgrading. The [XML changelog](dezhban-grants/src/main/resources/db/changelog/grants/016a-refresh/changelog.xml) changes the access-token primary key. Apply the [additional operator privileges](db/oracle/phase-16a-operator-grants.sql) for installations using the Phase 13 revoker. Deploy the [updated cleanup job](db/oracle/phase-12-expired-grants.sql) with the schema. It retains spent digests through the family lifetime.

## Phase 15 · Review and withdraw access

**Consent can narrow an eligible request.** The client registration and the account’s permissions set its upper bound. An approval can cover a subset of that request. Each issued grant retains its own scope set, even after the customer approves something else. Disconnecting the client invalidates its outstanding consent-backed codes and online tokens. It leaves exempt grants, devices and the browser session alone.

The [seven Oracle changesets](dezhban-grants/src/main/resources/db/changelog/grants/015-consent/changelog.xml) are required before upgrading the server, including for exempt clients. New prompts default to off. Use `authorization-code,token-lifecycle,authorization-consent` together in an isolated HTTPS deployment. Publish a separate consent-required browser registration with reviewed scope descriptions. The mobile device grant requires an explicit exemption. Remembering access defaults to off and requires both an operator allowlist and a customer opt-in.

Run the two commands in the Phase 14 section below. In [BankingJourney.exerciseConsent](dezhban-server/src/test/java/com/khesam/server/security/browser/BankingJourney.java), follow a customer who grants account access and declines transaction access. Then disconnect from `/authorization/consents` and watch the same signed JWT fail at the API. The [walkthrough](docs/phases/15-walkthrough.md) explains the Spring provider, session, SQL locks, rollback and tests.

## Phase 14 · Follow a JWT into a banking API

The [resource server lab](dezhban-resource-server-lab/pom.xml) runs independently. Dezhban issues tokens and answers introspection. The banking API checks the result, enforces read scopes on the request and a transfer scope on the service. All data is synthetic. Transfers are previews only. There are no database changes.

For the quickest end-to-end exercise, build the banking JAR and run the dedicated journey from the repository root. It needs Java 25, Maven and loopback HTTPS. It creates disposable certificates and starts both applications without external credentials or Oracle.

```sh
mvn -pl dezhban-resource-server-lab -am package
mvn -pl dezhban-server -am test -Dtest=BankingJourney -Dsurefire.failIfNoSpecifiedTests=false \
  -Dbanking.lab.jar="$PWD/dezhban-resource-server-lab/target/dezhban-resource-server-lab-0.1.0-SNAPSHOT.jar"
```

[BankingJourney](dezhban-server/src/test/java/com/khesam/server/security/browser/BankingJourney.java) explicitly launches the packaged API. The default build runs the [isolated HTTPS contract tests](dezhban-resource-server-lab/src/test/java/com/khesam/resourceserverlab/BankingHttpsTest.java). Follow the [walkthrough](docs/phases/14-walkthrough.md) to compare 401, 403 and 503, step through both applications and configure a separate test environment.

## Phase 13 · Should an API accept this JWT now?

**Use online introspection for APIs that require current revocation status.** Signature verification alone can still succeed after a grant is withdrawn. The resource server must call Dezhban on each protected request, enforce its required scopes and deny access if a current answer is unavailable. The [banking API lab](docs/phases/14-walkthrough.md) demonstrates this integration.

Add the `token-lifecycle` profile to the [issuing configuration](docs/phases/12-walkthrough.md) for HTTPS POST `/oauth2/introspect`. Authenticate with a dedicated API credential bound to one audience. To also accept HTTPS POST `/oauth2/revoke` from confidential Sokan registrations, explicitly set `dezhban.lifecycle.client-revocation=true`. Both routes default to closed. Keep offline operator accounts separate from the server.

Run the [local exercise](docs/phases/13-walkthrough.md#5-test-and-debug) with disposable keys and H2. It issues both browser and native tokens, tests administrative races and compares online and offline validation after revocation.

```sh
mvn -pl dezhban-server -am test -Dtest=NativeHttpsTest,AccessTokenVerifierTest,LifecycleAdmissionTest -Dsurefire.failIfNoSpecifiedTests=false
```

## Phase 12A · Enroll a phone and sign in again

The first login uses the browser, a fresh password and Authorization Code with S256. The customer can then opt in to a device-bound credential. A returning customer proves control of an approved installation and the registered user key through a private extension grant. The API receives a short-lived access JWT. The phone never receives the password.

Run the [HTTPS journey](dezhban-server/src/test/java/com/khesam/server/security/browser/NativeHttpsTest.java) with a disposable signing key and synthetic Android evidence.

```sh
mvn -pl dezhban-server -am test -Dtest=NativeHttpsTest,NativeRequestTest -Dsurefire.failIfNoSpecifiedTests=false
```

Read the [walkthrough](docs/phases/12a-walkthrough.md) before enabling profiles. The packaged application has no Android verifier. A public client ID cannot establish app identity. Enabling both profiles and publishing the grant still leaves native sign-in unavailable without approved evidence providers. Browser login remains available.

## Phase 12 · Exchange a code for an access JWT

The [walkthrough](docs/phases/12-walkthrough.md) follows one request from a browser login through Spring's PKCE check to the Oracle commit. Compare [code issuance](dezhban-server/src/main/java/com/khesam/server/security/authorization/CodeIssuer.java), [token exchange](dezhban-server/src/main/java/com/khesam/server/security/authorization/CodeExchangeProvider.java) and the [transaction boundary](dezhban-grants/src/main/java/com/khesam/grants/data/OracleGrantStore.java).

| Web profile | OAuth behavior |
|---|---|
| Default | OAuth endpoints closed |
| `authorization-lab` | Local decision only, no client callback |
| `authorization-code` | HTTPS GET `/oauth2/authorize` and POST `/oauth2/token` for eligible registrations, explicit issuer and dedicated RSA signing store required |

The authorization profiles are mutually exclusive. For a first exercise, run the [password and concurrency test](dezhban-server/src/test/java/com/khesam/server/security/browser/OracleCodeIT.java) with a [disposable Oracle PDB](#3-run-the-oracle-integration-test). It provisions synthetic test data and temporary keys. It never follows the callback to an external site.

```sh
mvn -pl dezhban-server -am -Poracle-it -Dit.test=OracleCodeIT verify
```

A confirmed replay records revocation in Oracle. An offline API can continue accepting the JWT until expiry. Phase 13 adds the online check. Refresh and public key publication remain outside this phase. A bearer token cannot authorize native key enrollment.

## Phase 11 · Follow an authorization request

Start with [the lab tests](dezhban-server/src/test/java/com/khesam/AuthorizationLabTest.java). Trace how Spring validates the registered callback, requested scopes and S256 challenge. Then see how Dezhban records the client for each login attempt and rechecks access after authentication. A successful login can still end in a denied delegation.

```sh
mvn -pl dezhban-server -am -Dtest=AuthorizationLabTest,BrowserFlowTest,SecurityBaselineTest -Dsurefire.failIfNoSpecifiedTests=false test
```

The [walkthrough](docs/phases/11-walkthrough.md) includes an HTTPS example, debugger stops and [Oracle integration tests](dezhban-server/src/test/java/com/khesam/server/security/browser/OracleAuthorizationIT.java). For isolated testing, enable `authorization-lab` with an explicit HTTPS origin in `DEZHBAN_AUTHORIZATION_ISSUER`. Only GET `/oauth2/authorize` is exposed as an OAuth endpoint. The browser stays on Dezhban for a one-use local decision. The lab issues no codes or tokens and never redirects to a client. Keep it disabled in production.

## Phase 10A · Enroll a second phone

Start with the [native credential walkthrough](docs/phases/10a-walkthrough.md). A fresh password entered on the Dezhban website is sufficient to authorize enrollment. Each phone must still prove possession of a distinct, policy-compliant signing key. The server stores its public key. Registered keys can be revoked independently. WebAuthn and the existing password login remain available under their own policies.

Use `mvn -pl dezhban-authentication -am -Dtest=DeviceProofTest,AuthenticatorPolicyTest -Dsurefire.failIfNoSpecifiedTests=false test` for the database-free exercises. [OracleDeviceIT](dezhban-server/src/test/java/com/khesam/authentication/application/OracleDeviceIT.java) uses real signatures, synthetic platform evidence and the existing password and session-result services. The test verifier is absent from the packaged application.

Phase 10A introduces no public login route or token grant. Phase 12 binds the browser return to a verifier. Phase 12A adds installation binding and a private grant for returning users.

## Phase 10 · Trace an OAuth client lookup

Start with the [Spring Security repository](dezhban-clients/src/main/java/com/khesam/clients/security/DezhbanRegisteredClients.java), then inspect the [Oracle snapshot](dezhban-clients/src/main/resources/clients/registration.sql) and [client policy](dezhban-clients/src/main/java/com/khesam/clients/api/ClientPolicy.java). Native mobile and Sokan registrations use the delegated scope catalog. Application providers can request only machine scopes. Partner mobile registrations remain unavailable. Phase 15 enables reviewed consent-required browser clients under an explicit profile. A clean installation creates no registrations.

```sh
mvn -pl dezhban-clients -am -Dtest=ClientPolicyTest,RegistrationTest -Dsurefire.failIfNoSpecifiedTests=false test
```

[OracleClientsIT](dezhban-server/src/test/java/com/khesam/OracleClientsIT.java) exercises the actual Spring client secret provider, replacement of credentials, registration retirement and concurrent changes. Follow the [operator instructions](docs/phases/10-walkthrough.md) before running against a disposable test PDB.

**Next design decision.** Fresh password authentication on Dezhban's website is sufficient account verification for enrolling another device. The device must also prove control of its own non-transferable key. No OTP or approval from a previously enrolled device is required. Native device authentication remains planned. WebAuthn is retained.

## Phase 09 · From login proof to business access

A successful login establishes who authenticated and how. [BrowserAccess](dezhban-server/src/main/java/com/khesam/server/security/browser/BrowserAccess.java) checks the current evidence and asks [AccessPolicy](dezhban-access/src/main/java/com/khesam/access/api/AccessPolicy.java) for the account's permissions and eligible scopes. One [Oracle query](dezhban-access/src/main/resources/access/effective-access.sql) evaluates current grants. A scope requires every listed permission. A scope with no requirements grants nothing.

There are **no automatic role assignments**, including for existing Sokan administrators. The existing account pages still show authentication status. The [filter exercise](dezhban-server/src/test/java/com/khesam/server/security/browser/BrowserAccessTest.java) uses a test-only request to demonstrate a business action. No new public endpoint or OAuth grant is enabled.

```sh
mvn -pl dezhban-server -am -Dtest=BrowserAccessTest -Dsurefire.failIfNoSpecifiedTests=false test
```

See the [walkthrough](docs/phases/09-walkthrough.md) for controlled role grants and revocation, how to test the Oracle account boundaries and why a disabled permission can block a scope.

## Phase 08 · Trace a Sokan sign-in

Follow one challenge from [the Sokan page](dezhban-server/src/main/resources/browser/sokan.html) to [the provider](dezhban-authentication/src/main/java/com/khesam/authentication/security/hardware/HardwareAuthenticationProvider.java), [the login transaction](dezhban-authentication/src/main/java/com/khesam/authentication/application/HardwareLogin.java) and [the session guard](dezhban-server/src/main/java/com/khesam/server/security/browser/SessionEvidenceGuard.java). The login proves possession of a registered RSA key. The company CA and status service establish certificate trust. Application permissions remain a separate decision.

Run the signature and browser-state tests using synthetic keys without Oracle or a USB token.

```sh
mvn -pl dezhban-server -am test -Dtest=HardwarePolicyTest,BrowserFlowTest -Dsurefire.failIfNoSpecifiedTests=false
```

The [operator guide](docs/phases/08-walkthrough.md) covers the separate provisioning account, controlled key replacement, the HTTPS test and configuration of raw RSA or CMS. An expired or revoked certificate requires a fresh key pair and a new registration. Keep the hardware profile off until the browser bridge and validator pass the company's integration review.

## Phase 07 · Learn WebAuthn

An authenticated mobile user can opt in within five minutes of a password login. The browser asks for local verification during creation and again to prove possession. The second prompt confirms that the new key works. There is no separate approval by Mofatesh, a previous device or an administrator. A password compromise can therefore lead to persistent access through an attacker’s own qualifying credential. Business operations still need their own authorization checks.

Dezhban requires a trusted platform credential with user verification and both backup flags clear on every ceremony. A PIN is acceptable. A browser cannot guarantee biometric-only verification, physical handset identity or absolute non-exportability. Each additional device enrolls a distinct key. The server rejects synchronized credentials even if this means a user must keep signing in with a password.

Run the [verification tests](dezhban-server/src/test/java/com/khesam/server/security/browser/DeviceVerifierTest.java) locally. The [HTTPS and Oracle test](dezhban-server/src/test/java/com/khesam/server/security/browser/OracleWebAuthnIT.java) exercises the real filter chain and database using a synthetic authenticator. Follow the [walkthrough](docs/phases/07-walkthrough.md) before enabling the profile.

```sh
mvn -pl dezhban-server -am test -Dtest=DeviceVerifierTest -Dsurefire.failIfNoSpecifiedTests=false
```

### Banking and signature-as-a-service examples

These public references illustrate different uses of WebAuthn. **None establishes the complete Dezhban policy** of platform-only enrollment, approved attestation, rejected backup eligibility and a separate possession check. The passkey index is community-maintained. Coverage may depend on region, account type and client version.

| Service | Public evidence | What to compare with Dezhban |
|---|---|---|
| Citibank and BoursoBank | The [Bitwarden Passkey Index snapshot](https://github.com/bitwarden/passkeys-index/blob/efb7d89f1d2fab534a92e19c35690f0ea8b13599/README.md#L55-L61) lists passkey login for both banks. | The customer can use a public-key credential at sign-in. The listing gives no evidence about rejecting synced credentials or authorizing transfers. |
| DocuSign | The [same index](https://github.com/bitwarden/passkeys-index/blob/efb7d89f1d2fab534a92e19c35690f0ea8b13599/README.md#L76) lists login and MFA at the account site. | Account authentication alone says nothing about how a particular document signature is authorized. |
| Documenso | Its [signing dialog](https://github.com/documenso/documenso/blob/9ffe6f6dddc080e511b3dfac22e9de7f7d1f28b5/apps/remix/app/components/general/document-signing/document-signing-auth-passkey.tsx#L81) invokes WebAuthn. Its [registration code](https://github.com/documenso/documenso/blob/9ffe6f6dddc080e511b3dfac22e9de7f7d1f28b5/packages/lib/server-only/auth/create-passkey.ts#L86-L97) stores credential device type and backup status. | A signing workflow can ask for fresh authentication. Recording the backup state alone would fall short of Dezhban’s acceptance rule. |

A WebAuthn assertion signs authenticator data and a hash of the ceremony’s client data. Phase 07 binds that assertion to a login or key confirmation. It does **not** bind a payment amount, recipient or document digest. A future signing service needs a separate operation, explicit user intent, its own evidence and the applicable legal signing controls.

## Trace a password login

Run the [encoder and lockout tests](dezhban-authentication/src/test/java/com/khesam/authentication) with synthetic credentials and no database.

```sh
mvn -pl dezhban-authentication -am test -Dtest='PasswordHashesTest,FailureWindowTest' -Dsurefire.failIfNoSpecifiedTests=false
```

The [Phase 05 guide](docs/phases/05-walkthrough.md) links the provider, application transactions, Oracle migrations and concurrent login tests. It explains how the first successful password login upgrades a Keycloak verifier, why failed guesses survive a caller rollback and how a concurrent revocation defeats an otherwise correct password.

## Study the authenticator lifecycle

Run the 15 method and transition cases without a database.

```sh
mvn -pl dezhban-authentication -am test -Dtest=AuthenticatorPolicyTest -Dsurefire.failIfNoSpecifiedTests=false
```

Follow [the walkthrough](docs/phases/04-authenticators.md) into [the Oracle tests](dezhban-server/src/test/java/com/khesam/authentication/application/OracleAuthenticatorIT.java) to see why a disabled password still occupies its slot, how a failed replacement rolls back the account cutoff and how a concurrent revocation wins against a stale reactivation. The current tests bind actual password credentials. Passkeys and hardware tokens still use test bindings.

## Learn Spring Security without Oracle

Start with the [Phase 03 lab](docs/phases/03-security.md). The [13 experiments](dezhban-server/src/test/java/com/khesam/server/config/SecurityLabTest.java) run in an isolated test context. Additional tests exercise the production configuration. The example endpoints and Basic credentials exist only in test sources. This phase changes no tables, grants or Liquibase files.

1. [Trace the servlet filters](docs/security/01-servlet-filters.md) from Boot registration to MVC.
2. [Predict which chain and rule win](docs/security/02-chain-selection.md) when paths overlap.
3. [Follow a principal across requests](docs/security/03-security-context.md) and inspect session persistence.
4. [Explain a redirect, a challenge and a denial](docs/security/04-decisions.md) using the call stack.
5. [Diagnose two identical 403 responses](docs/security/05-csrf.md) with different security failures.

## Connect to Oracle 19c

Use a dedicated development or test PDB. The DBA provisions the **DEZHBAN** owner and **DEZHBAN_APP** runtime accounts with distinct credentials, a default permanent tablespace and a bounded quota for the owner. The approved schema name is unquoted `dezhban`, stored as `DEZHBAN` in Oracle. For a fresh installation run [Phase 01 grants](db/oracle/phase-01-grants.sql) and [Phase 02 grants](db/oracle/phase-02-grants.sql) in the intended PDB as the DBA. For a Phase 01 upgrade, the second file adds CREATE SEQUENCE to the owner. Phases 04 through 10 need no additional DBA grants for the web process once Phase 02 is installed. For Phase 10A, apply [the owner view privilege](db/oracle/phase-10a-grants.sql) as DBA before migration. It lets the owner expose a limited projection of successful password evidence while keeping login history insert-only for DEZHBAN_APP. The optional offline hardware provisioner has [separate privileges](db/oracle/phase-08-provision-grants.sql). For Phase 17C, apply [CREATE PROCEDURE for the owner](db/oracle/phase-17c-grants.sql) in the target PDB before migration. Run the migrator before starting the upgraded server. Liquibase applies the schema, constraints, indexes and runtime grants in dependency order.

Provide values via a secret manager or the process environment. Never commit credentials, put passwords in JDBC URLs or pass them as command-line arguments. For a remote service use the DBA-approved encrypted JDBC Thin connection, server identity verification and trust configuration. Do not use a production database for tests.

| Variable | Process | Meaning |
|---|---|---|
| `DEZHBAN_DB_URL` | Migration or server | JDBC Thin service URL for the selected PDB |
| `DEZHBAN_MIGRATION_PASSWORD` | Migration only | Schema owner password |
| `DEZHBAN_DB_PASSWORD` | Server only | Runtime account password |
| `DEZHBAN_TEST_DB_URL` | Opt-in Oracle test only | Dedicated test PDB JDBC Thin URL |

### 1. Migrate

Run in a dedicated process with the URL and owner credential. Activate only the migrate profile. It starts without HTTP, applies the XML changelog and exits. Check for exit status zero before starting the web process. Repeating the command should find no pending changes.

```sh
java -jar dezhban-server/target/dezhban-server-0.1.0-SNAPSHOT.jar --spring.profiles.active=migrate
```

### 2. Start the server

Start a separate process with the URL and runtime password. Keep the owner password out of its environment. No active profile is required. The runtime disables Liquibase, disables SQL initialization and uses Hibernate schema validation.

```sh
java -jar dezhban-server/target/dezhban-server-0.1.0-SNAPSHOT.jar
```

After the startup message, check the security baseline from another terminal.

```sh
curl -i http://localhost:8080/login
```

Expect **403 Forbidden**. Cleartext requests cannot start a login. Follow the [HTTPS walkthrough](docs/phases/06-walkthrough.md) to serve the sign-in page with a trusted certificate. There is no generated password. Check the Oracle integration test separately for migration and privilege evidence.

### 3. Run the Oracle integration test

In an isolated test environment supply `DEZHBAN_TEST_DB_URL` and both **test** passwords using the names above. Use a dedicated PDB with the accounts and grants already provisioned. The suite applies the master changelog multiple times, checks account privileges and exercises application transactions including competing inserts. It commits synthetic accounts and authenticator rows and never drops the schema. Use only a disposable test PDB. The explicit Maven profile fails if the test service is missing.

```sh
mvn -Poracle-it clean verify
```

See `dezhban-server/target/surefire-reports` and `dezhban-server/target/failsafe-reports` for results. Repeat against the actual 19c release before treating the deployment as verified.

### 4. Rehearse a Keycloak import separately

Follow the [Phase 05A lab](docs/phases/05a-walkthrough.md) for the approved manifest, verified identity evidence, temporary DBA grants and the additional `oracle-import-it` test profile. The standard migration installs the tables without granting import access. Only the offline process needs the approved digest and, in apply mode, a dedicated DEZHBAN_IMPORT login. A reconciled batch can still contain quarantined users.

## Password deployment checks

Before enabling any login traffic, review the [Phase 05 deployment checklist](docs/phases/05-walkthrough.md). Provision a private durable directory for emergency audit markers and set `DEZHBAN_AUDIT_EMERGENCY_DIRECTORY` to its absolute path. With `operations`, also configure a separate protected directory via `dezhban.audit.restricted-directory` for the [independent audit copy](docs/phases/18b-walkthrough.md#audit-failure-handling). General logs carry fixed failure codes. Reconcile incomplete Phase 04 test registrations, benchmark Argon2id and configure audit retention, restricted readers and alerting. The provider accepts trusted server-side login context. The browser adds local throttles. Size the session cap, configure upstream limits and verify the TLS and source address topology before exposing the service. Both opt-in authorization profiles attach the validated client to interactive OAuth logins. Direct logins retain a null client identifier.

## Learning sequence

| Phases | Focus |
|---|---|
| 01–03 | Boot and persistence, identity, Spring Security filter chains |
| 04 | Authenticator registry and lifecycle |
| 05 | Password credentials, Keycloak-compatible verification, silent upgrades, temporary lockout and login attempt history |
| [05A](docs/phases/05a-walkthrough.md) | Offline Keycloak migration, identity reconciliation, rehearsal and cutover planning |
| [06 · walkthrough](docs/phases/06-walkthrough.md) | [Browser sessions](docs/security/06-browser-sessions.md), login protection and correlation with sign-in outcomes |
| [06A · enrollment lab](docs/phases/06a-walkthrough.md) | Verified Mofatesh enrollment, first password and end-to-end browser sign-in |
| [07 · device credentials](docs/phases/07-walkthrough.md) | Optional device-bound WebAuthn after mobile password login |
| [08 · Sokan login](docs/phases/08-walkthrough.md) | Sokan hardware login with shared attempt history and method-specific controls |
| [09 · access decisions](docs/phases/09-walkthrough.md) | Account roles, effective permissions and OAuth scope eligibility |
| [10 · client registry](docs/phases/10-walkthrough.md) | Four client categories, delegated scopes and application provider access with `client_credentials` |
| [10A · native credentials](docs/phases/10a-walkthrough.md) | Native device-bound credentials, authentication, enrollment and revocation |
| [11 · authorization lab](docs/phases/11-walkthrough.md) | Authorization Server foundations, browser login attribution and delegation checks |
| [12 · code exchange](docs/phases/12-walkthrough.md) | Authorization Code issuance and exchange with S256 PKCE |
| [12A · native OAuth](docs/phases/12a-walkthrough.md) | Bind the [approved device enrollment](docs/decisions/002-native-device-enrollment.md) to OAuth and test first-party browserless sign-in |
| [13 · online status](docs/phases/13-walkthrough.md) | Grant lifecycle, administrative revocation and token introspection |
| [14 · resource server lab](docs/phases/14-walkthrough.md) | Online introspection from an independent API, scope checks and failure handling |
| [15 · consent](docs/phases/15-walkthrough.md) | OAuth authorization consent, partial approval and withdrawal |
| [16A · refresh families](docs/phases/16a-walkthrough.md) | Refresh token persistence, rotation and family revocation |
| [16B · HTTP refresh](docs/phases/16b-walkthrough.md) | Sokan hardware login, explicit renewal consent, rotation and family revocation |
| [16C · Android DPoP](docs/phases/16c-walkthrough.md) | Proof-bound API access, native renewal and shared replay protection |
| [17A · support lookup](docs/phases/17a-walkthrough.md) | Local token introspection, Sokan session reuse and durable read audit |
| [17B · account controls](docs/phases/17b-walkthrough.md) | Method security, suspension, restoration and evidence invalidation |
| [17C · role delegation](docs/phases/17c-walkthrough.md) | Restricted mobile role changes, assignment history and audit |
| [17D · OAuth client administration](docs/phases/17d-walkthrough.md) | Independent registration review, scope changes, credential rotation and lifecycle controls |
| [18A · Signing-key rotation](docs/phases/18a-walkthrough.md) | Guarded startup, independent fingerprints and key overlap |
| [18B · Service health and observability](docs/phases/18b-walkthrough.md) | Private probes, cached Oracle readiness and privacy controls |
| [18C–18D · Operational hardening](docs/phases/18-operational-hardening.md) | Planned capacity, recovery and retention |
| 19 | OpenID Connect |

The mobile account accepts password **or** WebAuthn. The administrator uses a separate Sokan account and an approved hardware credential. Roles cannot substitute for a required method.

Each phase begins with database review. A phase branch contains the reference implementation, tests and notes. After review and acceptance, merge the completed phase into `main` and branch the next phase from that result.
