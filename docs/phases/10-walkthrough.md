# Phase 10 · From a database registration to Spring Authorization Server

Start with the [approved four-category design](10-clients.md). This release answers a configuration question. Given a client identifier, which protocol capabilities can Dezhban safely present to Spring Security right now?

The [repository](../../dezhban-clients/src/main/java/com/khesam/clients/security/DezhbanRegisteredClients.java) uses Spring Security 7.2.0's authorization server library. A registration alone cannot authenticate a user, validate a token request or issue a grant. The existing browser and fallback chains remain the only production filter chains. [SecurityBaselineTest](../../dezhban-server/src/test/java/com/khesam/SecurityBaselineTest.java) checks both chains and verifies that the OAuth endpoints remain closed.

## 1. Three decisions for one request

Suppose a merchant service wants to submit a reconciliation batch. It knows its public identifier and holds a secret. The backend must distinguish the service from a customer whose account might be referenced in that batch.

| Decision | Owner | Evidence |
|---|---|---|
| Can this registration be used? | [Registration.usableAt](../../dezhban-clients/src/main/java/com/khesam/clients/domain/Registration.java) | Current status and cutoff, complete compatible grant, method, credential, callbacks and usable scopes. |
| Has the service authenticated? | [Spring's ClientSecretAuthenticationProvider](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/authentication/ClientSecretAuthenticationProvider.java#L96) | Submitted secret matched against a registered verifier for the exact method. Exercise the provider in isolation in this phase. |
| May this particular request proceed? | [ClientPolicy](../../dezhban-clients/src/main/java/com/khesam/clients/api/ClientPolicy.java) plus the future protocol and resource policies | A nonempty subset of assigned machine scopes for the correct API. The service must still be entitled to this particular batch. |

Contrast this with a panel operator. A confidential Sokan deployment also uses client_secret_basic, but its grant is authorization_code. It needs S256 PKCE, a registered redirect and current hardware evidence. The operator's own [effective permissions](09-walkthrough.md) must cover every requested scope. The service and panel can use the same client authentication method and have entirely different authority.

### Follow the lookup in the debugger

1. Set a breakpoint in [OracleClientsIT](../../dezhban-server/src/test/java/com/khesam/OracleClientsIT.java) at **clientSecretProviderAuthenticatesWithReadOnlyRepositoryAndRetirementDestroysVerifier**. The test creates a random secret and sends the verifier to the offline writer. Never log either value.
2. Follow [findByClientId](../../dezhban-clients/src/main/java/com/khesam/clients/security/DezhbanRegisteredClients.java) through [OracleClientRegistry](../../dezhban-clients/src/main/java/com/khesam/clients/data/OracleClientRegistry.java) to [registration.sql](../../dezhban-clients/src/main/resources/clients/registration.sql). Only one of the internal UUID and public client ID is bound to a value. Oracle compares exact strings.
3. Inspect the G, R and S rows. These represent grant types, callbacks and usable scopes. UNION ALL prevents a client with three callbacks and ten scopes from producing thirty combinations. All rows come from one READ COMMITTED statement snapshot. A JDBC projection avoids lazy-loading child collections across multiple snapshots.
4. Watch the eligibility check. A delegated scope must have at least one requirement and every required permission must be active. A machine scope is explicitly marked MACHINE. No unmapped customer scope becomes usable by a machine. Ineligible scopes drop out. Losing the last usable scope closes the registration.
5. Inspect [RegisteredClient.Builder](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/client/RegisteredClient.java#L530). Set the authentication method explicitly because omitting it selects client_secret_basic. In particular, a native app gets NONE. Only the single verified grant is exposed. Defaults for unused token lifetimes do not enable new grants.
6. Step into the secret provider. On successful verification Spring may call [RegisteredClientRepository.save](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/client/RegisteredClientRepository.java#L40) when an encoder requests an upgrade. Our repository rejects writes. The approved hash profile works with the pinned provider in this test. Recheck that behavior before changing Spring versions or encoders. Rotate client verifiers offline.
7. Follow the old secret through rotation, suspension and retirement. After withdrawal both SAS lookup paths return null. The [identity lookup](../../dezhban-clients/src/main/resources/clients/identity.sql) still finds a retired registration without retrieving a credential. Future grant persistence must use this distinction. Spring's [standard JDBC grant reader](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/JdbcOAuth2AuthorizationService.java#L562) relies on findById and needs deliberate handling of inactive registrations before adoption.

### How Phase 11 must use these results

[ClientRegistry.active](../../dezhban-clients/src/main/java/com/khesam/clients/api/ClientRegistry.java) returns an immutable policy without the verifier. That policy supplies the category, audience, cutoff, revision, callbacks and scopes absent from a standard Spring registration or needed by Dezhban's own checks.

- Authenticate the client according to its method. For browser flows derive the proof from [validated session evidence](../../dezhban-server/src/main/java/com/khesam/server/security/browser/SessionEvidenceGuard.java). Obtain the current user's eligible scopes from [BrowserAccess](../../dezhban-server/src/main/java/com/khesam/server/security/browser/BrowserAccess.java). Never accept the proof enum or entitlements from the request.
- Require explicit scopes. Require the exact callback on a delegated request. Check the relevant ClientPolicy method, apply protocol validation and enforce the expected revision and cutoff again before exchange. A later policy change must never expand an outstanding grant. A read snapshot covers one lookup only. Do not mix independent revisions or cache policy in the HTTP session.
- Set and validate the intended resource audience. The [JWT generator](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/token/JwtGenerator.java#L119) defaults the audience to the client ID. The registry cannot by itself enforce the correct audience, issue tokens or invalidate outstanding JWTs.
- Partners, consent-required registrations, device grants and refresh grants stay unavailable. [Native device enrollment](../decisions/002-native-device-enrollment.md) is a future first-party feature. Password authentication remains on Dezhban's website. No native credential or grant has been added in this phase.

## 2. Oracle migration order and rollback

Use the [normal owner migration](../../README.md#1-migrate). Pause policy changes. The [XML master](../../dezhban-server/src/main/resources/db/changelog/db.changelog-master.xml) appends two modules after the unchanged 009 release.

| Order | Files | Invariant |
|---|---|---|
| 010-access 01–03 | [Scope mode and candidate key](../../dezhban-access/src/main/resources/db/changelog/access/010-scope-mode/sql) | Backfill every existing scope as DELEGATED. Remove the default for future inserts. A new scope must declare its mode. |
| 010-access 04–06 | [Permission references](../../dezhban-access/src/main/resources/db/changelog/access/010-scope-mode/changelog.xml) | Existing links become DELEGATED. Validate the composite reference before dropping the old one. A machine scope cannot acquire human permission requirements. |
| 010-clients 01–02 | [Client columns](../../dezhban-clients/src/main/resources/db/changelog/clients/010-clients/sql/01-client.sql) and [checks](../../dezhban-clients/src/main/resources/db/changelog/clients/010-clients/sql/02-client-keys.sql) | Method, category, mode and credential fields must agree. Explicit null checks matter because an unknown Oracle CHECK result can pass. |
| 010-clients 03–09 | [Collections, keys and reverse index](../../dezhban-clients/src/main/resources/db/changelog/clients/010-clients/sql) | Every child shares the registration's mode. The same discriminator links to the scope catalog. The assignment cannot bridge delegated and machine authority. |
| 010-clients 10 | [Web privileges](../../dezhban-clients/src/main/resources/db/changelog/clients/010-clients/sql/10-runtime.sql) | SELECT only on four new tables. No default clients or grants. |

Stop writes and remove temporary publisher privileges before reversing. The [client rollback guard](../../dezhban-clients/src/main/resources/db/changelog/clients/010-clients/rollback/guard.sql) stops at ORA-20101 before the first revoke if registrations, machine scopes or downstream foreign keys exist. The [scope guard](../../dezhban-access/src/main/resources/db/changelog/access/010-scope-mode/rollback/guard.sql) separately protects the mode distinction. A clean rollback restores the original FK before dropping the replacement. Verify the ledger first. Never run a fixed rollback count against an unknown deployment. Prefer forward correction after provisioning. Oracle DDL commits implicitly.

## 3. Publish and withdraw a client

[ClientPublisher](../../dezhban-clients/src/main/java/com/khesam/clients/provisioning/ClientPublisher.java) is an offline Java entry point for a trusted deployment job. It is intentionally outside Spring component scanning and has no HTTP controller or command-line credential arguments. The repository includes the publisher API and the [executable integration fixture](../../dezhban-server/src/test/java/com/khesam/OracleClientsIT.java). A production operator must supply its own approved change input, data source, secret manager and independent audit trail.

1. Review the public ID, immutable category, method, audience, complete allowed scope list, lifetimes and exact callbacks. Prove domain ownership, native app association and absence of open redirects externally. A parser cannot establish those facts. Ensure the resource owner has approved the scope-to-API assignments. An audience field alone does not provide that assurance.
2. Use a separate, normally locked DEZHBAN_PUBLISH account. Apply [temporary grants](../../db/oracle/phase-10-publisher-grants.sql) as a DBA after migration. Keep the password out of the web deployment. Control the job and audit the database account. Its direct DML privileges can bypass application checks if issued to an untrusted operator.
3. For client_secret_basic generate at least 32 cryptographically random bytes and use unpadded base64url to create a secret within bcrypt's input limit. Transfer it once through a secret manager. Supply only a Spring `{bcrypt}` verifier with a bcrypt cost of 12 and a future expiry. This cost is an initial implementation choice. Benchmark on production hardware and rate-limit the future token endpoint. Never reuse user password encoders, log binds, include secrets in tickets or serialize internal registrations. One verifier requires coordinated rotation.
4. Instantiate the publisher with the trusted operator data source and UTC clock. Keep application and database clocks synchronized. Submit a complete Publication. Version zero [stages](../../dezhban-clients/src/main/resources/clients/operations/stage.sql) a new UUID as disabled in the transaction. An edit uses the actual expected version. The [compare-and-set update](../../dezhban-clients/src/main/resources/clients/operations/publish.sql) takes the parent lock before replacing any child list. A stale change fails. Immutable keys, category, method and audience require a new registration to change.
5. The publisher replaces the [collections](../../dezhban-clients/src/main/resources/clients/operations) and reads its own writes on the same connection. It compares all requested callbacks and scopes. Invalid data, a mixed scope assignment or an unavailable registration rolls back the transaction. Record the returned version with the reviewed change. Do not retry a conflict by automatically accepting a newer revision.
6. Use [withdraw](../../dezhban-clients/src/main/resources/clients/operations/withdraw.sql) with the internal ID, expected version and DISABLED or RETIRED. Suspension advances the client cutoff. Republication preserves it. Retirement clears the verifier and expiry, preserves identifiers and blocks republication. Destroy distributed credentials in the client secret store as well.
7. Close sessions, lock the publishing account and run the [revoke script](../../db/oracle/phase-10-publisher-revoke.sql). Keep the independent actor, time, change reference and old and new revision numbers. No production client credentials are supplied here.

## 4. Practical test plan

The first command requires no database. For the second, follow the [Oracle fixture setup](../../README.md#3-run-the-oracle-integration-test). Use a disposable PDB. Tests commit randomly named clients and therefore block destructive rollback. Supply DEZHBAN_PUBLISH_PASSWORD after granting the operator privileges to exercise the restricted path. Without it only the test fixture uses the owner for publishing. Runtime reads and negative privilege tests still use DEZHBAN_APP.

```sh
mvn -pl dezhban-clients -am -Dtest=ClientPolicyTest,RegistrationTest -Dsurefire.failIfNoSpecifiedTests=false test
mvn -pl dezhban-server -am -Poracle-it -Dit.test=OracleClientsIT verify
```

| Test | What to check |
|---|---|
| [ClientPolicyTest](../../dezhban-clients/src/test/java/com/khesam/clients/api/ClientPolicyTest.java) | Different user and client ceilings, empty requests, case-sensitive callbacks, wrong factor, cutoff boundary. |
| [RegistrationTest](../../dezhban-clients/src/test/java/com/khesam/clients/domain/RegistrationTest.java) | Unsafe callbacks, invalid verifier identifiers and costs, expiry, consent and partner rejection. |
| [OracleClientsIT](../../dezhban-server/src/test/java/com/khesam/OracleClientsIT.java) | Compare a public app, confidential Sokan and a machine registration. Disable a scope, rotate a secret and race two callback replacements. Inspect the rollback on an unapproved callback or unmapped scope. |
| [OracleAccessIT](../../dezhban-server/src/test/java/com/khesam/OracleAccessIT.java) | Regression check that every required permission still matters and case-distinct scopes stay isolated. |

**Deployment limits.** Verify on Oracle 19c with your PDB's character set, comparison settings and index block size. Exercise representative quantities of registered callbacks and permitted scopes. The local fixture cannot validate real partner ownership, key custody, network deployment, browser return paths or production token lifetimes.

## 5. Verification record

The clean reactor build with both `oracle-it` and `oracle-import-it` passed **111 standard tests and 56 integration tests** with no failures or skips. The run used Java 25.0.5, Maven 3.9.16, Spring Boot 4.2.0, Spring Security 7.2.0 and Oracle Free 23.26.4.

A disposable Phase 09 database held a delegated scope and its permission mapping before the upgrade. All 16 changesets applied. Both records retained delegated status. Liquibase rolled back the empty registry with the original mapping intact, then reapplied the release. A populated registry triggered ORA-20101. The publication tests used the separate DEZHBAN_PUBLISH account. Locking it and running the revocation script left zero direct grants. No production database was accessed.
