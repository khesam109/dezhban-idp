# Phase 17A · A Sokan support lookup

A customer reports that a feature is missing. A support case already identifies their mobile account by its **subject UUID**. The panel can answer two questions. Is the account enabled? Is the expected role still assigned, and is that role active? It cannot search by national ID, view contact details, grant a role or enable an account.

**Policy decision.** A reviewed support operator may look up **any mobile subject**. This assumes one organization with a common support team. There is no case, tenant or branch restriction. Leave the feature disabled if that assumption does not hold. The [database review](17a-sokan-administration.md) explains what the audit can prove.

**Later response fields.** Phase 17B adds the account version header. [Phase 17C](17c-walkthrough.md#2-try-one-change) adds a decimal string named `assignmentId` to each role for exact revocation. The sample below shows the original 17A response.

## 1. Follow one request

| Time | Browser and Sokan backend | Dezhban |
|---|---|---|
| 09:00 | The operator signs in with the company's hardware token. | The browser receives a rotated session cookie. The login evidence records the Sokan subject and hardware credential. |
| 09:07 | The operator opens a case. Sokan starts a new authorization request with state and S256 PKCE for the support registration. | The existing session is still valid. Dezhban rechecks the hardware evidence, client and effective access. The first-party registration skips consent. The browser returns a code to the registered callback. |
| 09:07 | The backend verifies state and exchanges the code using its Basic credential, exact callback and PKCE verifier. | The issuer returns an access JWT with at most five minutes of life. This client gets no refresh token. |
| 09:08 | The backend sends the token and customer subject to the lookup API over HTTPS. | The API verifies the token online, checks the operator and commits one read record before releasing a result. |
| 09:13 | Sokan needs another lookup. | The earlier token is expired. A new authorization request may reuse a still-valid browser session. An expired session requires hardware login again. |

**Which session matters?** The [browser session](06-walkthrough.md) belongs to the authorization journey. Its [default limits](../../dezhban-server/src/main/java/com/khesam/server/security/browser/BrowserPolicy.java) are 15 minutes idle and eight hours absolute. The [session guard](../../dezhban-server/src/main/java/com/khesam/server/security/browser/SessionEvidenceGuard.java) and [delegation decision](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/DelegationDecision.java) still apply. The support API never reads this session. A lookup cannot keep it alive. Closing the browser or losing the Tomcat session does not automatically revoke an issued JWT. On sign-out the Sokan backend should [revoke its token](13-walkthrough.md) and clear its own session.

The relaxation removes an extra hardware prompt based on proof age, a separate consent screen and a manually configured revision number. It preserves live certificate validation and the five-minute **access token** ceiling. A stolen bearer can be replayed while active. Keep it on the backend, protect the panel's own cookie-authenticated actions against CSRF and isolate this pilot. Reassess fresh authentication and sender constraints before exposing write operations.

## 2. Try the endpoint

Start with the [automated journey](#5-test-and-debug) for a working example without company hardware. With a configured Sokan backend, the request on the wire looks like this. The backend HTTP client should compute Content-Length.

```http
POST /admin/accounts/lookup HTTP/1.1
Host: issuer.example.org
Authorization: Bearer <short-lived support access token>
Content-Type: application/x-www-form-urlencoded
Content-Length: 44

subject=6ac428e4-8870-4ec1-945c-e9b16c19a319
```

```json
{
  "subject": "6ac428e4-8870-4ec1-945c-e9b16c19a319",
  "enabled": true,
  "roles": [
    {"code": "MOBILE_CUSTOMER", "status": "ACTIVE"},
    {"code": "TRANSFER_USER", "status": "DISABLED"}
  ]
}
```

These are example roles. A disabled role can explain a missing feature. A revoked assignment disappears. A mobile account with no assignments has an empty list. A disabled account remains visible. This list describes assignments and does not compute the customer's effective permissions.

| HTTP | What the backend should do | Durable decision |
|---|---|---|
| 200 | Display the projection. | ALLOWED |
| 400 | Correct the request. Use one canonical lowercase UUID, one form field, no cookies, query or extra identity fields. | None |
| 401 | Check the bearer, audience and registration. A withdrawn role can already have made the token inactive. | None |
| 403 | Stop and review operator access. The authenticated request failed the final permission gate. | DENIED |
| 404 | Report no matching mobile account. Unknown and Sokan subjects look identical. | NOT_FOUND |
| 429 | Back off. Local fixed windows allow 600 calls per source and 60 per verified actor each minute. | None |
| 503 | Treat the result as unavailable. Check trust, Oracle and audit health before retrying. | No confirmed decision |

Every committed decision includes a server-generated `X-Request-Id` in the response. A lost response or ambiguous commit can leave an audit row even when the caller saw no result. A retry gets a new ID. Responses specify `Cache-Control: no-store`. Keep access tokens, request bodies, subject IDs and response bodies out of logs and tracing. Apply aggregate limits at the network edge if multiple instances or shared source addresses are introduced.

## 3. Read the Spring code in order

1. [SupportConfiguration](../../dezhban-server/src/main/java/com/khesam/server/config/SupportConfiguration.java) installs chain 9 for `/admin/**`, ahead of the browser chain. Spring selects the first matching chain. Only the lookup POST is authorized. The chain is stateless and has no saved request or logout. CSRF is disabled here because the API accepts only explicit bearer credentials. [SupportAdmission](../../dezhban-server/src/main/java/com/khesam/server/security/admin/SupportAdmission.java) enforces the HTTPS issuer origin, known body length up to 128 bytes, exact form media type, source limits and header rules. The browser chain keeps CSRF protection.
2. Spring Security 7.2.0's [BearerTokenAuthenticationFilter](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-resource-server/src/main/java/org/springframework/security/oauth2/server/resource/web/authentication/BearerTokenAuthenticationFilter.java) submits the bearer credential to the [opaque token provider](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-resource-server/src/main/java/org/springframework/security/oauth2/server/resource/authentication/OpaqueTokenAuthenticationProvider.java). Here **opaque** describes how the resource server delegates validation. The credential on the wire is still a signed JWT.
3. [SupportIntrospector](../../dezhban-server/src/main/java/com/khesam/server/security/admin/SupportIntrospector.java) implements [OpaqueTokenIntrospector](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-resource-server/src/main/java/org/springframework/security/oauth2/server/resource/introspection/OpaqueTokenIntrospector.java). Because both services run inside Dezhban, it calls [TokenActivity.inspect](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/TokenActivity.java) directly. The [banking API](14-walkthrough.md) runs separately and still calls the HTTPS introspection endpoint. Local inspection checks the signature, issuer, audience, stored grant, current credential and certificate, account, client revision and delegated scopes. A valid banking JWT cannot be used here.
4. Only the configured confidential Sokan client with hardware evidence can produce the operator principal. The [controller](../../dezhban-server/src/main/java/com/khesam/server/web/SupportController.java) obtains it from Spring Security. The caller supplies only the **target**. Authentication happens before the [transactional service](../../dezhban-server/src/main/java/com/khesam/server/application/AccountLookup.java), so no lookup transaction waits for the certificate service.
5. [JdbcMobileAccountReads](../../dezhban-access/src/main/java/com/khesam/access/data/JdbcMobileAccountReads.java) composes the [shared permission query](../../dezhban-access/src/main/resources/access/effective-access.sql) with the [mobile projection](../../dezhban-access/src/main/resources/access/mobile-account.sql). The scope limits the token. A direct check for `MOBILE_ACCOUNT_READ` protects against a future scope mapping mistake. One Oracle statement gives the final local permission check and target read the same snapshot. Zero rows means the operator was denied. An outer join with a null target means the operator passed and no mobile user matched. A later revocation cannot recall data already released.
6. The service [inserts the audit](../../dezhban-access/src/main/resources/access/record-read.sql) and returns a decision. A normal denial commits. An insert or commit failure prevents the controller from returning the projection. Grant and JWT IDs are snapshots, so [expired grant cleanup](../../db/oracle/phase-12-expired-grants.sql) can run independently. The stored outcome means permission to release data, without guaranteeing network delivery.

## 4. Enable a reviewed registration

The automated test performs its own setup. For an isolated manual deployment, follow these steps.

1. Apply the [master changelog](../../dezhban-server/src/main/resources/db/changelog/db.changelog-master.xml) using the existing [migration procedure](../../README.md#connect-to-oracle-19c). The [17A XML](../../dezhban-access/src/main/resources/db/changelog/access/017a-account-read/changelog.xml) runs after 16C. The separate Oracle files create the [audit table](../../dezhban-access/src/main/resources/db/changelog/access/017a-account-read/sql/01-table.sql), [constraints](../../dezhban-access/src/main/resources/db/changelog/access/017a-account-read/sql/02-constraints.sql), [indexes](../../dezhban-access/src/main/resources/db/changelog/access/017a-account-read/sql/03-indexes.sql) and [runtime INSERT grant](../../dezhban-access/src/main/resources/db/changelog/access/017a-account-read/sql/04-runtime.sql). The runtime account cannot read or change audit history.
2. In a separate owner session, review and run the [one-time catalog script](../../db/oracle/phase-17a-support-catalog.sql) if these names are unused. It creates a Sokan role, permission, scope and two mappings. A collision stops the script for review. These are optional operational data. Schema migration grants nobody access.
3. Through the [offline assignment process](09-walkthrough.md), use [grant-role.sql](../../dezhban-access/src/main/resources/access/operations/grant-role.sql) with the operator's internal account ID, `SOKAN_USER`, `SOKAN_SUPPORT_READER` and the change actor. Require one affected row. Never assign this to the mobile identity.
4. Use the existing [offline publisher](../../dezhban-clients/src/main/java/com/khesam/clients/provisioning/ClientPublisher.java) and [registration procedure](10-walkthrough.md). Publish a new, dedicated client using the settings below. Keep the existing banking and renewal registrations separate.
5. Configure [hardware trust](08-walkthrough.md), [HTTPS issuer and signing](12-walkthrough.md) and [token lifecycle](13-walkthrough.md). Enable `hardware,authorization-code,token-lifecycle`. Set `dezhban.admin.client-id` to the exact public ID from step 4, for example `sokan-support`. Enable `dezhban.lifecycle.client-revocation=true` to let the backend revoke its own token. Leave the admin property absent elsewhere. Neither a hardware provisioning process nor a migration process should serve requests.

| Registration field | Suggested value |
|---|---|
| Identity | New internal UUID, expected version 0, client ID `sokan-support`, name Sokan Support, category `SOKAN` |
| Audience and scopes | `urn:dezhban:admin` and only `dezhban.accounts.read` |
| Grant and method | Authorization code with S256 and `client_secret_basic`. Use the ordinary publisher and no refresh or native option. |
| Secret and callback | Fresh random backend secret, approved expiring bcrypt verifier, exact owned HTTPS callback |
| Consent | `false` for this reviewed first-party client. The API also respects an existing consent requirement if the client owner chooses one. |
| Lifetimes and format | 90-second code, 300-second access JWT, `self-contained` |

For rollback, remove the opt-in property, restart the web process, withdraw the registration and revoke the assignment using its [assignment ID](../../dezhban-access/src/main/resources/access/operations/revoke-role.sql). Preserve historical evidence. Stop writers before any rollback DDL. The [first rollback guard](../../dezhban-access/src/main/resources/db/changelog/access/017a-account-read/rollback/guard.sql) refuses to drop a table with evidence. Oracle DDL commits implicitly. Prefer leaving the additive schema in place once used. Agree on restricted audit readers, retention and independent export before production. An INSERT-only credential limits routine changes but cannot guarantee the authenticity of rows written by a compromised process.

## 5. Test and debug

Use Java 25 and the [isolated Oracle variables](../../README.md#3-run-the-oracle-integration-test). From the repository root run either the short exercise or the full suite.

```sh
mvn -pl dezhban-server -am test -Dtest=SupportIntrospectorTest,SupportControllerTest,OracleAdminIT -Dsurefire.failIfNoSpecifiedTests=false
mvn -Poracle-it clean verify
```

- [OracleAdminIT](../../dezhban-server/src/test/java/com/khesam/server/security/browser/OracleAdminIT.java) uses [synthetic hardware and certificate status](../../dezhban-server/src/test/java/com/khesam/server/security/browser/HttpsHardwareLab.java), [disposable client registrations](../../dezhban-server/src/test/java/com/khesam/server/security/browser/AuthorizationFixture.java), real HTTPS, Spring filters, the code exchange and Oracle. Observe the first hardware login for a banking client and session reuse for the support client. Try stepping through the same-audience wrong-client rejection, an invalid bearer, a cookie, a duplicate subject, two indistinguishable misses and a disabled mobile account. Then watch the assigned role become disabled and disappear after revocation.
- In the same test, compare a validator outage, revocation and role withdrawal. To reproduce a precise race, the test obtains the verified operator, withdraws the role and calls the transactional service directly. That last check should return DENIED and persist it. Reusing the decision ID forces a real insert failure. The runtime privilege assertion and rollback refusal use the same test PDB.
- [SupportIntrospectorTest](../../dezhban-server/src/test/java/com/khesam/server/security/admin/SupportIntrospectorTest.java) simulates an active token after the online check. It accepts a seven-minute-old hardware proof with a fresh token and rejects other authentication methods, a changed registration revision, broader scopes and a refresh-enabled client. Simulating the machine case here avoids introducing a new grant type.
- [SupportControllerTest](../../dezhban-server/src/test/java/com/khesam/server/web/SupportControllerTest.java) runs without Oracle. A simulated write failure after an allowed projection must produce an empty 503. Repeated denials demonstrate 403, unique decision IDs and per-operator throttling.
- For breakpoints, start at `SupportIntrospector.introspect`, then `AccountLookup.decide`, `JdbcMobileAccountReads.lookup` and the return to `SupportController.lookup`. Inspect the operator and target separately. Avoid printing the bearer. Run a second time without suspending the application if a breakpoint caused a code or token to expire.

The lab does not certify Oracle 19c deployment, production CA behavior, physical USB middleware, a panel UI or cross-organization isolation. A machine grant has no human hardware proof. Phase 17A adds no machine-token issuance and no account mutations.
