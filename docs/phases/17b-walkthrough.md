# Phase 17B · What happens to a signed-in customer when support suspends their account?

Start with the [approved database design](17b-account-controls.md). The simplest way to observe the whole feature is the [HTTPS test](../../dezhban-server/src/test/java/com/khesam/server/security/browser/OracleAccountControlIT.java). It supplies two Sokan hardware identities, a mobile customer, real authorization codes, signed tokens and a disposable Oracle database. No panel installation is needed for that test.

## 1. Follow one support case

A customer has an active browser session. They ask support to put their mobile account on hold. The Sokan backend already knows the customer's opaque subject from an authorized support case. The operator looks up the account and confirms the action in the panel.

| UTC | Event | What Dezhban checks |
|---|---|---|
| 09:00 | The operator signs in with hardware. | The original login time starts the five-minute window for changes. |
| 09:02 | A [17A lookup](17a-walkthrough.md) returns enabled and version 12. | The read token and live read permission authorize the lookup. The JSON is unchanged. The version comes from the same Oracle snapshot in the new `X-Account-Version` header. |
| 09:03 | The backend obtains a separate control token using the existing Sokan session. | The original proof is three minutes old. The confidential control registration and S256 code exchange are mandatory. |
| 09:04 | Support suspends version 12. | One transaction disables the account, advances NOT_BEFORE, increments the version to 13 and records an APPLIED receipt. |
| 09:05 | The operator tries another change. | The hardware proof has reached its exclusive deadline. The control token could still be unexpired. The change requires a new hardware login. Ordinary lookup keeps its existing policy. |
| 09:12 | After review and a fresh hardware sign-in, support restores version 13. | The suspension record must match the locked subject, version **and** cutoff. Dezhban checks identity and primary mobile verification again. Restoration advances the cutoff and produces version 14. |
| 09:13 | The customer returns to the app. | Their old access token, browser evidence and refresh credential stay unusable. They can sign in again with an eligible credential. |

**Two independent sessions.** Sokan protects its own operator session and confirmation UI. Dezhban's [Tomcat session](06-walkthrough.md) establishes the hardware proof used for the authorization code. The backend keeps both client secrets and access tokens out of the browser. The administration API uses a fresh stateless security context per request. A lookup or a change cannot renew either the issuer browser session or the hardware proof. An expired hardware proof requires an explicit new sign-in, including a CSRF-protected logout first if the old browser session would otherwise be reused.

## 2. Backend contract

Read the subject using the dedicated lookup client. Capture the account version as an exact decimal string. Keep the UUID and reviewed version together. The [Phase 17C endpoint](17c-walkthrough.md) advances the account version on each applied role change. Earlier standalone assignment scripts leave it unchanged. Never use an automatically refreshed version to repair a failed change.

For a new action generate a command UUID once and keep it through network retries. This example uses a synthetic subject and a redacted token. Let the HTTP library compute Content-Length.

```http
POST /admin/accounts/change HTTP/1.1
Host: issuer.example.org
Authorization: Bearer <control access JWT>
Content-Type: application/x-www-form-urlencoded

command=fd92c09a-5264-4314-86a1-d6203c58fab6&subject=6ac428e4-8870-4ec1-945c-e9b16c19a319&version=12&action=SUSPEND&reason=CUSTOMER_REQUEST
```

A successful response includes `X-Request-Id` with the server's receipt ID. The body describes the completed action.

```json
{"id":"52af95a1-822e-4d34-a23b-d3b88f609f5e","outcome":"APPLIED","version":13}
```

For restoration, look up the account again, verify the hold was cleared, and submit a **new command ID** with the reviewed disabled version.

```text
command=086e5f91-a872-4aeb-a88a-8c97903eb334&subject=6ac428e4-8870-4ec1-945c-e9b16c19a319&version=13&action=RESTORE&reason=REVIEW_CLEARED
```

Use one copy of each field, canonical lowercase UUIDs, a nonnegative decimal version and the exact form media type shown above. The only other suspension reason is `SECURITY_REVIEW`. The [admission filter](../../dezhban-server/src/main/java/com/khesam/server/security/admin/SupportAdmission.java) requires the configured HTTPS issuer origin, known length up to 512 bytes, no transfer encoding, cookies, query parameters or ambiguous authorization headers. Caller-supplied operator details are invalid. Do not log bodies, bearer tokens or subject identifiers.

| Status | Meaning and response |
|---|---|
| 200 | Applied or identical authorized retry. The receipt is historical. Look up the account again for current state. |
| 400 | Check the form, command ID, version, action/reason pair and transport. |
| 401 | Missing or inactive token, wrong client, invalid evidence or stale hardware login. Check the client first. A new code alone cannot renew proof age. |
| 403 | Method authorization or the final locked authorization check failed. A role withdrawal already detected during introspection can produce 401. |
| 404 | Unknown and Sokan targets are indistinguishable. |
| 409 | Stale version, incorrect state, unproven suspension, failed activation prerequisites or changed command payload. Reload and review. |
| 429 | Back off. Local limits are 600 requests per source and 60 per operator per minute for the change route. |
| 503 or transport timeout | A dependency failed or the result is uncertain. Retry the identical command with the same operator and registration after recovery. |

A recorded decision carries its receipt ID in the header. Early rejections and a conflicting reuse of the same key have no new receipt. Error bodies contain no customer data. A retry of a recorded refusal returns that decision while the operator is authorized. A new business decision needs a new key.

## 3. Spring Security and transaction boundaries

1. **Select the chain.** [AccountControlConfiguration](../../dezhban-server/src/main/java/com/khesam/server/config/AccountControlConfiguration.java) creates a dedicated order-3 chain for the change path. [SupportConfiguration](../../dezhban-server/src/main/java/com/khesam/server/config/SupportConfiguration.java) shares the stateless bearer setup with the separate order-9 lookup chain. The earlier order only selects the matching route. It does not grant a higher privilege. Only the exact POST is authorized. Form login, saved requests and cookies do not authenticate this API. Keep CSRF enabled for the actual panel and issuer browser actions.
2. **Authenticate the operator.** Spring's [opaque-token provider](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-resource-server/src/main/java/org/springframework/security/oauth2/server/resource/authentication/OpaqueTokenAuthenticationProvider.java) calls [ControlIntrospector](../../dezhban-server/src/main/java/com/khesam/server/security/admin/ControlIntrospector.java). The access token is still a signed JWT. [TokenActivity.inspectHardware](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/TokenActivity.java) verifies the grant and current operator, client, scope and hardware trust. [HardwareLogin.trustedUntil](../../dezhban-authentication/src/main/java/com/khesam/authentication/application/HardwareLogin.java) bounds the status result by the certificate's expiry. Remote validation finishes before any target lock.
3. **Authorize a service call.** The [controller](../../dezhban-server/src/main/java/com/khesam/server/web/AccountControlController.java) parses a command. Spring Security's [method interceptor](https://github.com/spring-projects/spring-security/blob/7.2.0/core/src/main/java/org/springframework/security/authorization/method/AuthorizationManagerBeforeMethodInterceptor.java) checks the scope authority before entering [AccountControl.execute](../../dezhban-server/src/main/java/com/khesam/server/application/AccountControl.java). The service takes the operator from the authenticated security context. Use the injected Spring bean to cross this proxy. Constructing the class directly or calling the method through self-invocation bypasses proxy interception.
4. **Recheck local state.** Inside the transaction [AccountService.lockMobile](../../dezhban-identity/src/main/java/com/khesam/identity/application/AccountService.java) obtains a [pessimistic write lock](../../dezhban-identity/src/main/java/com/khesam/identity/data/repository/UserRepository.java) by subject and type. The original hardware proof, JWT expiry and certificate status deadline must still be valid after the wait. The latest stored grant, client, operator, factor and [effective access](../../dezhban-access/src/main/resources/access/effective-access.sql) are checked again. The scope limits the token. The separate `MOBILE_ACCOUNT_CONTROL` permission protects the operation if scope mappings change. Remote revocation after validation remains subject to the trust service's validity window.
5. **Commit one decision.** A row lock serializes concurrent writers. The reviewed version prevents a later writer from acting on stale intent after the lock is released. Hibernate's [versioned entity](../../dezhban-identity/src/main/java/com/khesam/identity/data/entity/EndUserEntity.java) and the [JDBC audit writer](../../dezhban-access/src/main/java/com/khesam/access/data/JdbcAccountChanges.java) share one transaction and datasource. Flushing sends the update to Oracle and exposes the new version. Only a successful commit makes both writes durable.

## 4. Why the receipt and the cutoff both matter

**An uncertain commit.** Suppose Oracle commits the suspension but the panel loses the response. A repeat with the same registration, operator and command ID reads the [receipt](../../dezhban-access/src/main/resources/access/change-receipt.sql). The target, action, reason and expected version must match exactly. If support has already restored the account, this response still describes the original suspension. Reusing the key with a changed payload yields a conflict. The JWT identifier can change across authorized retries.

**Two races.** A second request for the same target can wait on the first. The service reads the receipt again after the wait. Requests for two different targets do not share that lock. The unique retry key in [Oracle](../../dezhban-access/src/main/resources/db/changelog/access/017b-account-change/sql/02-constraints.sql) resolves this second race. A duplicate insert unwinds the entire transaction, including a flushed account update. A new transaction then checks authorization and compares the winning receipt. A collision with no matching receipt fails closed. An ordinary denial returns a decision so its audit row can commit.

This is why the service uses [TransactionTemplate](https://docs.spring.io/spring-framework/reference/data-access/transaction/programmatic.html) with independent transaction boundaries. The duplicate-key handler runs outside the losing transaction. Catching the exception inside that transaction could commit an unaudited state change or leave the persistence context unusable. Treat this operation as a top-level use case. An unrelated outer rollback cannot undo its independent commit.

**Restoration authority.** A disabled flag alone could mean an unfinished Mofatesh enrollment. A non-null cutoff also occurs after some credential changes. The [suspension query](../../dezhban-access/src/main/resources/access/support-suspension.sql) requires exactly one APPLIED suspension at the current subject, version and cutoff. A later account edit makes that proof stale. Resolve such cases through the responsible process. Activation prerequisites still apply, including verified identity and a verified primary mobile contact. No prior disabled account is automatically classified as a support suspension.

**Invalidation cost.** A state change modifies one END_USER row and writes one receipt, independent of how many sessions or grants the customer has. The existing [cutoff rule](../../dezhban-identity/src/main/java/com/khesam/identity/api/AccountView.java) accepts evidence at or after NOT_BEFORE only while enabled. Suspension and support restoration use the first representable microsecond after the operation and preserve any later cutoff. This also rejects a proof with the same Oracle timestamp as the operation.

| Customer artifact | Where to follow invalidation |
|---|---|
| Browser | [SessionEvidenceGuard](../../dezhban-server/src/main/java/com/khesam/server/security/browser/SessionEvidenceGuard.java) checks the original authentication time. A protected request can reject the session before Tomcat expires the object. |
| Unspent authorization code | [consume.sql](../../dezhban-grants/src/main/resources/grants/consume.sql) requires an enabled user and eligible original authentication. |
| JWT | [TokenActivity](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/TokenActivity.java) checks the live account. Signature-only validation and cached positive decisions can outlive a suspension. Keep the online check on every API request. |
| Android DPoP renewal | [NativeFlowService](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/NativeFlowService.java) and the [Oracle policy window](../../dezhban-grants/src/main/resources/grants/dpop/window.sql) use the grant's original evidence. A valid possession proof cannot revive it. |

A check that finished before suspension can still complete its request. Keep clocks synchronized and monitor drift. Restoration preserves existing roles, remembered consent, authenticator registrations, password hashes and independent lockouts. Suspected credential compromise requires a separate revocation or recovery decision.

### A timing bug uncovered during the Oracle run

The existing Sokan refresh pilot could reject the first code exchange if it completed in the same second as hardware login. For example, a login at 09:00:00.123456 and a JWT signed at 09:00:00.750000 can produce a stored JWT issued-at time of 09:00:00. Comparing the login against that rounded-down instant incorrectly denies this exchange.

[RefreshExchangeProvider](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/RefreshExchangeProvider.java) checks the original authentication time against the clock before signing. The [Oracle refresh policy](../../dezhban-grants/src/main/resources/grants/refresh/policy.sql) compares the hardware login against the exclusive end of the JWT's whole second and rejects future evidence against SYSTIMESTAMP. The account cutoff, client cutoff and trust deadline keep their full precision. The [regression test](../../dezhban-server/src/test/java/com/khesam/server/security/browser/OracleRefreshIT.java) exercises a preceding second and the same second without a sleep. This correction concerns existing renewable Sokan registrations. The control client cannot renew.

## 5. Set up a reviewed deployment

The automated journey supplies its own fixtures. For manual setup, begin with [17A provisioning](17a-walkthrough.md#4-enable-a-reviewed-registration) and leave the control property unset until the migration and policy review are complete.

### Migration order

Run the [existing migration profile](../../README.md#connect-to-oracle-19c) as the schema owner. The [master changelog](../../dezhban-server/src/main/resources/db/changelog/db.changelog-master.xml) loads the [five 17B changesets](../../dezhban-access/src/main/resources/db/changelog/access/017b-account-change/changelog.xml) after 17A. The existing owner CREATE VIEW privilege from Phase 10A is required.

| Step | Oracle file | Dependency and purpose |
|---|---|---|
| 1 | [Table](../../dezhban-access/src/main/resources/db/changelog/access/017b-account-change/sql/01-table.sql) | One immutable command outcome per scoped key. |
| 2 | [Constraints](../../dezhban-access/src/main/resources/db/changelog/access/017b-account-change/sql/02-constraints.sql) | Existing operator and client FKs, retry uniqueness, UUID and reason checks. APPLIED requires an increment of exactly one and the stored cutoff. |
| 3 | [Indexes](../../dezhban-access/src/main/resources/db/changelog/access/017b-account-change/sql/03-indexes.sql) | Actor history and targeted suspension proof. The retry key already starts with the client FK. |
| 4 | [View](../../dezhban-access/src/main/resources/db/changelog/access/017b-account-change/sql/04-view.sql) | Supplies receipt and proof columns while excluding JWT, grant and hardware timestamps. |
| 5 | [Privileges](../../dezhban-access/src/main/resources/db/changelog/access/017b-account-change/sql/05-runtime.sql) | DEZHBAN_APP receives INSERT on the new table and SELECT on its view. No new account or credential privileges. |

### Operator and OAuth client

1. Review the [one-time control catalog script](../../db/oracle/phase-17b-control-catalog.sql) and execute in a dedicated SQL*Plus owner session only if its names are unused. This creates a permission, delegated scope, role and mappings. A collision aborts the transaction. It grants no operator access.
2. Use the existing [offline assignment process](09-walkthrough.md) and [grant-role.sql](../../dezhban-access/src/main/resources/access/operations/grant-role.sql) to assign `SOKAN_ACCOUNT_CONTROLLER` to a reviewed SOKAN_USER. Grant `SOKAN_SUPPORT_READER` separately to operators performing lookups. The control route checks the control grant independently. The server does not require the caller to present a previous read receipt.
3. Publish a **second** confidential Sokan client using the [offline publisher](../../dezhban-clients/src/main/java/com/khesam/clients/provisioning/ClientPublisher.java) and [client guide](10-walkthrough.md). Use a new internal UUID, version 0 for creation, category SOKAN, an exact owned HTTPS callback, an independent expiring secret verifier and these settings.

| Setting | Value |
|---|---|
| Public ID | For example `sokan-control`, distinct from the lookup registration |
| Audience | `urn:dezhban:admin` |
| Only scope | `dezhban.accounts.control`, requiring `MOBILE_ACCOUNT_CONTROL` |
| Grant and method | Authorization code, S256 PKCE, `client_secret_basic`, no refresh grant |
| Token settings | Example 90-second code, 300-second self-contained JWT |
| Consent | Disabled for this reviewed first-party client |

4. Configure [hardware trust](08-walkthrough.md), [issuer and signing](12-walkthrough.md) and [online status](13-walkthrough.md). In addition to those settings the following example enables the two routes. Supply secrets through the existing protected configuration channels.

```properties
spring.profiles.active=hardware,authorization-code,token-lifecycle
dezhban.admin.client-id=sokan-support
dezhban.admin.control-client-id=sokan-control
dezhban.lifecycle.client-revocation=true
```

**Operational boundary.** Any authorized controller can act on any mobile subject. This release has no tenant or case restrictions, second approval, customer notification or Sokan UI. Keep the routes off if these are required. The database view still contains sensitive operational history. Limit database access, export audit evidence independently and monitor refused changes. An INSERT-capable database credential can fabricate history. Direct account maintenance must preserve version increments and cutoff monotonicity.

**Backout.** Remove the control property, restart the web application and withdraw the client and operator assignments. Preserve disabled state and the audit history. Stop writers before schema rollback. The [guard](../../dezhban-access/src/main/resources/db/changelog/access/017b-account-change/rollback/guard.sql) refuses rollback with retained rows before the first privilege change. Oracle DDL commits implicitly. On an empty installation Liquibase reverses privileges, view, indexes, constraints and table. Preserve every receipt needed to restore an outstanding suspension or to recognize a retry.

## 6. Run and debug

Use Java 25, Maven 3.9.x and the [dedicated Oracle test PDB settings](../../README.md#3-run-the-oracle-integration-test). The two Oracle journeys leave disposable test users, clients, grants and audit records. Never point them at production.

```sh
mvn -pl dezhban-server -am test -Dtest=ControlEvidenceTest,AccountControlControllerTest -Dsurefire.failIfNoSpecifiedTests=false
mvn -pl dezhban-server -am test -Dtest=OracleAccountControlIT,OracleDpopIT -Dsurefire.failIfNoSpecifiedTests=false
mvn -Poracle-it clean verify
```

- [AccountRestorationTest](../../dezhban-identity/src/test/java/com/khesam/identity/application/AccountRestorationTest.java) uses a fixed clock to test Oracle microsecond rounding, a backward clock adjustment and missing identity evidence.
- [ControlEvidenceTest](../../dezhban-server/src/test/java/com/khesam/server/security/admin/ControlEvidenceTest.java) tests exact hardware-age, certificate and token boundaries without sleeping. [AccountControlControllerTest](../../dezhban-server/src/test/java/com/khesam/server/web/AccountControlControllerTest.java) covers field ambiguity, UUID syntax, version range and reason combinations.
- [OracleAccountControlIT](../../dezhban-server/src/test/java/com/khesam/server/security/browser/OracleAccountControlIT.java) exercises actual HTTPS, a signed-in mobile browser, two synthetic Sokan keys, authorization codes and Oracle. In `lifecycle`, inspect the stale code and the original JWT after restoration. In `race`, the operators use the same command UUID and reviewed version. Their actor identities differ, so one succeeds and one conflicts.
- In `failureCases`, the test supplies an expired trust deadline and hides a winning receipt for the first two reads to simulate precise interleavings. It also omits a required cutoff on a test insert. The database constraint, transaction rollback and subsequent account reads are real. Step into `AccountControl.decide`, `AccountService.restoreMobile` and `JdbcAccountChanges.record`. Check the committed version from another transaction. Pausing too long in a debugger expires the synthetic certificate response.
- [OracleDpopIT](../../dezhban-server/src/test/java/com/khesam/server/security/browser/OracleDpopIT.java) applies the account transitions at the identity-service layer to isolate Android renewal. It checks an old access and refresh credential and then authenticates again with the **same enrolled device key**. The Sokan authorization and suspension audit are covered separately by the control journey.

For framework details see [Spring Security method authorization](https://docs.spring.io/spring-security/reference/7.2/servlet/authorization/method-security.html), [resource server opaque token support](https://docs.spring.io/spring-security/reference/7.2/servlet/oauth2/resource-server/opaque-token.html) and [Spring Data JPA locking](https://docs.spring.io/spring-data/jpa/reference/jpa/locking.html).
