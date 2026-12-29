# Phase 17C · Changing a mobile role from Sokan

Read the [approved Oracle design](17c-role-delegation.md) alongside the [HTTPS test](../../dezhban-server/src/test/java/com/khesam/server/security/browser/OracleRoleDelegationIT.java). In the test, start at `delegationChecksIdentityPolicyHistoryAndCutoffs`, then follow `lifecycle`. The client, operator, certificate and customer are disposable fixtures. The authorization code exchange, token checks, database writes and HTTPS requests run through the application.

## 1. Follow two different people

Imagine a customer holding the role BASIC through assignment 701. The role supplies a permission required for an API scope. An operator needs to remove it. There are three separate authorization decisions.

| Question | Authority | Where to follow it |
|---|---|---|
| May this Sokan client request a management token for the operator? | The client's registration, authorization code with S256 PKCE, operator's hardware proof and eligible scopes | [Phase 12](12-walkthrough.md) and [delegation decision](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/DelegationDecision.java) |
| May this operator perform this action on this account now? | A live management token, direct permission, verified identities, role policy and current account state | [RoleDelegation](../../dezhban-server/src/main/java/com/khesam/server/application/RoleDelegation.java) and [Oracle procedure](../../dezhban-access/src/main/resources/db/changelog/access/017c-role-change/sql/05-procedure.sql) |
| What may the customer do after a fresh login? | The union of permissions from remaining active roles, every scope requirement, client limits, requested scopes and applicable consent | [Access query](../../dezhban-access/src/main/resources/access/effective-access.sql) and [Phase 15](15-walkthrough.md) |

A second role can still supply the removed permission. Inspect the remaining assignments before concluding that a particular business capability disappeared. No operator can directly mint an access token, grant a scope, edit a role definition or change a Sokan assignment through this endpoint.

### Which session matters?

Sokan protects its own panel session, validates CSRF on its browser forms and asks the operator to confirm the exact change. The Dezhban browser session supplies the original hardware authentication during the OAuth authorization request. The confidential Sokan backend exchanges the code and holds the access token. Keep client secrets and bearer tokens out of the browser.

The admin POST uses a third, request-local security context. It rejects cookies, never creates a login session and cannot extend the browser's idle timer. A token issued at 09:04 from a 09:00 hardware proof becomes unusable for this operation at 09:05 even if the JWT expires later. An earlier token or certificate deadline wins. Arrange a fresh hardware login when needed, including a CSRF-protected logout if the old browser session would otherwise be reused. See [Phase 06](06-walkthrough.md) and [the exact clock boundaries](../../dezhban-server/src/test/java/com/khesam/server/security/admin/ControlEvidenceTest.java).

## 2. Try one change

The [reader](17a-walkthrough.md) calls `POST /admin/accounts/lookup` using its own token. Capture the version header and role list from the **same response**. This phase adds `assignmentId` to each role. Check strict JSON clients before rollout. Example values below are illustrative.

```http
X-Account-Version: 12
Content-Type: application/json

{"subject":"6ac428e4-8870-4ec1-945c-e9b16c19a319","enabled":true,"roles":[{"code":"BASIC","status":"ACTIVE","assignmentId":"701"}]}
```

The management client sends a bounded HTTPS form. Generate one command UUID per confirmed action. The HTTP client supplies Content-Length. Send no cookies or query parameters.

```http
POST /admin/accounts/roles HTTP/1.1
Authorization: Bearer <management-access-token>
Content-Type: application/x-www-form-urlencoded

command=fd92c09a-5264-4314-86a1-2ea00553b451&subject=6ac428e4-8870-4ec1-945c-e9b16c19a319&version=12&role=BASIC&action=REVOKE&reason=ACCESS_REMOVED&assignment=701
```

A successful revoke returns the closed assignment ID. The decision ID also appears in `X-Request-Id`.

```json
{"id":"52af95a1-822e-4d34-a23b-d3b88f609f5e","version":"13","assignment":"701"}
```

A later grant needs a new review, the current version and a new command UUID. Omit the assignment field entirely. A successful response contains the newly allocated assignment ID.

```text
command=c5393ab7-6b96-4f60-bd0e-253bc89949e0&subject=6ac428e4-8870-4ec1-945c-e9b16c19a319&version=13&role=BASIC&action=GRANT&reason=ACCESS_APPROVED
```

Use uppercase role codes, one value per field and canonical UUIDs. REVOKE also accepts SECURITY_REVIEW. Keep the two numeric identifiers as strings through any JavaScript layer. Never repair a stale request by substituting the latest version or assignment.

| HTTP status | Sokan behavior |
|---|---|
| 200 | Display the receipt. Reload for current state, since a retry can return a historical result. |
| 400 | Check exact field names, action/reason, identifier formats and request framing. |
| 401 | Check the selected registration and bearer proof. A fresh hardware login may be necessary. |
| 403 | Stop. Check operator entitlement, policy and verified identities. Never expose the national ID comparison. |
| 404 | The subject is outside the mobile lookup or missing. |
| 409 | Reload and obtain a new decision. Includes disabled accounts, stale versions, assignment conflicts and changed payloads under the same key. |
| 429 or 503, timeout or lost response | Back off. Retry the identical command with the same operator and registration. Never assume a network failure proves rollback. |

## 3. Trace the Spring Security and transaction boundaries

1. [RoleDelegationConfiguration](../../dezhban-server/src/main/java/com/khesam/server/config/RoleDelegationConfiguration.java) installs an exact route when the property and profiles match. The [shared filter chain](../../dezhban-server/src/main/java/com/khesam/server/config/SupportConfiguration.java) disables CSRF for this stateless bearer endpoint. [SupportAdmission](../../dezhban-server/src/main/java/com/khesam/server/security/admin/SupportAdmission.java) enforces origin, headers, form encoding and a 512-byte limit. Browser routes retain their own protections.
2. Spring Security's [bearer filter](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-resource-server/src/main/java/org/springframework/security/oauth2/server/resource/web/authentication/BearerTokenAuthenticationFilter.java) uses [opaque token support](https://docs.spring.io/spring-security/reference/7.2/servlet/oauth2/resource-server/opaque-token.html). The wire token is a JWT. [ControlIntrospector](../../dezhban-server/src/main/java/com/khesam/server/security/admin/ControlIntrospector.java) delegates to local [TokenActivity](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/TokenActivity.java). This avoids an HTTP round trip to the same issuer. It checks the signed token, live grant and registration, exact singleton scope, audience, proof and certificate trust. Remote certificate validation happens before database locks.
3. [RoleDelegationController](../../dezhban-server/src/main/java/com/khesam/server/web/RoleDelegationController.java) accepts only the command. The Spring [method security interceptor](https://docs.spring.io/spring-security/reference/7.2/servlet/authorization/method-security.html) checks `SCOPE_dezhban.roles.manage` on the injected service. The service derives the actor from the verified principal and separately checks `MOBILE_ROLE_MANAGE`. Requiring the direct permission protects against an accidentally weakened scope mapping.
4. In [RoleDelegation.decide](../../dezhban-server/src/main/java/com/khesam/server/application/RoleDelegation.java), look up a [receipt](../../dezhban-access/src/main/resources/access/role-receipt.sql), lock the [mobile account](../../dezhban-identity/src/main/java/com/khesam/identity/data/repository/UserRepository.java), then look up the receipt again. A competing writer may have committed while this request waited. Replay still requires current authority. The unique key combines registration, actor and command. Requests for different targets can race on that key. The losing transaction must roll back before the winner is read in a fresh transaction.
5. [JdbcRoleChanges.apply](../../dezhban-access/src/main/java/com/khesam/access/data/JdbcRoleChanges.java) requires an existing transaction. Oracle locks the role and policy, checks the reviewed version, compares verified people inside Oracle and verifies that the actor holds the permission. It inserts a new assignment or closes the exact open row, including when a role has been disabled. A missing policy prohibits either change. No commits take place in PL/SQL.
6. [AccountService.invalidateEvidence](../../dezhban-identity/src/main/java/com/khesam/identity/application/AccountService.java) flushes Hibernate's version update. The service verifies the version increment and strictly later cutoff. [Recording the receipt](../../dezhban-access/src/main/resources/access/record-role.sql) through JDBC uses the same transaction. Rechecking local authorization after the write catches expiry during lock waits. Unexpected persistence errors and late authorization loss roll everything back. A normal refusal can commit a receipt without modifying the account. Early rejection before a command reaches the service creates no business receipt.

### Why the customer signs in again

Suppose the operator removes 701 and later grants 819. The original JWT could still have a valid signature and an unexpired time window. Checking only current permissions would make it eligible again after the regrant. Advancing NOT_BEFORE on each change invalidates all earlier login evidence, even where permission sets overlap. The first representable microsecond after the operation also rejects evidence from the same clock tick. Monitor clock skew across services.

The next [guarded session request](../../dezhban-server/src/main/java/com/khesam/server/security/browser/SessionEvidenceGuard.java), [code exchange](../../dezhban-grants/src/main/resources/grants/consume.sql), [online token check](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/TokenActivity.java) or [Android renewal](../../dezhban-grants/src/main/resources/grants/dpop/window.sql) evaluates that evidence. Existing login credentials and device registrations survive. An already authorized API request can finish. Offline JWT validation or cached positive decisions would delay invalidation.

Disabled accounts are excluded. [Phase 17B restoration](17b-walkthrough.md) requires the exact suspension version and cutoff. Changing either during a hold would block restoration. For urgent offline removal follow the [suspension rule](17c-role-delegation.md#4-atomicity-and-the-cost-of-changing-roles).

## 4. Deploy with the route disabled

1. Follow [Oracle bootstrap](../../README.md#connect-to-oracle-19c). A DBA applies [the new owner grant](../../db/oracle/phase-17c-grants.sql) in the intended PDB before migration. Keep schema ownership and the runtime login separate. Keep `dezhban.admin.role-client-id` unset.
2. Run the existing migration profile. The [master](../../dezhban-server/src/main/resources/db/changelog/db.changelog-master.xml) includes [six Oracle changesets](../../dezhban-access/src/main/resources/db/changelog/access/017c-role-change/changelog.xml) after 17B. Each has a separate [rollback file](../../dezhban-access/src/main/resources/db/changelog/access/017c-role-change/rollback).
3. Review the [one-time catalog script](../../db/oracle/phase-17c-role-catalog.sql) in an isolated owner session. An existing name aborts the script. It provisions the permission, scope, operator role and mappings only. Follow [Phase 09](09-walkthrough.md) to assign SOKAN_ROLE_MANAGER offline to approved hardware operators. Each needs verified profile evidence. Provision lookup rights separately. Review the actual identity evidence before setting a verification timestamp.
4. Publish one confidential SOKAN registration through [client provisioning](10-walkthrough.md). Use a unique ID, exact HTTPS callback, `client_secret_basic`, authorization code only, S256 PKCE, audience `urn:dezhban:admin`, sole scope `dezhban.roles.manage`, JWT lifetime at most 300 seconds, no refresh, and no consent for this first-party panel. Never reuse the read or control registration.
5. Approve ordinary mobile roles offline as described below. Keep high-impact, financial approval and administrative roles outside this list. Then configure `dezhban.admin.role-client-id` with that public client ID under the [hardware issuing profiles](../../dezhban-server/src/main/java/com/khesam/server/security/admin/SupportIntrospector.java). Test negative cases before exposing the route.

| Order | Oracle object | Operational check |
|---|---|---|
| 1 | [Tables](../../dezhban-access/src/main/resources/db/changelog/access/017c-role-change/sql/01-tables.sql) | No default policies and no backfill of earlier assignments. |
| 2 | [Constraints](../../dezhban-access/src/main/resources/db/changelog/access/017c-role-change/sql/02-constraints.sql) | Typed role FK, closed action and reason pairs, one receipt per retry key, complete results only on APPLIED. |
| 3 | [Indexes](../../dezhban-access/src/main/resources/db/changelog/access/017c-role-change/sql/03-indexes.sql) | Search by actor, target and assignment. |
| 4 | [View](../../dezhban-access/src/main/resources/db/changelog/access/017c-role-change/sql/04-view.sql) | Retry readers cannot fetch hardware login or JWT metadata through this view. |
| 5 | [Procedure](../../dezhban-access/src/main/resources/db/changelog/access/017c-role-change/sql/05-procedure.sql) and [compilation check](../../dezhban-access/src/main/resources/db/changelog/access/017c-role-change/sql/check.sql) | Liquibase submits each PL/SQL block intact. Inspect USER_ERRORS on failure. |
| 6 | [Runtime privileges](../../dezhban-access/src/main/resources/db/changelog/access/017c-role-change/sql/06-runtime.sql) | EXECUTE on the procedure, INSERT on receipts and SELECT on the result view. No new direct assignment or policy writes. |

### Publish policy safely

The following files use named binds in a single owner transaction with auto-commit disabled. The [test publisher](../../dezhban-server/src/test/java/com/khesam/server/security/browser/OracleRoleDelegationIT.java) demonstrates how to run them. The test's fixed revision zero is specific to freshly inserted fixtures.

1. [Lock the mobile role](../../dezhban-access/src/main/resources/access/operations/lock-mobile-role.sql) by exact `roleCode`. Compare its ID, revision, status, permissions, resulting scopes and existing holders with the review. Abort on a mismatch.
2. To replace or withdraw an existing policy, [remove the reviewed approval](../../dezhban-access/src/main/resources/access/operations/withdraw-mobile-role.sql) using `roleId`, `approvedVersion` and the old `policyMode`. Require exactly one row. Withdrawal leaves assignments intact.
3. [Approve](../../dezhban-access/src/main/resources/access/operations/approve-mobile-role.sql) with `roleCode`, `reviewer`, `approvedVersion` and `policyMode`. MANAGE permits both actions for an active role. REVOKE_ONLY supports cleanup and prevents grants. Require exactly one insert. Commit only after verifying all counts. Preserve the review separately.
4. When changing role definitions or permission mappings, hold that same parent lock, withdraw approval and increment ACCESS_ROLE.VERSION in the same transaction. Require fresh review before republishing. A ROLE_PERMISSION edit by itself cannot advance that version. Review downstream scope or permission changes separately.

**Limits of the trust model.** A single authorized operator can manage approved roles across the mobile population. There is no case assignment, tenant restriction or second approver. Oracle limits the available writes but cannot establish who presented a bearer token. A compromised runtime database login could invoke the procedure directly using an eligible actor reference or fabricate an audit entry. Restrict its network access, monitor direct calls and export audit evidence independently. Keep the route disabled where these controls are insufficient.

**Rollback.** Disable the endpoint, drain in-flight work and stop policy changes. The [guard](../../dezhban-access/src/main/resources/db/changelog/access/017c-role-change/rollback/guard.sql) refuses rollback if either table contains data. On an empty installation roll back the six changesets in reverse order. Oracle DDL commits implicitly. Inspect partial results before retrying. On a used installation preserve history and deploy a forward correction. Reverting the application does not undo grants or restore old credentials.

## 5. Verify and debug

Use Java 25 and Maven 3.9.x. The [test PDB instructions](../../README.md#3-run-the-oracle-integration-test) apply. The Oracle tests create durable synthetic data and exercise TLS with test-only certificate infrastructure. Never use a production PDB.

```sh
mvn clean verify
mvn -Poracle-it clean verify -Dit.test=OracleRoleDelegationIT,OracleAccountControlIT,OracleAdminIT,OracleDpopIT,OracleAccessIT
```

| Breakpoint or test | What to observe |
|---|---|
| [RoleDelegationControllerTest](../../dezhban-server/src/test/java/com/khesam/server/web/RoleDelegationControllerTest.java) | Duplicate values, action mismatches, noncanonical numbers and a long larger than JavaScript's safe integer range. |
| [RoleDelegationTest](../../dezhban-server/src/test/java/com/khesam/server/application/RoleDelegationTest.java) | Deterministic simulations of a failed cutoff advance, authority lost during a wait, and rollback before reading a competing command. |
| [OracleRoleDelegationIT](../../dezhban-server/src/test/java/com/khesam/server/security/browser/OracleRoleDelegationIT.java) | Inspect the actual Oracle version and assignment before and after each HTTP call. Try an unverified operator, same-person target, missing or stale policy, held account, concurrent revokes and delayed retry. The audit outage is injected after the real writes. Read back the unchanged rows. |
| [OracleDpopIT](../../dezhban-server/src/test/java/com/khesam/server/security/browser/OracleDpopIT.java) | Isolate the same account cutoff while leaving the device key enabled. Verify online access and refresh both fail, then sign in again using that key. |
| [OracleAccountControlIT](../../dezhban-server/src/test/java/com/khesam/server/security/browser/OracleAccountControlIT.java) and [OracleAdminIT](../../dezhban-server/src/test/java/com/khesam/server/security/browser/OracleAdminIT.java) | Check the independent control and lookup registrations. A role-management token cannot substitute for either. |

For framework details see [Spring Security 7.2 resource server](https://docs.spring.io/spring-security/reference/7.2/servlet/oauth2/resource-server/opaque-token.html), [Spring Security 7.2 method authorization](https://docs.spring.io/spring-security/reference/7.2/servlet/authorization/method-security.html), [TransactionTemplate](https://docs.spring.io/spring-framework/reference/data-access/transaction/programmatic.html) and [Oracle 19c definer rights](https://docs.oracle.com/en/database/oracle/oracle-database/19/lnpls/invokers-rights-and-definers-rights-authid-property.html).
