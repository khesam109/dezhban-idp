# Phase 09 · Deciding what a signed-in user can do

Read the [approved six-table design](09-access.md) alongside this guide. Start with a concrete question. A Sokan operator has signed in with a company token and can read payments. An administrator grants a reviewer role while the same browser session is open. Can the operator now approve a payment?

The answer depends on the decision being made.

| Question | Authority for the answer | In this phase |
|---|---|---|
| Is the operator still authenticated with the expected method? | Current account, session and credential evidence | [SessionEvidenceGuard](../../dezhban-server/src/main/java/com/khesam/server/security/browser/SessionEvidenceGuard.java) |
| May this account perform the internal action? | A current role contributes the exact active permission | [BrowserAccess.requires](../../dezhban-server/src/main/java/com/khesam/server/security/browser/BrowserAccess.java) |
| Is the delegated scope available to this user? | The scope is active and all of its requirements are held | [EffectiveAccess.eligibleScopes](../../dezhban-access/src/main/java/com/khesam/access/api/EffectiveAccess.java) |
| May a particular client receive the scope? | Validated request, registration, account eligibility, applicable consent and protocol policy | Future client and authorization phases |
| May this operator approve **this** payment? | Object ownership, limits, separation of duties and business state | The service that owns the payment |

The payment names are teaching examples. The migration creates no business policy, new public routes or default roles. Existing mobile and Sokan account pages continue to demonstrate authentication. They do not require a fictitious payment permission. Even a Sokan user with no roles can still sign in.

## 1. Debug a real Spring Security decision

Run from the root with Java 25. This exercise runs without a database and uses the real Spring Security filter, request matcher and evidence guard with test account, authenticator and policy data.

```sh
mvn -pl dezhban-server -am -Dtest=BrowserAccessTest -Dsurefire.failIfNoSpecifiedTests=false test
```

Open [BrowserAccessTest](../../dezhban-server/src/test/java/com/khesam/server/security/browser/BrowserAccessTest.java) and debug **traceTheRealFilterWithoutPublishingABusinessEndpoint**. The first request is denied. A permission appears before the next request. The second request reaches the downstream chain with the same Authentication. The test deliberately omits the surrounding [exception translation filter](../security/04-decisions.md) so you can inspect the denial directly.

| Step | Breakpoint | Inspect |
|---|---|---|
| 1 | [AuthorizationFilter.doFilter](https://github.com/spring-projects/spring-security/blob/7.2.0/web/src/main/java/org/springframework/security/web/access/intercept/AuthorizationFilter.java#L96) | Spring supplies a lazy lookup for the Authentication in the current security context. |
| 2 | [RequestMatcherDelegatingAuthorizationManager.authorize](https://github.com/spring-projects/spring-security/blob/7.2.0/web/src/main/java/org/springframework/security/web/access/intercept/RequestMatcherDelegatingAuthorizationManager.java#L67) | The first matching rule selects a manager and passes it a request context. The example route exists only inside this test. |
| 3 | [BrowserAccess.current](../../dezhban-server/src/main/java/com/khesam/server/security/browser/BrowserAccess.java) | The authenticated principal supplies the ID, subject UUID and proof time. A user ID submitted by a browser cannot choose the account. |
| 4 | [SessionEvidenceGuard.accepts](../../dezhban-server/src/main/java/com/khesam/server/security/browser/SessionEvidenceGuard.java) | Inspect factor evidence, age, subject, account type, account cutoff and credential state. Stale evidence yields empty rights before the policy query. |
| 5 | [AuthorizationManager.authorize](https://github.com/spring-projects/spring-security/blob/7.2.0/core/src/main/java/org/springframework/security/authorization/AuthorizationManager.java#L57) | Step back into the filter with the decision. A negative decision stops the request. An abstention can continue the chain, so the Dezhban manager returns an explicit decision. |

Now debug **permissionChangeTakesEffectWithTheSameAuthenticatedPrincipal**. Reverse the direction of the policy change. The active session still has its original factor authority after revocation. A fresh check denies the action. **unavailablePolicyAbortsAuthorizationWithoutUsingAnOldDecision** demonstrates a different failure. Database errors propagate and prevent execution. Distinguish an unavailable policy store from an ordinary denial in monitoring.

### Why use a custom manager?

Spring Security's [authorization architecture](https://github.com/spring-projects/spring-security/blob/7.2.0/docs/modules/ROOT/pages/servlet/authorization/architecture.adoc) lets an application ask for a decision when the request arrives. Its [request authorization guide](https://github.com/spring-projects/spring-security/blob/7.2.0/docs/modules/ROOT/pages/servlet/authorization/authorize-http-requests.adoc) explains rule ordering and custom managers. These links target the project's 7.2.0 version.

- The [session repository](../../dezhban-server/src/main/java/com/khesam/server/security/browser/BrowserSecurityContextRepository.java) saves a small proof. Copying all permissions into that object would require refreshing or invalidating all affected sessions whenever policy changes.
- A factor authority describes how authentication succeeded. Spring's standard hasRole convention typically checks a ROLE_ authority. Dezhban's roles are administrative groupings stored in Oracle. Application routes ask for an action permission. Changing a role name or grouping should not require editing controllers.
- A future business route must enforce its own method requirements as well. If a Sokan-only action requires hardware, keep that requirement even if mobile and Sokan roles deliberately share a permission. The [production browser chain](../../dezhban-server/src/main/java/com/khesam/server/config/BrowserSecurityConfiguration.java) and [entry filter](../../dezhban-server/src/main/java/com/khesam/server/security/browser/BrowserEntryFilter.java) still limit the available routes. Phase 09 supplies the manager and exercises it in isolation. It adds no route to either allowlist.
- The standalone manager checks evidence even if it is invoked outside the entry filter. Before attaching it to a route that already evaluates hardware evidence, measure repeated checks against the external validator. Avoid duplicate calls by sharing a validated result within that request if necessary. Never reuse that result across requests.

## 2. Follow the Oracle query

[AccessPolicy](../../dezhban-access/src/main/java/com/khesam/access/api/AccessPolicy.java) takes trusted account evidence. Its caller owns proof verification. The [read adapter](../../dezhban-access/src/main/java/com/khesam/access/data/JdbcAccessPolicy.java) executes [effective-access.sql](../../dezhban-access/src/main/resources/access/effective-access.sql) with named parameters. The immutable result contains two separate sets. There is no dependency from access to authentication or identity classes. Oracle foreign keys enforce the structural relationships.

A single SQL projection fits this read path. Under Oracle READ COMMITTED, two lazy collection loads can see different commits, even inside one transaction. Here the database evaluates the grants and scope requirements at one statement snapshot. JDBC uses the existing data source and can join a caller's Spring transaction. There is no second transaction manager or persistence unit. No mutable JPA catalog entities are needed for a read-only projection. Liquibase and the Oracle tests validate these tables. Hibernate schema validation alone cannot check unmapped tables.

1. **Find held permissions.** Start with the account ID and exact subject. Check ENABLED and the inclusive NOT_BEFORE cutoff again within the SQL snapshot. Include current assignments, active roles and active permissions. DISTINCT collapses overlapping grants before the scope comparison.
2. **Count requirements.** The inner join from active scopes to requirements eliminates empty scopes. The left join retains every requirement even if the user lacks it. Compare the total requirement count with the count of matching held permissions.
3. **Keep the two namespaces separate.** A row tagged P contributes a permission. A row tagged S contributes an eligible scope. The manager checks only the first set. Binary comparison and grouping keep differently cased scope names distinct.

For an active payments.approve scope requiring PAYMENT_READ and PAYMENT_APPROVE, predict the counts before reading the result.

| Policy state | Required | Matched | Eligible |
|---|---:|---:|---|
| Only PAYMENT_READ held | 2 | 1 | No |
| Two roles grant PAYMENT_READ and neither grants PAYMENT_APPROVE | 2 | 1 | No |
| Both held | 2 | 2 | Yes |
| PAYMENT_APPROVE disabled while still required | 2 | 1 | No |
| All links removed | No group | No group | No |

Deleting only the approval requirement could grant approval to everyone with read access. Disable the scope while redesigning it or replace the requirements atomically in one reviewed DML transaction. Never mix that update with Oracle DDL, which can commit implicitly.

**Consistency boundary.** A committed revocation affects the next decision under READ COMMITTED. It cannot retroactively cancel an operation already authorized or alter an issued JWT. The separate evidence checks and the protected operation do not share a global atomic snapshot. A high-risk operation may need another check at its own commit boundary. Later token policy must define expiry, revocation and any online status checks. Keep that separate from browser session lifetime.

**Capacity.** The account lookup is selective by user ID. Work on scopes depends on the policy catalog, even for an account with few grants. There is no table of three million users multiplied by all possible scopes. Measure logical reads, latency and join plans with realistic role fan-out, scope counts and revocation history on Oracle 19c. A future query for a small requested subset may be worthwhile. Restrict candidate scopes without ever dropping a requirement for a candidate.

## 3. Deploy the schema

Follow the [migration instructions](../../README.md#1-migrate) using the DEZHBAN owner. The [master changelog](../../dezhban-server/src/main/resources/db/changelog/db.changelog-master.xml) appends [009-access](../../dezhban-access/src/main/resources/db/changelog/access/009-access/changelog.xml) after Phase 08. The XML references complete [Oracle SQL files](../../dezhban-access/src/main/resources/db/changelog/access/009-access/sql). No additional owner privilege is needed after Phase 02.

| Changesets | Action | Reason for the order |
|---|---|---|
| 01–02 | Create ACCESS_ROLE_SEQ and USER_ROLE_ASSIGNMENT_SEQ | Bounded Integer role IDs and Long history IDs have independent lifecycles. |
| 03–08 | Create three catalogs, assignment history and two policy links | Keep the parent structures available before the links. |
| 09–14 | Apply catalog and link constraints | Composite user and role keys must exist before assignment foreign keys. |
| 15–19 | Create the conditional unique index and four lookup indexes | Active grants need a uniqueness rule independent of retained history. |
| 20 | Grant SELECT on the six tables to DEZHBAN_APP | Expose the completed structure only. No sequence or write grant is needed by the web tier. |

The assignment row shares USER_TYPE between [both foreign keys](../../dezhban-access/src/main/resources/db/changelog/access/009-access/sql/12-user-role-assignment-constraints.sql). Writing MOBILE_USER for a Sokan role fails the role reference. Substituting SOKAN_USER fails the mobile account reference. The [open-grant index](../../dezhban-access/src/main/resources/db/changelog/access/009-access/sql/15-user-role-open-uk.sql) has two non-null keys while a grant is open. Both become null on revocation. Oracle omits the all-null entry, so the same role can be granted again with a new ID. Concurrent attempts to create the same open grant compete on the unique index.

**Rollback.** Quiesce writers and deploy a compatible application first. Remove any temporary operator privileges. The [guard](../../dezhban-access/src/main/resources/db/changelog/access/009-access/rollback/guard.sql) executes at the start of the final changeset's rollback, before revoking runtime access. ORA-20091 stops reversal on data or later foreign key dependencies in DEZHBAN. When empty and independent, use Liquibase to undo the 20 Phase 09 changesets in reverse order after verifying the ledger. An arbitrary count is unsafe if later releases have run. Oracle DDL commits implicitly. Investigate partial changes against the [paired rollback files](../../dezhban-access/src/main/resources/db/changelog/access/009-access/rollback) before retrying. Never delete policy or history merely to pass this check.

## 4. Operate grants separately from the web server

**Phase 17C deployment note.** Use the [reviewed role endpoint](17c-walkthrough.md) for ordinary mobile changes. The two standalone assignment statements below do not lock the account, advance the evidence cutoff or issue an administration receipt. Retire them for routine mobile use before enabling delegation. Keep Sokan operator assignments offline. See [the suspension and exceptional maintenance rules](17c-role-delegation.md#4-atomicity-and-the-cost-of-changing-roles).

A fresh installation intentionally has empty catalogs. Define business roles, permissions, scopes and both mappings in a separately reviewed policy release. Create catalog entries disabled, check the exact mapping and then activate them. Record the version and modification time on changes. Preserve version-controlled releases for investigations. Revocation history alone cannot tell you which permissions a role conferred at a past date.

Use a separately authenticated, trusted offline process. The optional DEZHBAN_ASSIGN login owns no application objects. Provision it without a quota or broad roles. A DBA applies [temporary grants](../../db/oracle/phase-09-assignment-grants.sql) after migration. Keep the password out of the web environment. Validate the target account, type and operator approval before starting a short transaction with auto-commit off.

| Operation | Inputs bound by the trusted process | Required outcome |
|---|---|---|
| [Grant a role](../../dezhban-access/src/main/resources/access/operations/grant-role.sql) | userId, userType, roleCode, actor | One row inserted. A disabled, missing or mismatched role selects zero rows. The account FK rejects an invented type. Retain the assignment ID for revocation. |
| [Revoke a role](../../dezhban-access/src/main/resources/access/operations/revoke-role.sql) | assignmentId, userId, actor | One open row updated. A stale ID affects zero rows, including after regrant. |

These are parameterized SQL statements for a named-bind executor. They contain no credentials or embedded commits. Verify the affected row count and commit only the reviewed change. Roll back on unexpected counts or errors. For a duplicate grant, reconcile the existing assignment instead of creating another. Use the same physical connection to retrieve USER_ROLE_ASSIGNMENT_SEQ.CURRVAL after a successful insert if the executor needs the generated ID. The [Oracle fixture](../../dezhban-server/src/test/java/com/khesam/OracleAccessIT.java) instead looks up the current assignment for its isolated account.

**Trust boundary.** The offline login can insert assignments and update revocation columns. These grants alone cannot prove the identity in the actor field or prevent an operator from rewriting revocation metadata with different SQL. Restrict its use to the controlled process, audit database activity independently and keep the login locked outside the change window. Close sessions and run the [revoke script](../../db/oracle/phase-09-assignment-revoke.sql). If the writer itself cannot be trusted, put a reviewed, execute-only database interface in front of those operations before deployment.

## 5. Exercise the Oracle boundaries

Use the [dedicated test PDB setup](../../README.md#3-run-the-oracle-integration-test). These tests commit synthetic policy and assignment history. A populated test schema will intentionally block destructive rollback. Never point them at production.

```sh
mvn -pl dezhban-server -am -Poracle-it -Dit.test=OracleAccessIT verify
```

For the least-privilege run migrate first, provision the temporary operator as above and supply DEZHBAN_ASSIGN_PASSWORD to the test process. When that variable is absent, only the assignment fixture falls back to the test schema owner. The policy query and negative privilege check always use DEZHBAN_APP.

Open [OracleAccessIT](../../dezhban-server/src/test/java/com/khesam/OracleAccessIT.java) and the [SQL fixtures](../../dezhban-server/src/test/resources/oracle/access).

| Experiment | What to inspect |
|---|---|
| scopeRequiresEveryPermissionEvenIfOneIsDisabled | Step into the JDBC row mapper. Compare permission rows and scope rows before and after disabling a requirement. Inspect the two case-distinct names. |
| duplicatePathsSuspensionAndRegrantRespectCurrentStateAndHistory | Follow two overlapping roles. Compare disabling a role, restoring it and permanently revoking an assignment. |
| rechecksSubjectEnabledAndInclusiveCutoffInThePolicySnapshot | Equal proof time passes. Moving the proof one microsecond earlier removes all access. Changing the subject or suspending the account also removes access. |
| compositeKeysLifecycleConstraintsAndReadOnlyRuntimeAreEnforced | Inspect the account-type mismatch and the missing UPDATE privilege. Try reserved or malformed scope names. |
| concurrentGrantHasExactlyOneWinner | The barrier starts two independent inserts. Exactly one succeeds. The conflicting insert returns ORA-00001. |

## 6. Verification record

The Phase 09 run used JDK 25.0.5, Maven 3.9.16, Spring Boot 4.2.0, Spring Security 7.2.0 and Liquibase 5.0.4. The disposable database was Oracle Free 23.26.4. No production service or real customer data was used.

- Applied all 20 Phase 09 changesets over Phase 08, rolled back the empty release through Liquibase and reapplied it. A later foreign key and populated policy records independently triggered ORA-20091.
- The clean Maven reactor build with both `oracle-it` and `oracle-import-it` passed 104 standard tests and 49 integration tests, with no skips.
- Ran six browser access tests and five Oracle access tests. The latter used the separate DEZHBAN_ASSIGN login for grant and revoke operations. The web account had six SELECT grants on the new tables. The operator revocation script left no direct table, column or system privileges on the dedicated test login.
- Ran an additional SQL check with NLS_COMP set to LINGUISTIC and NLS_SORT to BINARY_CI. Only Case.Read qualified when case.read required a different, unheld permission.

Before rollout, repeat on the target Oracle 19c patch level with the production character set, comparison settings, account grants and representative policy volumes. The disposable run does not establish production latency or capacity.
