# Phase 17B · Suspend and restore a mobile account

**Database proposal for approval** · Based on [Phase 17A](17a-walkthrough.md) at `e52491f`. This branch contains documentation only.

## 1. Decision

Keep [END_USER](../../dezhban-identity/src/main/resources/db/changelog/identity/002-accounts/sql/03-end-user.sql) as the current account state. Add **one append-only table, DEZHBAN.ADMIN_ACCOUNT_CHANGE**, and **one narrow read view** for retries and proof of suspension. No changes to existing tables, no session table, no per-token updates and no automatic operator grants.

A single authorized Sokan operator can suspend a mobile account by subject UUID and later restore it. Another authorized operator may perform the restore. No second approver, customer consent screen or case-management integration. As in 17A, this assumes support covers the whole mobile population. Neither operation applies to Sokan accounts.

**Why a disabled account needs a history check.** [Provisioning](../../dezhban-identity/src/main/java/com/khesam/identity/application/AccountService.java) creates a disabled account. [Enrollment](../../dezhban-authentication/src/main/java/com/khesam/authentication/application/EnrollmentService.java) activates it after the required steps. An operator who could enable any disabled row could bypass this boundary. A non-null cutoff also fails to prove a support suspension because [device revocation](../../dezhban-authentication/src/main/java/com/khesam/authentication/application/DeviceService.java) can invalidate evidence independently.

| Current state under lock | Command | Result |
|---|---|---|
| Enabled mobile account, expected version matches | Suspend | Disable it, advance the evidence cutoff and record the new version. |
| Disabled mobile account, expected version matches an applied support suspension for this subject and cutoff | Restore | Recheck the existing activation rules, enable it and advance the cutoff again. |
| Pending registration, imported disabled account, unrelated hold or unproven suspension | Restore | Refuse. Resolve through the owning process. Never infer eligibility from a disabled flag. |
| Stale version, already in the requested state, or an intervening change invalidated the suspension record | Either | Conflict. Reload the account before a new decision. |
| Sokan or unknown subject | Either | Same generic missing-account response. |

For example, suspend version 12 to produce disabled version 13. Restore version 13 to produce enabled version 14. A delayed request carrying version 12 cannot disable version 14. A newly provisioned disabled version 0 has no matching support suspension. **No backfill** will make old disabled rows eligible.

## 2. Oracle 19c design

Reuse the [existing unique subject, account type and version constraints](../../dezhban-identity/src/main/resources/db/changelog/identity/002-accounts/sql/06-account-constraints.sql). The [17A read audit](../../dezhban-access/src/main/resources/db/changelog/access/017a-account-read/sql/01-table.sql) continues to describe lookups. A change has different evidence, version and retry requirements. Keeping them separate preserves read history and avoids nullable change columns on every read.

### ADMIN_ACCOUNT_CHANGE

Common columns first. All columns are mandatory except the two result columns marked below. Times use UTC instants with Oracle microsecond precision.

| Column | Oracle type | Meaning |
|---|---|---|
| ID | VARCHAR2(36 CHAR) | Server-generated canonical decision UUID, primary key. |
| CREATED_AT | TIMESTAMP(6) WITH TIME ZONE | Oracle SYSTIMESTAMP at decision recording. |
| COMMAND_ID | VARCHAR2(36 CHAR) | Random UUID created by the Sokan backend once for this operator action and retained for retries. |
| ACTOR_SUBJECT | VARCHAR2(36 CHAR) | Verified hardware operator, FK to END_USER.SUBJECT. |
| ACTOR_AUTHENTICATED_AT | TIMESTAMP(6) WITH TIME ZONE | Original hardware proof time, even if the session was reused. |
| CLIENT_REGISTRATION_ID | VARCHAR2(36 CHAR) | FK to OAUTH_CLIENT.ID. |
| CLIENT_ID | VARCHAR2(100 CHAR) | Public client identifier at the decision. |
| CLIENT_VERSION | NUMBER(19,0) | Registration revision used by the verified grant. |
| GRANT_ID, ACCESS_JTI | VARCHAR2(36 CHAR) each | Grant and JWT identifiers as snapshots. Grant cleanup remains independent. |
| TARGET_SUBJECT | VARCHAR2(36 CHAR) | Requested mobile subject. No FK so an unknown target can be audited. |
| ACTION_CODE | VARCHAR2(12 CHAR) | SUSPEND or RESTORE. |
| REASON_CODE | VARCHAR2(24 CHAR) | SUSPEND accepts CUSTOMER_REQUEST or SECURITY_REVIEW. RESTORE accepts REVIEW_CLEARED. No free text or personal details. |
| EXPECTED_VERSION | NUMBER(19,0) | Target version the operator reviewed. |
| OUTCOME | VARCHAR2(16 CHAR) | APPLIED, CONFLICT, NOT_FOUND or DENIED. |
| RESULT_VERSION | NUMBER(19,0), nullable | APPLIED only. Exactly the expected version plus one. |
| RESULT_NOT_BEFORE | TIMESTAMP(6) WITH TIME ZONE, nullable | APPLIED only. The actual persisted cutoff after the change. |

- Enforce canonical UUIDs, the existing client ID format, closed code sets, action/reason combinations and nonnegative Java long ranges. Require both result columns on APPLIED and neither otherwise. Guard version overflow. Explicit null checks matter because an Oracle check can pass an unknown comparison.
- A unique constraint on **(CLIENT_REGISTRATION_ID, ACTOR_SUBJECT, COMMAND_ID)** identifies a retry and covers the client FK. Index **(ACTOR_SUBJECT, CREATED_AT)** for operator investigations and the actor FK. Index **(TARGET_SUBJECT, RESULT_VERSION)** for suspension proof. The locked versioned account update serializes changes. Duplicate failed attempts with different command IDs remain auditable.
- No cascading deletes, sequence, update timestamp, mutable version on the audit itself, or copied token, credential, contact or profile. Start unpartitioned. Volume follows human support actions. Retain the matching suspension evidence while an account remains suspended. Loss of that evidence blocks automated restoration.
- **ADMIN_ACCOUNT_CHANGE_RESULT** projects ID, the three retry-key columns, target, action, reason, expected version, outcome and both result columns. DEZHBAN_APP receives INSERT on the table and SELECT on the view. The view omits hardware timestamps and OAuth token and grant identifiers. It still exposes sensitive operational history to the service account. Keep reporting separate. The [existing account grant](../../dezhban-identity/src/main/resources/db/changelog/identity/002-accounts/sql/12-grant-end-user.sql) already covers the required account columns. No new write grants on roles, grants, authenticators or clients.

**Why this shape.** A separate current-suspension table would duplicate state and require another synchronized write. A general account-status enum would require classifying every historical disabled account. Matching the applied suspension against the exact locked version and cutoff is conservative. If something else updates the disabled row, support must escalate. All writers must honor versioning. Restrict direct SQL maintenance accordingly.

### Migration and rollback

After approval, add one XML include after [017a](../../dezhban-access/src/main/resources/db/changelog/access/017a-account-read/changelog.xml) in the [master](../../dezhban-server/src/main/resources/db/changelog/db.changelog-master.xml). Supply separate Oracle SQL and XML changesets in this order.

1. Table, then primary key, retry uniqueness, checks and foreign keys.
2. Actor and target indexes, then the restricted result view.
3. Runtime privileges last. Offline permission, role assignment and client publication remain explicit operational changes.

Keep mutations off during rollout. To back out, disable the write route, withdraw its client and assignments, then stop writers. Preserve applied account state and evidence. Refuse destructive rollback before the first DDL when any audit row exists. On an empty installation reverse grants, view, indexes, constraints and table. Never restore an account as a side effect of a software rollback.

## 3. What suspension invalidates

[AccountView](../../dezhban-identity/src/main/java/com/khesam/identity/api/AccountView.java) accepts proof only when the account is enabled and its authentication time is at or after NOT_BEFORE. The [entity](../../dezhban-identity/src/main/java/com/khesam/identity/data/entity/EndUserEntity.java) already prevents the cutoff moving backwards. The existing suspension uses the first microsecond after the decision. Ordinary activation preserves that cutoff. **For a support restore only**, also advance the cutoff past the restore decision within the same versioned update. This closes the disabled interval to in-flight proofs. Preserve a later existing cutoff, including after clock correction. Keep ordinary enrollment and import semantics unchanged.

| Path | Observable result after commit |
|---|---|
| Browser | The [session guard](../../dezhban-server/src/main/java/com/khesam/server/security/browser/SessionEvidenceGuard.java) rejects old proof at the next protected check. [BrowserEntryFilter](../../dezhban-server/src/main/java/com/khesam/server/security/browser/BrowserEntryFilter.java) clears stale account-page sessions. Idle Tomcat objects can remain until expiry. |
| Password, WebAuthn and Android sign-in | Reject the disabled account and attempts started before the cutoff. Recheck under the account lock at completion. |
| Unspent authorization code | [Code consumption](../../dezhban-grants/src/main/resources/grants/consume.sql) checks account status and the original authentication time. An old code stays unusable after restoration. |
| Access JWT | [Online inspection](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/TokenActivity.java) returns inactive on the next fresh check. The signature may still verify. Offline-only validation or a cached positive response can continue to allow access until expiry. |
| Android DPoP renewal | [Native grant eligibility](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/NativeFlowService.java) and the [Oracle window](../../dezhban-grants/src/main/resources/grants/dpop/window.sql) use the original proof. Possession of the device key cannot renew an old grant. Sokan renewal belongs to another account. |

This is logical invalidation. It leaves grant history intact and avoids scanning all sessions or updating every token. A request that already passed its checks may finish. Keep online checks uncached and clocks synchronized. Restoration permits a **new login** with an eligible existing credential. It preserves passwords, enrolled devices, roles, remembered consent and independent guessing lockouts. Suspected credential compromise also requires separate credential revocation or recovery before restoration.

## 4. Operator policy and transaction

**Keep the read path unchanged.** Return the account version from the same [lookup snapshot](../../dezhban-access/src/main/resources/access/mobile-account.sql) in an additional response header, `X-Account-Version`, on a successful lookup. This is a concurrency value for account state. It does not version role assignments. Preserve the existing response body and read-only client restrictions.

**Make writes explicit.** Use a second, opt-in confidential Sokan registration with only `dezhban.accounts.control`, audience `urn:dezhban:admin`, S256 authorization code, Basic client authentication, no refresh, no extra consent prompt and at most five minutes of access token life. Bind the scope to a separate live permission `MOBILE_ACCOUNT_CONTROL`. Grant reviewed controllers read access separately. The [17A introspector](../../dezhban-server/src/main/java/com/khesam/server/security/admin/SupportIntrospector.java) intentionally accepts only a read-only registration. A separate registration costs a second backend credential and code exchange but avoids silently widening that trust boundary.

**One extra condition for writes.** Require the original hardware login to be less than five minutes old, including after a lock wait. A recent session suffices. Exchanging a code from an older session cannot refresh proof age. If stale, require an explicit new hardware sign-in. Read-only lookups keep the relaxed session policy. Use one explicit action per request and never a toggle.

1. The backend submits target subject, expected version, action, reason and command UUID by bounded HTTPS POST. No browser cookie or caller-supplied operator fields. The panel protects its own session and confirms the action. Validate the token, client, current certificate and proof age before starting a transaction. Carry the [certificate trust deadline](../../dezhban-authentication/src/main/java/com/khesam/authentication/api/HardwareTokens.java) into the local decision. Keep remote calls outside Oracle locks.
2. Use Spring Security 7.2 [method authorization](https://docs.spring.io/spring-security/reference/7.2/servlet/authorization/method-security.html) at the service boundary and check the [live permission and scope rules](../../dezhban-access/src/main/resources/access/effective-access.sql) inside the transaction. Bind the actor to the verified principal. Authentication, malformed input and early authorization failures generate sanitized security telemetry. Never trust unverified claims for audit attribution.
3. Check retries only after authorization. Resolve the mobile target, acquire the [account write lock](../../dezhban-identity/src/main/java/com/khesam/identity/data/repository/UserRepository.java), then recheck the retry key, identity, version, status and eligibility using current data. Recheck token expiry, proof freshness, certificate validity deadline and live local authorization after any wait. Fail closed if supporting evidence expires. Never hold the account lock across a remote call.
4. Perform one versioned transition and insert its audit row in the same transaction. An unexpected insert or commit failure releases no success and must roll back the mutation. A missing target, stale state or final permission denial records its own decision without an account update. Return the decision after commit. No profile details appear in errors.
5. The same retry key and same target, action, reason and expected version return the original decision ID and result, even if the account subsequently changed. The response is a historical receipt. A changed payload under that key conflicts. For simultaneous requests the unique constraint arbitrates a race across targets. Roll back the losing transaction before comparing receipts in a new transaction. A timeout with an uncertain commit is retried using the same key.

## 5. Acceptance checks for the later implementation

- Prove a 17A reader cannot mutate accounts. Reject an old hardware proof carried by a fresh token. Check proof expiry during a lock wait and unavailable certificate status.
- Exercise enabled, pending, independently disabled and Sokan targets. Require verified identity and primary mobile evidence on restore. Check an intervening account edit and mismatched suspension cutoff.
- Race two operators at the same version. Verify one applied transition, safe duplicate retries, conflicting command reuse, and rollback of an account change on audit failure.
- Keep a browser session, unspent code, bearer JWT and Android refresh credential across suspend and restore. Verify old evidence remains unusable, including at the same microsecond boundary. Confirm a fresh login succeeds and an independent Sokan account still works.
- Rehearse upgrade from 17A, repeat migration, empty rollback, rollback refusal with retained decisions and runtime privileges on an isolated Oracle PDB.

**Approval requested** for this schema, the support-only restoration rule, the separate control registration and five-minute hardware proof requirement for changes. No implementation or DDL is included in this review.
