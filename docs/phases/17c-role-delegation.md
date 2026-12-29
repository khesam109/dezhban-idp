# Phase 17C · Grant and revoke mobile roles from Sokan

**Database proposal for review** · Based on [Phase 17B](17b-walkthrough.md) at `ac29969`. No schema, privilege or application changes have been applied.

## 1. What an operator can do

One authorized Sokan operator can grant or revoke one approved role on an **enabled mobile account**. The person who controls the role catalog decides offline which roles support may manage. Routine changes need no second operator. Start with an empty list and the feature off.

Keep the [Phase 09 assignment history](09-walkthrough.md) as the sole record of who holds a role. Add two tables in DEZHBAN. **ADMIN_ROLE_POLICY** answers which roles support can change. **ADMIN_ROLE_CHANGE** records what the operator requested and what happened, including requests that created no assignment.

| Situation | Decision |
|---|---|
| Grant an approved active role with no open assignment | Insert a new assignment with a new ID and the operator's subject as creator. |
| Revoke the exact open assignment of an approved role | Set its revocation time and actor once. Allow removal even if the role itself is disabled. |
| Role outside policy, Sokan role, permission mapping, OAuth scope, client or operator entitlement | No online change. Catalog publication and operator provisioning stay separate. |
| Operator's own mobile account | Deny both actions. Separate Sokan and mobile UUIDs can identify the same person. |
| Pending registration, suspended or otherwise disabled mobile account | Refuse both actions. Suspension already blocks use. Handle urgent removal under the offline process described below. |
| Unknown or Sokan target | Return the same missing-target result. |

**Why the exact assignment matters.** A lookup shows role A on assignment 701 at account version 12. Revoking 701 produces version 13. A later grant creates assignment 819 at version 14. Even if a panel accidentally supplies version 14 on a delayed revoke of 701, it cannot remove 819. A retry of the original successful command returns its historical receipt.

## 2. Oracle 19c design

### Existing rows and constraints

- Reuse [ACCESS_ROLE](../../dezhban-access/src/main/resources/db/changelog/access/009-access/sql/03-access-role.sql), [USER_ROLE_ASSIGNMENT](../../dezhban-access/src/main/resources/db/changelog/access/009-access/sql/06-user-role-assignment.sql) and its sequence. The [typed foreign keys](../../dezhban-access/src/main/resources/db/changelog/access/009-access/sql/12-user-role-assignment-constraints.sql) enforce the same account type on both sides. The [conditional unique index](../../dezhban-access/src/main/resources/db/changelog/access/009-access/sql/15-user-role-open-uk.sql) allows one open assignment per account and role. Never delete or reopen a historical assignment.
- Extend the [17A lookup projection](../../dezhban-access/src/main/resources/access/mobile-account.sql) with the open assignment ID for each returned role. Preserve the 17B `X-Account-Version` header. Send both as exact decimal strings to avoid rounding Java long values in JavaScript. An assignment ID is a concurrency check, never authority.
- Compare the two [profiles](../../dezhban-identity/src/main/resources/db/changelog/identity/002-accounts/sql/04-profile.sql) inside Oracle using verified national IDs. Require both profiles and verification timestamps. Return only eligibility. Never put national IDs into the panel response, command, receipt or logs. Review imported Sokan profiles before enabling this feature. Missing verification blocks delegation.
- Reuse [END_USER](../../dezhban-identity/src/main/resources/db/changelog/identity/002-accounts/sql/03-end-user.sql) for the account version and authentication cutoff. No modifications to existing table definitions.

### ADMIN_ROLE_POLICY

At most one row per reviewed mobile role. All columns required. Only the offline catalog owner can publish policies.

| Column | Oracle type | Rule |
|---|---|---|
| ROLE_ID | NUMBER(9,0) | Primary key, same bounded Java Integer as ACCESS_ROLE.ID. |
| CREATED_AT | TIMESTAMP(6) WITH TIME ZONE | Oracle creation time. |
| CREATED_BY | VARCHAR2(128 CHAR) | Nonblank offline reviewer reference. |
| USER_TYPE | VARCHAR2(30 CHAR) | Fixed to MOBILE_USER. Composite FK with ROLE_ID to ACCESS_ROLE(ID, USER_TYPE). |
| APPROVED_ROLE_VERSION | NUMBER(19,0) | Reviewed ACCESS_ROLE.VERSION, nonnegative Java long. |
| MODE_CODE | VARCHAR2(16 CHAR) | MANAGE permits both actions. REVOKE_ONLY allows cleanup without new grants. |

No row means neither operation is available. Replace a policy under review in a single transaction. Record the approved role version and mode in applied receipts. Keep the offline change record for reviewer history.

**What a version can prove.** A change to [ROLE_PERMISSION](../../dezhban-access/src/main/resources/db/changelog/access/009-access/sql/07-role-permission.sql) does not increment the parent version automatically. Require the offline publisher to lock the role first, withdraw the policy and advance the role version in the same transaction as any definition or mapping change. Reapprove explicitly, including for cleanup. Reject a version mismatch. Treat role codes as permanent. Review all existing holders and resulting scopes before catalog publication, including changes to permission status and scope requirements. Removing a policy stops operator changes but leaves existing assignments in place.

This design relies on a trusted offline publisher. An unrestricted owner editing mappings directly can violate that assumption. Keep privileged, financial approval and administration roles outside the list. If the publication process cannot enforce these rules, leave the feature off.

### ADMIN_ROLE_CHANGE

One append-only decision per authenticated command. Common metadata follows the [17B audit schema](../../dezhban-access/src/main/resources/db/changelog/access/017b-account-change/sql/01-table.sql). All times are TIMESTAMP(6) WITH TIME ZONE. UUIDs use canonical VARCHAR2(36 CHAR). All fields required except where indicated.

| Columns in declaration order | Type | Meaning |
|---|---|---|
| ID, CREATED_AT | UUID, timestamp | Server decision ID (PK) and Oracle recording time. |
| COMMAND_ID | UUID | Random ID retained by the Sokan backend across retries. |
| ACTOR_SUBJECT, ACTOR_AUTHENTICATED_AT | UUID, timestamp | FK to END_USER.SUBJECT and original hardware login time. |
| CLIENT_REGISTRATION_ID, CLIENT_ID, CLIENT_VERSION | UUID, VARCHAR2(100 CHAR), NUMBER(19,0) | FK to OAUTH_CLIENT.ID and snapshots of public ID and revision. |
| GRANT_ID, ACCESS_JTI | UUID each | Evidence references, independent of token cleanup. |
| TARGET_SUBJECT, ROLE_CODE | UUID, VARCHAR2(128 CHAR) | Exact requested subject and role. No FK so missing targets and unknown codes can be recorded. |
| ACTION_CODE, REASON_CODE | VARCHAR2(12 CHAR), VARCHAR2(24 CHAR) | GRANT accepts ACCESS_APPROVED. REVOKE accepts ACCESS_REMOVED or SECURITY_REVIEW. No free text. |
| EXPECTED_VERSION | NUMBER(19,0) | Account version reviewed by the operator. |
| EXPECTED_ASSIGNMENT_ID | NUMBER(19,0), nullable | Required only for REVOKE. GRANT requires absence of an open assignment. |
| OUTCOME | VARCHAR2(16 CHAR) | APPLIED, CONFLICT, NOT_FOUND or DENIED. |
| ASSIGNMENT_ID | NUMBER(19,0), nullable | Applied assignment FK to USER_ROLE_ASSIGNMENT.ID. Must equal the requested ID on an applied revoke. |
| APPROVED_ROLE_VERSION, MODE_CODE | NUMBER(19,0), VARCHAR2(16 CHAR), nullable | Policy at application. Only MANAGE permits GRANT. |
| RESULT_VERSION, RESULT_NOT_BEFORE | NUMBER(19,0), timestamp, nullable | Persisted version and cutoff after the change. |

Require all five applied fields together on APPLIED and none otherwise. Enforce action, reason, mode, identifier formats, positive assignment IDs, nonnegative versions, Java long bounds and an increment of exactly one on success. Use explicit null checks as in the [17B constraints](../../dezhban-access/src/main/resources/db/changelog/access/017b-account-change/sql/02-constraints.sql).

- Unique key on (CLIENT_REGISTRATION_ID, ACTOR_SUBJECT, COMMAND_ID). Index (ACTOR_SUBJECT, CREATED_AT), (TARGET_SUBJECT, CREATED_AT) and (ASSIGNMENT_ID) for investigations and FK coverage. No cascade deletes.
- A narrow ADMIN_ROLE_CHANGE_RESULT view exposes the retry key, exact request fields, decision ID, outcome, assignment ID and result version. Exclude proof metadata. Retain receipts through the retry and audit periods. Start unpartitioned because volume follows operator actions, independent of the three million mobile accounts.

## 3. Who may write

**Oracle privileges.** Keep [DEZHBAN_ASSIGN](../../db/oracle/phase-09-assignment-grants.sql) offline. Giving those grants to DEZHBAN_APP would allow writes to Sokan assignments too. A mobile-only view would still allow revocation history to be rewritten. I recommend one narrowly scoped, owner-defined procedure with definer rights for the assignment mutation. Use static SQL, no commits and no autonomous transactions. Enforce typed accounts, different verified people, current policy, role status and assignment predicates inside Oracle. Use the existing sequence internally. Only a new row or the first revocation of a matching open row is permitted.

Grant the runtime EXECUTE on that procedure, INSERT on the receipt table and SELECT on its result view. No new direct assignment writes, sequence access, policy writes or catalog writes. The owner needs CREATE PROCEDURE during migration. The trade-off is an extra Oracle object to test and deploy. Spring remains responsible for authenticating the actor and committing the whole operation. The procedure cannot independently establish who presented a token.

**Spring Security.** Follow the existing [control introspector](../../dezhban-server/src/main/java/com/khesam/server/security/admin/ControlIntrospector.java) and [method authorization boundary](../../dezhban-server/src/main/java/com/khesam/server/application/AccountControl.java). Use a separate opt-in confidential Sokan registration, authorization code with S256 PKCE, client_secret_basic, audience `urn:dezhban:admin`, only `dezhban.roles.manage`, access lifetime at most five minutes and no refresh. Require the operator's current `MOBILE_ROLE_MANAGE` permission as well. A read or suspension token cannot authorize a role change. A role manager who needs the lookup also needs separate read access.

The Sokan backend submits the command with a bearer token. Ignore browser sessions as authority here. Check the original hardware login age (under five minutes), certificate trust and client revision through [TokenActivity](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/TokenActivity.java). A newly issued token from an old browser session cannot renew the hardware proof. Complete remote validation before taking database locks. Never accept actor metadata from the request.

## 4. Atomicity and the cost of changing roles

1. After authorization, check the retry key. For a new request lock the mobile account first, then the role and its policy in that order. Require the offline publisher to use the same parent lock. Check the receipt again after waiting. Recheck local authorization, token expiry, original proof age, certificate deadline, target state and expected version under lock. If any wait occurs during the write, revalidate authority before committing or roll back.
2. Apply one assignment mutation. Use [identity's versioned invalidation](../../dezhban-identity/src/main/java/com/khesam/identity/application/AccountService.java) to advance the cutoff to the first microsecond after the operation. Require a strictly later cutoff and version increment. If the clock has moved backwards or the version cannot advance, roll back. Insert the decision in the same Spring transaction. An unexpected audit failure rolls back both changes.
3. Record an authorized business refusal without changing the account. Early authentication failures go to sanitized security telemetry. Return success only after commit. For identical retries return the stored result only to a currently authorized caller. Reusing the key with a different payload conflicts. If the unique key races across targets, roll back the losing transaction before reading the winner in a fresh transaction.

**Customer impact.** I recommend a fresh mobile login after **both grant and revoke**. This affects every device on that mobile account. No credential reenrollment is required. The [live permission query](../../dezhban-access/src/main/resources/access/effective-access.sql) reevaluates scopes during online checks. Suppose a JWT contains a scope that depends on role A. Removing A could make the JWT inactive today and adding A back tomorrow could make it usable again if still unexpired. Moving NOT_BEFORE prevents earlier login evidence from becoming valid again. It also keeps a pre-change session from obtaining newly granted privileges. The cost is a sign-in even when another role still supplies the same permission.

Issued JWT claims remain fixed. Old evidence fails on the next guarded session use, code exchange, renewal or online introspection. An API request already authorized can finish. Offline JWT validation alone cannot enforce this cutoff. After a fresh login the usual client, requested scope, consent and effective permission rules still apply.

**Interaction with suspension.** [Restore checks the exact suspension version and cutoff](../../dezhban-access/src/main/resources/access/support-suspension.sql). Updating either while disabled would invalidate the receipt. For an urgent removal during a proven support suspension, keep the account disabled and use a reviewed owner transaction locking the account and closing only the exact assignment. Preserve the suspension version and cutoff. Restoration already advances the cutoff. Never grant during a hold. For enabled mobile accounts retire the old standalone assignment scripts from routine use before rollout. Exceptional offline edits must also serialize against the account and advance its version and cutoff atomically. The Phase 09 assignment login alone lacks these privileges.

## 5. Migration and acceptance criteria for approval

After approval, use separate Oracle SQL files and an XML Liquibase changelog after 17B. Order the objects as tables, constraints, indexes, result view, procedure, then grants. Verify procedure compilation before enabling access. Provision the operator permission, scope, registration, assignments and reviewed policies separately. No backfill or default business role. Disable the endpoint and revoke runtime privileges first on rollback. Reverse dependencies only on an empty installation. Preserve policy and decision data on a used system.

| Scenario | Required observation |
|---|---|
| Fresh install, 17B upgrade and second migration | Existing assignments survive. No role becomes manageable by default. Runtime cannot update assignments directly or edit policy. |
| Read or control token, expired hardware proof after a lock wait, missing verified profile, same person across account types, unapproved role | No assignment or cutoff change. No identity data disclosed. |
| Disabled role, suspended account, stale policy version | Permit only explicitly authorized role cleanup on an enabled mobile account. A subsequent 17B restore still works after a refused change. |
| Two operators, lost response, delayed revoke after regrant, concurrent suspension | One transition per reviewed version. Retries preserve the original decision. A replacement assignment survives. |
| Audit insert failure or unchanged cutoff | Assignment, cutoff and version all roll back. |
| Revoke then regrant before JWT expiry | Test the old session, code, access token and refresh family, including the same microsecond boundary. Only fresh evidence can exercise newly eligible scopes. |

**Approval requested** for the two tables, restricted procedure and receipt view, single-operator policy on enabled mobile accounts, and fresh login on every applied role change. Client administration remains in [Phase 17D](17a-sokan-administration.md).
