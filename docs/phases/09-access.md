# Phase 09 · Roles, permissions and OAuth scope eligibility

**Proposed Oracle 19c design for review.** This phase answers two questions for an already authenticated account. Which application actions can the account perform? Which delegated scopes could those actions support? The result is an upper bound. Only a later authorization decision can issue a grant.

Consider a Sokan operator who may read payments and approve them. A hardware login proves possession of a registered token. An explicit role assignment permits the actions. A client asking for read access should receive at most read access, even if the operator can approve payments. A mobile account belonging to the same person inherits nothing from the operator account.

## Relationships

| Parent | Link | Parent | Meaning of one link |
|---|---|---|---|
| END_USER | USER_ROLE_ASSIGNMENT | ACCESS_ROLE | One grant of a role to one account, retained after revocation |
| ACCESS_ROLE | ROLE_PERMISSION | ACCESS_PERMISSION | An active role contributes this permission |
| OAUTH_SCOPE | SCOPE_REQUIRED_PERMISSION | ACCESS_PERMISSION | This permission is required for this scope |

Each row describes a many-to-many relationship. The account grant has its own lifecycle. The two policy links are sets of pairs, without separate identifiers or an extra layer of configuration. A permission can support several scopes, or remain internal. A role can contribute permissions even when no OAuth client exists.

**Account separation.** Each role belongs to exactly one account type. Two composite foreign keys on the assignment share USER_TYPE. A mobile account cannot receive a Sokan role, even through direct SQL. Use the existing [END_USER key](../../dezhban-identity/src/main/resources/db/changelog/identity/002-accounts/sql/06-account-constraints.sql). Never resolve grants through a national ID, username, phone number or certificate. A permission can be deliberately shared between account types. Define distinct permissions for different powers such as reading one's own payments and reading all payments. The resource server must enforce object ownership.

## Six tables in DEZHBAN

Use the [foundation conventions](../decisions/001-foundation.md). Listed columns are mandatory unless marked optional. All instants are UTC TIMESTAMP(6) WITH TIME ZONE. Common columns come first in SQL and last in Java. Keep the identity, authenticator, session and audit tables unchanged.

### Three catalogs

Each catalog has CREATED_AT, optional MODIFIED_AT and VERSION, followed by its business columns. ACCESS_ROLE starts with ID before those common columns. VERSION is NUMBER(19,0), starts at zero and fits a nonnegative Java Long. A modification must be no earlier than creation. STATUS is VARCHAR2(20 CHAR), defaults to DISABLED and admits only ACTIVE or DISABLED. DESCRIPTION is optional VARCHAR2(500 CHAR).

| Table | Ordered business columns | Keys and constraints |
|---|---|---|
| ACCESS_ROLE | ROLE_CODE, USER_TYPE, DESCRIPTION, STATUS | ID is the primary key. ROLE_CODE is globally unique. A unique key on (ID, USER_TYPE) supports typed assignments. USER_TYPE admits MOBILE_USER and SOKAN_USER. |
| ACCESS_PERMISSION | PERMISSION_CODE, DESCRIPTION, STATUS | PERMISSION_CODE is the primary key. Give each distinct business action a stable code. |
| OAUTH_SCOPE | SCOPE_CODE, DESCRIPTION, STATUS | SCOPE_CODE is the primary key. Retain the proposed public identifier for the future OAUTH_CLIENT_SCOPE foreign key. |

- Use a positive NUMBER(9,0) and a bounded ACCESS_ROLE_SEQ for role IDs. This keeps the repeated reference on millions of assignments small and fits Java Integer. A billion roles would exceed any plausible catalog here. Oracle NUMBER storage depends on the value, so precision primarily expresses the bound.
- Use VARCHAR2(128 CHAR) for all three codes. Permission and scope codes appear only in small policy tables in this phase. Their immutable codes already provide useful keys. Do not recycle retired codes or silently change their meaning.
- Choose uppercase ASCII letters, digits and underscores for role and permission codes, starting with a letter. For business scopes use an exact, case-sensitive ASCII subset of [RFC 6749 §3.3](https://www.rfc-editor.org/rfc/rfc6749#section-3.3) with letters, digits, dot, colon, underscore and hyphen, starting with a letter or digit. Reject blanks, whitespace and wildcards. Verify binary comparison semantics in the target PDB. Reserve openid and offline_access for future protocol policy.

### Account assignments

| USER_ROLE_ASSIGNMENT column in declaration order | Oracle type | Meaning |
|---|---|---|
| ID | NUMBER(19,0) | Primary key from USER_ROLE_ASSIGNMENT_SEQ, positive and bounded by Long.MAX_VALUE |
| CREATED_AT | Instant | Effective immediately on grant |
| CREATED_BY | VARCHAR2(128 CHAR) | Stable operator subject or controlled provisioning identity |
| USER_ID | NUMBER(19,0) | Account ID |
| USER_TYPE | VARCHAR2(30 CHAR) | Shared by both foreign keys |
| ROLE_ID | NUMBER(9,0) | Role ID |
| REVOKED_AT | Optional instant | Inclusive end of the grant |
| REVOKED_BY | Optional VARCHAR2(128 CHAR) | Required exactly when REVOKED_AT is present |

Reference END_USER(ID, USER_TYPE) and ACCESS_ROLE(ID, USER_TYPE) without cascading deletes. Require nonblank actors and a revocation instant at or after creation. Store actor identifiers independently of mutable display names. An operator identity must come from the trusted provisioning process. A text column alone cannot authenticate an operator.

Retain revoked rows. Granting the same role again creates a fresh row. Use a conditional unique index on (USER_ID, ROLE_ID) for unrevoked rows, with both expressions null after revocation. This follows the [Phase 04 pattern](../../dezhban-authentication/src/main/resources/db/changelog/authentication/004-authenticators/sql/05-password-index.sql). Concurrent grants cannot create two open rows. Revoke by assignment ID only while still open, checking the affected row count. A stale request cannot revoke a later grant. No editable grant attributes or scheduled grants are proposed.

Use ordinary indexes on (USER_ID, USER_TYPE, REVOKED_AT, ROLE_ID) and (ROLE_ID, USER_TYPE) for the account lookup and foreign keys. A conditional uniqueness index alone does not cover historical rows. Start unpartitioned. Validate the plan with production-like assignment counts and revocation history.

### Policy links

| Table | Columns in primary key order | Additional index |
|---|---|---|
| ROLE_PERMISSION | ROLE_ID, PERMISSION_CODE | (PERMISSION_CODE, ROLE_ID) |
| SCOPE_REQUIRED_PERMISSION | SCOPE_CODE, PERMISSION_CODE | (PERMISSION_CODE, SCOPE_CODE) |

Match parent types and declare both foreign keys on each link. The primary keys prevent duplicate mappings. The reverse indexes support permission impact reviews and cover the second foreign key. Keep these links under reviewed, version-controlled database changes initially. An empty role grants nothing. Removing a requirement can **expand** access, so change all requirements for a scope in one transaction. Retain the policy release history separately. Assignment history alone cannot reconstruct past decisions if policy changed.

## Eligibility rules to approve

1. Require current account and authentication evidence. [BrowserPrincipal](../../dezhban-authentication/src/main/java/com/khesam/authentication/api/BrowserPrincipal.java) identifies the authenticated account and factor. Its session does not store a permission snapshot. The server remains responsible for checking [account eligibility](../../dezhban-identity/src/main/java/com/khesam/identity/api/AccountView.java) and the required login method.
2. Collect the union of active permissions from active roles with current grants for that account. Duplicate paths count once. Revoking one role leaves a permission available if another role still grants it. Disabling a role suspends its grants. Re-enabling it restores unrevoked grants. Revoke assignments for permanent removal.
3. An active business scope is eligible only when it has **at least one requirement** and the account holds **every** required permission. Count requirements even if the permission is disabled. Filtering out disabled requirements before comparison could allow a broader grant. Missing or unavailable policy must never produce an allow decision.
4. Evaluate current mappings from a consistent database view per decision. Oracle READ COMMITTED gives each statement its own snapshot. Prefer one bounded relational query for the decision over separate queries for grants and requirements that can observe different commits. Avoid a Hibernate object graph spanning users, roles and scopes. No per-user scope table or authorization cache is proposed.
5. The future ceiling is the intersection of requested scopes, client-permitted scopes and user-eligible scopes, narrowed further by consent where required. This phase only computes user eligibility. Machine grants, OIDC scopes and omitted-scope defaults need separate policy. A later JWT already in circulation will not change when a role is revoked.

**Example for review** · An operator holds PAYMENT_READ through a support role and PAYMENT_APPROVE through a reviewer role.

| Change | payments.read requires PAYMENT_READ | payments.approve requires both permissions |
|---|---|---|
| Both roles active | Eligible | Eligible |
| Reviewer assignment revoked | Eligible | Ineligible |
| Both roles active but PAYMENT_READ disabled | Ineligible | Ineligible |
| Both permissions active but approval scope has no requirements | Eligible | Ineligible |

An any-of rule would let the support role alone qualify for approval. Keep separate scopes for separate capabilities. Introduce alternatives only if a real business rule calls for them. The example creates no production roles or permissions.

## Ownership and migration safety

- [dezhban-access](../../dezhban-access) owns the six tables. The server supplies trusted account context. Keep the existing [module boundaries](../../dezhban-server/src/test/java/com/khesam/ModuleBoundariesTest.java) and scalar user IDs. Phase 10 owns client registration and its permitted scope list. Phase 11 applies the protocol rules. Authentication events, consents and issued tokens remain independent.
- Append one access XML include after Phase 08 in the [master](../../dezhban-server/src/main/resources/db/changelog/db.changelog-master.xml). Use separate Oracle SQL files ordered by sequences, catalogs, assignment and policy links, constraints, indexes and grants. Give DEZHBAN_APP SELECT only on these six tables. Keep assignment writes under a controlled provisioning process with separate privileges. No public role-management endpoint or extra schema.
- Start with no automatic grants to existing, migrated or newly enrolled accounts. Login still works. Business scopes stay unavailable until explicit assignments exist. If every verified mobile account needs baseline access, approve a named, least-privilege role and a controlled backfill before enabling that client. Never infer administrator powers from SOKAN_USER.
- Guard destructive rollback when policy or assignment records exist, or when later client tables reference scopes. For an empty installation reverse dependencies, ending with catalogs and sequences. Keep earlier migrations intact. Prefer a forward correction once production assignments exist.

**Approval requested** · Six tables, account-type-specific roles, retained grant history, explicit assignments with no automatic baseline role, and all required permissions for each business scope. No Java, SQL or Liquibase changes are included in this proposal.
