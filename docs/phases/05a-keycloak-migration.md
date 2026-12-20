# Phase 05A · Keycloak 24 migration database review

**Approved design.** See the [implementation walkthrough and rehearsal](05a-walkthrough.md) for code, tests, operational grants and deployment limits. This document preserves the rationale reviewed before implementation.

[Foundation conventions](../decisions/001-foundation.md) · [Identity](02-identity.md) · [Authenticator registry](04-authenticators.md) · [Keycloak compatibility](05-keycloak.md) · [Password login walkthrough](05-walkthrough.md)

## 1. What must survive the migration?

Consider a customer who has already signed in once and upgraded to Argon2id. An operator later reruns the original transfer, or a corrected export includes that customer again. **Neither operation may restore the old verifier, reset a lock, or recreate the account.** This still has to hold after we remove the detailed migration report.

I recommend a one-time offline transfer of eligible **new mobile accounts** from a trusted Keycloak 24 source. Use three tables in the existing DEZHBAN schema. Retain the source binding independently of the shorter-lived per-record report. Keep password verification and upgrades in Phase 05. No changes to the existing identity, authenticator, password, guard or login history tables are proposed.

| Proposed table | One row represents | Why it exists |
|---|---|---|
| KC_IMPORT_BATCH | One immutable, approved input for one source and realm | Identifies exactly what can be resumed and when processing finished |
| KC_IMPORT_ITEM | One input position in that batch, including records that could not be imported | Reconciles every input and allows a restart after a partial commit |
| KC_USER_MAP | One permanent binding between a Keycloak identity and a Dezhban mobile account | Prevents another import from claiming or overwriting that account |

A single status column on END_USER could never explain which rows failed before account creation. Combining the map with the per-batch report would make safe replay depend on keeping every successful report row indefinitely. The third table buys independent retention and one-to-one uniqueness across batches.

```mermaid
erDiagram
    KC_IMPORT_BATCH ||--o{ KC_IMPORT_ITEM : records
    KC_IMPORT_BATCH ||--o{ KC_USER_MAP : first_created
    END_USER ||--o| KC_USER_MAP : has_source
    END_USER ||--o| USER_PROFILE : owns
    END_USER ||--o{ USER_CONTACT : owns
    END_USER ||--o{ AUTHENTICATOR : registers
    END_USER ||--o{ LOGIN_GUARD : protects
    AUTHENTICATOR ||--o| PASSWORD_CREDENTIAL : binds
```

Only the three KC tables are new. The diagram shows database cardinalities. A successfully imported mobile account must have one profile, a verified primary mobile, one password registration with its credential, and one password guard. A native account created directly in Dezhban has no mapping. An item can describe an invalid input with no identifiable user.

## 2. Source identity and eligibility

The source key is the exact triple **(source instance, realm ID, Keycloak user ID)**. A controlled source alias denotes a logical Keycloak installation across host changes. Assign a different alias to an independent clone. Use the immutable realm ID even if the display name changes. Treat IDs as opaque, case-sensitive strings with binary comparison. Reject blank, overlong or malformed values without trimming, truncation or case folding. A realm name, current issuer URL or username can change independently of identity.

The approved source is Keycloak 24 with built-in, local passwords. [Keycloak's offline export guide](https://github.com/keycloak/keycloak/blob/24.0.5/docs/guides/server/importExport.adoc) and [full user export](https://github.com/keycloak/keycloak/blob/24.0.5/model/storage-private/src/main/java/org/keycloak/exportimport/util/ExportUtils.java#L392) describe the reference release. The exact deployed patch, local attribute names, provider parameters and available lockout evidence remain unconfirmed. A complete user export alone does not establish that all restrictions have been captured.

| Source fact | Destination or decision |
|---|---|
| Eligible new mobile identity | Generate a new internal END_USER.ID and immutable UUID SUBJECT. Keep the Keycloak user ID only as migration provenance. Consumers that store the old issuer and subject need explicit reconciliation. |
| Verified national ID, first name, last name and birth date | Apply [IdentityPolicy](../../dezhban-identity/src/main/java/com/khesam/identity/domain/IdentityPolicy.java) and the existing [profile constraints](../../dezhban-identity/src/main/resources/db/changelog/identity/002-accounts/sql/07-profile-constraints.sql). Preserve all ten national ID digits including leading zeros. The current mobile username derives from national ID. USERNAME remains flexible and globally unique. |
| Verified mobile and identity evidence | Require a canonical international mobile and two trusted, nonfuture verification instants for [VerifiedMobileIdentity](../../dezhban-identity/src/main/java/com/khesam/identity/api/VerifiedMobileIdentity.java). Store them in USER_CONTACT.VERIFIED_AT and USER_PROFILE.IDENTITY_VERIFIED_AT. Trusted evidence avoids repeating Mofatesh verification. |
| Trusted verification flags without reliable dates | Quarantine for a provenance decision. Never manufacture timestamps from export, user creation or password dates. A separate evidence model would need approval if these records are common. |
| Existing account with matching username or national ID but no mapping | Quarantine for independent reconciliation. The [global username key](../../dezhban-identity/src/main/resources/db/changelog/identity/002-accounts/sql/06-account-constraints.sql) and the per-type national ID key detect conflicts. Neither authorizes linking. A shared phone number alone cannot link accounts. |
| Exactly one current, supported local password | Create one PASSWORD authenticator, one credential and its guard. Preserve a trustworthy password-set instant or leave PASSWORD_SET_AT null if unknown and no age restriction depends on it. Exclude password history. |
| Disabled, locked, active failure state, temporary or expired password, required actions, mandatory MFA, or unknown restrictions | Quarantine the account without creating a usable credential. An empty guard is safe only with affirmative evidence of a clear state. Require authoritative supplementary evidence where the export lacks it. Never silently remove a restriction. |
| Sokan or service account | Exclude. Administrators retain separate, hardware-only accounts. Service identities need their own client policy. Unknown account types require review. |

Do not import sessions, refresh tokens, consents, roles, administrative privileges or login history. Importing data is not an authentication attempt. LOGIN_ATTEMPT and its OAuth client identifier remain reserved for actual login decisions.

## 3. Oracle data dictionary

Columns are listed in proposed DDL order. Shared fields come first in Oracle and last in any corresponding entity. All columns are mandatory unless marked nullable. All instants use TIMESTAMP(6) WITH TIME ZONE normalized to UTC. Apply explicit nonblank checks to text identifiers. Numeric IDs and positions are positive and bounded by 9,223,372,036,854,775,807. Counts allow zero with the same upper bound. Choose unpartitioned tables for this bounded migration. Purge reports by batch. A separate partition timestamp has no demonstrated benefit here.

### KC_IMPORT_BATCH

| Column | Oracle type | Meaning and constraint |
|---|---|---|
| ID | NUMBER(19,0) | Primary key from KC_IMPORT_BATCH_SEQ |
| CREATED_AT | TIMESTAMP(6) WITH TIME ZONE | Batch accepted for processing |
| COMPLETED_AT | TIMESTAMP(6) WITH TIME ZONE, nullable | Terminal time at or after creation |
| SOURCE_INSTANCE | VARCHAR2(64 CHAR) | Stable, controlled installation alias |
| REALM_ID | VARCHAR2(255 CHAR) | Exact realm identifier |
| MANIFEST_DIGEST | RAW(32) | SHA-256 of the approved immutable manifest, exactly 32 bytes |
| EXPECTED_ROWS | NUMBER(19,0) | Count of all source rows, including exclusions |
| STATUS | VARCHAR2(16 CHAR) | OPEN by default, then RECONCILED or ABORTED |

- Unique (SOURCE_INSTANCE, REALM_ID, MANIFEST_DIGEST) identifies a retry. The approved manifest covers the ordered input files and their digests, evidence snapshot, realm, row count and mapping policy version. Authenticate the transfer separately. A checksum alone cannot establish trust.
- Unique (ID, SOURCE_INSTANCE, REALM_ID) supplies the parent key for the map's composite foreign key. Its extra index enforces that a binding names the same source and realm as its original batch.
- OPEN requires a null completion time. Both terminal states require a completion time. Only OPEN can accept items. RECONCILED means every row has a disposition, including quarantines. It does **not** authorize cutover. ABORTED never undoes previously committed users.
- Allow one OPEN batch per source and realm. Enforce this with a unique function-based index whose two expressions yield SOURCE_INSTANCE and REALM_ID for OPEN rows and null for terminal rows. Oracle omits entirely null keys from this B-tree. Lock the batch row during each short write and final reconciliation. No version column is needed for that locking model. The sequence follows the existing pooled allocation convention with increment 50, cache 100, a signed-long ceiling and no cycling.

### KC_IMPORT_ITEM

| Column | Oracle type | Meaning and constraint |
|---|---|---|
| BATCH_ID | NUMBER(19,0) | Foreign key to KC_IMPORT_BATCH.ID |
| ROW_NO | NUMBER(19,0) | Stable one-based position across the ordered manifest |
| CREATED_AT | TIMESTAMP(6) WITH TIME ZONE | Time this decision was recorded |
| SOURCE_USER_ID | VARCHAR2(255 CHAR), nullable | Exact validated source ID. Omit only if invalid or missing |
| OUTCOME | VARCHAR2(20 CHAR) | Fixed disposition below |
| REASON_CODE | VARCHAR2(40 CHAR), nullable | Restricted reason for an exclusion or quarantine |

Primary key (BATCH_ID, ROW_NO) supports restart and batch deletion. A row position allows multiple malformed records to be counted even when none has a valid ID. Validate the upper bound against EXPECTED_ROWS in the batch transaction. Add an index on (BATCH_ID, OUTCOME, REASON_CODE) for reconciliation. Keep items append-only during processing.

| OUTCOME | Allowed REASON_CODE | Account effect |
|---|---|---|
| APPLIED | Null | Created the account and its map atomically |
| ALREADY_MAPPED | Null | Existing binding confirmed, no writes to account or security state |
| EXCLUDED | SOKAN_ACCOUNT, SERVICE_ACCOUNT | No account created |
| QUARANTINED | INVALID_SOURCE_ID, UNKNOWN_ACCOUNT_TYPE, INVALID_PROFILE, MISSING_EVIDENCE, IDENTITY_CONFLICT, UNSUPPORTED_PASSWORD, AMBIGUOUS_PASSWORD, MISSING_PASSWORD, RESTRICTED_ACCOUNT, UNKNOWN_RESTRICTIONS, SOURCE_CONFLICT | No account created or modified |

Enforce the outcome and reason combinations with explicit null checks. Only QUARANTINED with INVALID_SOURCE_ID permits a missing ID and that combination requires it. Record one primary reason per row. Never put free text, exception messages, names, phone numbers, national IDs, password material or raw source records here. A source user ID is still sensitive, linkable data.

### KC_USER_MAP

| Column | Oracle type | Meaning and constraint |
|---|---|---|
| USER_ID | NUMBER(19,0) | Primary key and destination account ID |
| CREATED_AT | TIMESTAMP(6) WITH TIME ZONE | Binding creation time |
| FIRST_BATCH_ID | NUMBER(19,0) | Provenance of the first successful import |
| SOURCE_INSTANCE | VARCHAR2(64 CHAR) | Same installation alias as the original batch |
| REALM_ID | VARCHAR2(255 CHAR) | Same realm as the original batch |
| SOURCE_USER_ID | VARCHAR2(255 CHAR) | Exact user ID from that realm |
| USER_TYPE | VARCHAR2(30 CHAR) | Constrained to MOBILE_USER |

- Unique (SOURCE_INSTANCE, REALM_ID, SOURCE_USER_ID) prevents one source account creating multiple users. USER_ID as primary key prevents multiple sources claiming one account. Neither key depends on a credential that can be replaced.
- Foreign key (USER_ID, USER_TYPE) references the existing END_USER (ID, USER_TYPE) unique key. Oracle rejects a Sokan destination even if a caller misclassifies it. USER_ID already has a unique index.
- Foreign key (FIRST_BATCH_ID, SOURCE_INSTANCE, REALM_ID) references the matching batch key. Index these child columns in that order. No cascading deletes. The small referenced batch header survives detail retention.
- No foreign key to an item. Reconcile APPLIED items to maps by first batch and source ID before closing a batch. This lets us delete the detailed report later without deleting the replay protection.

## 4. Transactions, replay and collisions

**Before the first account write**, validate the trusted snapshot, deterministic ordering, policy version and expected count. Reject the entire snapshot if valid source IDs repeat within the realm. Identify every member of a group of new accounts that collides on normalized username or per-type national ID and quarantine the whole group. Otherwise file order would decide who owns an identity. A changed input or policy requires a new batch.

**One transaction per eligible user.** Check the batch is OPEN and the position still unprocessed. Resolve the source key, then create the disabled account, profile and contact through the identity boundary. Bind a validated legacy credential with its authenticator and guard through the authentication boundary. Activate only when all checks pass. Insert the source map and APPLIED item in that same local Oracle transaction. A failure at any point rolls back the whole user. Keep scalar IDs across feature boundaries as in the [module decisions](../decisions/001-foundation.md).

[AccountService](../../dezhban-identity/src/main/java/com/khesam/identity/application/AccountService.java) already joins the caller's transaction for provisioning. [PasswordService.enroll](../../dezhban-authentication/src/main/java/com/khesam/authentication/application/PasswordService.java) encodes a new **raw** password. Feeding it a stored Keycloak verifier would make that verifier the password. Only the offline import path may bind a validated, already encoded verifier. The ordinary web process has no such entry point.

| Scenario | Required database result |
|---|---|
| Crash before commit | No partial account or item. Resume the same OPEN batch at missing positions. |
| Commit succeeds but the acknowledgment is lost | Read the existing item. Preserve its original outcome and totals. |
| Same snapshot after reconciliation or report purge | Terminal header blocks processing. Do not recreate deleted details. |
| New batch contains a known source identity | Validate consistency with the binding. Record ALREADY_MAPPED for a consistent identity, even after a password upgrade or replacement. Quarantine conflicting evidence as SOURCE_CONFLICT. Never relink, change credentials, enable, unlock or resynchronize an account. |
| Concurrent insert wins a unique constraint | Roll back the losing transaction and reread committed state. Accept only the exact existing item or a confirmed binding. Quarantine an unrelated account collision. Never treat arbitrary integrity errors as duplicates. |
| Known, permanent data error | After rollback, record a sanitized quarantine item in a fresh transaction. Retry corrected data in a new batch. |
| Oracle outage, unclassified constraint error or ambiguous commit | Pause processing and inspect committed state on recovery. Leave unresolved positions open. Do not convert infrastructure failures into completed quarantines. |

**Reconciliation** requires complete positions 1 through EXPECTED_ROWS, the four outcome counts summing to EXPECTED_ROWS, one matching first-batch map per APPLIED row and a valid earlier binding for every ALREADY_MAPPED row. Check the reverse direction for orphaned first-batch mappings. Derive counts from the items to avoid counter drift. Preserve a restricted aggregate report before detail cleanup.

This design assumes a frozen final source and one password writer. It cannot safely merge live changes made independently in both systems. Rehearsals belong in a disposable, isolated database. If the source changes after a partial production import, block cutover until the affected accounts and restrictions have been reconciled. A new batch alone will skip prior bindings.

## 5. Where password migration ends and Spring Security begins

The existing [PASSWORD_CREDENTIAL schema](../../dezhban-authentication/src/main/resources/db/changelog/authentication/005-passwords/sql/02-password.sql) holds a single versioned verifier in PASSWORD_HASH, up to 512 bytes. Keep the algorithm, iterations, salt and result together, preserving their source meaning. The batch tables never contain a second copy.

- The [Phase 05 reader](../../dezhban-authentication/src/main/java/com/khesam/authentication/security/encoding/KeycloakPasswordReader.java) accepts the [documented profiles](05-keycloak.md) only. They cover PBKDF2-SHA512 at 210,000 or 30,000 iterations and PBKDF2-SHA256 at 600,000 or 27,500, with zero padding length, a 16-byte salt and a 32- or 64-byte result. SHA-1 and other unsupported profiles require review. Use the actual credential metadata, even within a realm with a single current password policy.
- At login, Spring Security 7.2.0's [DelegatingPasswordEncoder](https://github.com/spring-projects/spring-security/blob/7.2.0/crypto/src/main/java/org/springframework/security/crypto/password/DelegatingPasswordEncoder.java#L241) selects the reader by prefix. [PasswordHashes](../../dezhban-authentication/src/main/java/com/khesam/authentication/security/encoding/PasswordHashes.java) owns the write format. [PasswordLogin](../../dezhban-authentication/src/main/java/com/khesam/authentication/application/PasswordLogin.java) coordinates the final decision with the guard, history and versioned replacement. Only a successful password login supplies the raw password needed for Argon2id.
- An inactive or passkey-only user can retain a legacy verifier indefinitely. Removing the offline importer is independent of retiring the legacy readers. The existing input policy also limits passwords to 1,024 UTF-16 code units and rejects empty values, NUL and malformed surrogate pairs. A stored verifier cannot reveal whether its original password meets those limits. Check source policy compatibility before promising seamless login. No migration database column is needed to track upgrades. A second flag could disagree with the actual stored verifier.

The [synthetic Keycloak compatibility tests](../../dezhban-authentication/src/test/java/com/khesam/authentication/security/encoding/PasswordHashesTest.java) and [Oracle password tests](../../dezhban-server/src/test/java/com/khesam/authentication/application/OraclePasswordIT.java) cover existing password behavior. They do not prove the proposed import transactions, constraints, replay handling or actual source inventory.

## 6. Ownership, retention and rollback

- **Schema ownership.** DEZHBAN owns all objects. The [XML master](../../dezhban-server/src/main/resources/db/changelog/db.changelog-master.xml) would include a new changelog after Phase 05. Separate Oracle scripts would create the sequence, batch header, items and map, then keys and checks, foreign keys, supporting indexes and grants. Existing changesets remain intact.
- **Access.** Keep DEZHBAN_APP privileges unchanged. Use a time-limited DEZHBAN_IMPORT login with session access, only the necessary sequence access and table privileges, and no DDL. It needs read and insert access to the three migration tables and updates only to batch status and completion time. Limit business writes to new identity, profile, contact, authenticator, credential and guard records and account activation. Ordinary Oracle object grants alone cannot restrict writes to newly created accounts. Isolate the importer, audit its use and revoke access after transfer. Use a separate authorized maintenance identity for report cleanup.
- **Retention.** Keep headers and source bindings while replay or identity reconciliation is possible. Treat them as restricted personal data. A deletion request requires reviewed handling of the binding and potential reimport. Purge items in bounded batches only after reconciliation, exception resolution and expiration of the approved review period. Keep encrypted source files outside the application and repository, with restricted access and an explicit destruction date. The exact retention period is an operational policy decision.
- **Rollback.** For an empty installation, reverse grants and dependent objects in dependency order, dropping items and maps before headers and the sequence. Block a destructive schema rollback once migration records exist. Dropping these tables cannot undo account creation. After cutover, use a Dezhban release that reads both verifier formats. Returning traffic to an outdated Keycloak store could restore revoked access or old passwords.

## 7. Approved decisions

1. Approve three tables with an immutable, one-to-one mobile account mapping and removable per-record reports.
2. Approve a first pass limited to new, eligible mobile accounts. Existing accounts, uncertain restrictions and conflicting evidence require review. Sokan accounts remain separate.
3. Approve quarantine when verification timestamps are missing, even if a trusted source provides verification flags. This preserves current activation rules without automatically requiring a second identity check.
4. Approve a frozen final transfer with a dedicated, temporary importer login and no additional web runtime privileges.

Approval covers the database design only. It does not authorize an import of real users.
