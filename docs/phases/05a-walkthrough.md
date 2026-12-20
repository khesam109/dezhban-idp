# Phase 05A · Rehearse a Keycloak 24 migration

[Approved database design](05a-keycloak-migration.md) · [Password and lockout transactions](05-walkthrough.md) · [Source profiles](05-keycloak.md) · [Module conventions](../decisions/001-foundation.md)

The learning objective is to follow one synthetic account across two independent transactions. The offline job establishes an identity and its current verifier. A later successful password login upgrades that verifier to Argon2id. **No production import is part of this phase.** Confirm the actual Keycloak patch, export shape, evidence source and Oracle 19c behavior in an isolated rehearsal before scheduling cutover.

## 1. Why a separate executable?

The [import module](../../dezhban-import/pom.xml) depends on identity and authentication. The [server](../../dezhban-server/pom.xml) has no dependency on the importer. The server's existing migration mode owns schema changes. The importer runs without HTTP, client registrations, OAuth endpoints or schema privileges. Only the server belongs on the web tier.

```mermaid
sequenceDiagram
    participant Operator
    participant Job as Offline job
    participant DB as Oracle
    participant Login as Password login
    Operator->>Job: check pinned manifest and files
    Job-->>Operator: Aggregate profile and exception counts
    Operator->>Job: apply the same approved snapshot
    Job->>DB: Open or resume batch
    loop Each unprocessed position
        Job->>DB: Lock batch and check source binding
        alt Eligible new mobile identity
            Job->>DB: Create account, profile, contact, password and guard
            Job->>DB: Activate, map and record APPLIED
        else Already mapped, excluded or quarantined
            Job->>DB: Record outcome only
        end
        Job->>DB: Commit this position
    end
    Job->>DB: Reconcile forward and reverse mappings and close
    Login->>DB: Later read the versioned legacy verifier
    Login->>DB: On successful password verification commit Argon2id, guard and audit
```

[ImportApplication](../../dezhban-import/src/main/java/com/khesam/ImportApplication.java) accepts two explicit commands. **check** uses no Spring context or database. **apply** starts a non-web Boot process, uses its own [datasource configuration](../../dezhban-import/src/main/resources/application.properties), then closes it. A failure returns a nonzero exit code. The CLI suppresses low-level exceptions because parser errors and Oracle diagnostics can include source values. Keep driver tracing, heap dumps, SQL parameter logging and debugging disabled around real exports.

## 2. Input contract and trust

Keycloak 24's [offline export guide](https://github.com/keycloak/keycloak/blob/24.0.5/docs/guides/server/importExport.adoc) and [user-file writer](https://github.com/keycloak/keycloak/blob/24.0.5/model/storage-private/src/main/java/org/keycloak/exportimport/util/ExportUtils.java#L438) describe separate realm user files. Use the complete local-user files, with the realm name and ordered users array. Do not feed a console partial export, an entire realm backup or a live database stream to the job.

**A standard export cannot by itself attest to all required evidence.** The approved transfer authority must provide an accompanying evidence file per users file. This is a Dezhban input contract. Keycloak does not generate it automatically. Export-specific field mapping and the source of historical verification dates and restrictions must be confirmed by the operator. [Fixture](../../dezhban-import/src/test/java/com/khesam/importer/Fixture.java) builds a complete synthetic example including the nested credential strings.

### Manifest

The following example illustrates the shape. The two placeholders must be the exact SHA-256 digests of the respective files, in hexadecimal. Each file including the manifest is limited to 16 MiB. Use ordered, smaller parts for larger exports.

```json
{
  "policy": "kc24-v1",
  "source": "primary-keycloak",
  "realmId": "fixed-test-realm-id",
  "realm": "customers",
  "frozenAt": "2025-01-02T00:00:00Z",
  "rows": 1,
  "parts": [
    {
      "users": "customers-users-0.json",
      "usersSha256": "<64 hex digits>",
      "evidence": "customers-evidence-0.json",
      "evidenceSha256": "<64 hex digits>"
    }
  ]
}
```

### Evidence for the corresponding synthetic user

```json
{
  "realmId": "fixed-test-realm-id",
  "frozenAt": "2025-01-02T00:00:00Z",
  "evidence": [
    {
      "id": "test-keycloak-user-id",
      "type": "MOBILE_USER",
      "restrictions": "CLEAR",
      "nationalId": "0012345678",
      "firstName": "Test",
      "lastName": "Person",
      "birthDate": "1998-06-11",
      "mobile": "+12025550123",
      "identityVerifiedAt": "2024-01-01T00:00:00Z",
      "mobileVerifiedAt": "2024-02-01T00:00:00Z"
    }
  ]
}
```

- The source alias and realm ID identify one logical issuer. Never change either to bypass a collision. Every evidence position must correspond to the same user ID and frozen instant as the snapshot. Include entries for excluded and incomplete rows too. Missing evidence fields are reviewable. Swapped positions or inconsistent lengths invalidate the transfer.
- The evidence authority must attest the complete profile and both verification instants. Editable username, phone or email attributes alone cannot prove identity. Supply a JSON string for the national ID to preserve leading zeroes. Dezhban derives the login name through [IdentityPolicy](../../dezhban-identity/src/main/java/com/khesam/identity/domain/IdentityPolicy.java). Identify clients that expect a different login name before cutover.
- CLEAR means the authority explicitly verified eligibility, including no active lock, outstanding failure window, required action, temporary or expired password, mandatory extra factor, or other restriction. Use RESTRICTED for known restrictions. Omit the decision if unknown. Never bulk-fill CLEAR merely because users are enabled. Missing confirmation, absent requiredActions array or an unsupported credential type prevents activation. SOKAN_USER and SERVICE_ACCOUNT are excluded.
- Provide the exact SHA-256 of the approved manifest via **DEZHBAN_APPROVED_MANIFEST_SHA256** from a trusted independent approval channel. A hash obtained alongside the export cannot authenticate it. Custody of the pin and importer account is equivalent to permission to provision verified mobile identities. Store the files outside the repository in a restricted, encrypted, read-only location. Use simple JSON filenames in the same directory. Symlink files and path traversal are rejected.
- [Snapshot](../../dezhban-import/src/main/java/com/khesam/importer/Snapshot.java) checks the digest of each part on each pass and parses the same bytes it checked. Duplicate JSON keys, trailing documents and mismatched row counts are rejected. The first pass detects duplicate source IDs and conflicting national IDs across all files. Memory scales with the distinct identities plus the current file pair. Size the heap and rehearse peak volume before cutover. The second pass uses the frozen instant for all evidence and age checks so a retry tomorrow cannot make future-dated proof valid.

## 3. Read the code as a transaction trace

| Stop | What to inspect |
|---|---|
| [RowPolicy.inspect](../../dezhban-import/src/main/java/com/khesam/importer/RowPolicy.java) | Check how a decision gets a fixed reason code. Only one current local password can qualify. History is ignored. Extra credentials conservatively require review. |
| [Keycloak password model](https://github.com/keycloak/keycloak/blob/24.0.5/server-spi/src/main/java/org/keycloak/models/credential/PasswordCredentialModel.java) and [PasswordHashes.supported](../../dezhban-authentication/src/main/java/com/khesam/authentication/security/encoding/PasswordHashes.java) | Keycloak stores JSON strings for credentialData and secretData. The importer accepts the approved PBKDF2 algorithms, validates parameters and constructs the same prefix and payload consumed by Phase 05. Unknown work factors and malformed values remain quarantined. No plaintext or second verifier is needed. |
| [ImportJob.run](../../dezhban-import/src/main/java/com/khesam/importer/ImportJob.java) | Each position has its own TransactionTemplate boundary. A failed flush must roll back before the duplicate-identity handler rechecks the item and mapping. Unclassified database errors interrupt the job. |
| [ImportLedger](../../dezhban-import/src/main/java/com/khesam/importer/ImportLedger.java) and [SQL files](../../dezhban-import/src/main/resources/sql) | The locked batch header serializes decisions. An existing item makes a restart a no-op. A matching mapping in a later batch skips account changes. A different profile under that key yields SOURCE_CONFLICT. The account ID never comes from user input. |
| [AccountService](../../dezhban-identity/src/main/java/com/khesam/identity/application/AccountService.java) | Provision disabled, validate the primary contact and profile, then activate in the same transaction. [DynamicUpdate](../../dezhban-identity/src/main/java/com/khesam/identity/data/entity/EndUserEntity.java) keeps NOT_BEFORE out of the activation update so the importer has no grant to alter it. |
| [ImportedPassword.bind](../../dezhban-import/src/main/java/com/khesam/authentication/application/ImportedPassword.java) | MANDATORY propagation requires an existing transaction. This adapter shares the registry's Java package in the separate CLI artifact, keeping register package-private. It reuses the [registry](../../dezhban-authentication/src/main/java/com/khesam/authentication/application/AuthenticatorService.java) and inserts the credential and guard. This classpath arrangement assumes the current non-JPMS build. |
| [Reconciliation](../../dezhban-import/src/main/resources/sql/reconcile.sql) and [reverse check](../../dezhban-import/src/main/resources/sql/orphan.sql) | Unique positive positions, count and maximum prove completeness. Check each applied mapping and earlier binding, then look for first-batch maps lacking an applied item. A completed report can include quarantines. |
| [PasswordLogin](../../dezhban-authentication/src/main/java/com/khesam/authentication/application/PasswordLogin.java) | On a later password login, verify first and upgrade only after eligibility checks. A failed login leaves the old verifier. Password-set time stays independent of import time. A user who never authenticates with a password retains the legacy verifier. |

Spring's [JpaTransactionManager](https://docs.spring.io/spring-framework/docs/current/javadoc-api/org/springframework/orm/jpa/JpaTransactionManager.html) lets JdbcTemplate join the JPA transaction when both use the same DataSource. That is why a failed ledger insert also undoes activation. Moving these tables behind another connection pool would invalidate this guarantee. See [programmatic transactions](https://docs.spring.io/spring-framework/reference/data-access/transaction/programmatic.html) and Spring Security 7.2.0's [DelegatingPasswordEncoder](https://github.com/spring-projects/spring-security/blob/7.2.0/crypto/src/main/java/org/springframework/security/crypto/password/DelegatingPasswordEncoder.java#L241).

## 4. Rehearsal and database operations

1. Build with Java 25 and run the [normal owner migration](../../README.md#1-migrate) against a disposable test PDB. The [master](../../dezhban-server/src/main/resources/db/changelog/db.changelog-master.xml) appends [005a](../../dezhban-server/src/main/resources/db/changelog/import/005a-keycloak/changelog.xml) after passwords. The ten Oracle changesets install the sequence, three tables, constraints and supporting indexes. The first rollback operation [blocks destructive reversal](../../dezhban-server/src/main/resources/db/changelog/import/005a-keycloak/rollback/11-guard.sql) when any header exists. Stop all writers before schema rollback. Oracle DDL commits implicitly.
2. Run the inventory on the approved test files. The output contains aggregate accepted profiles and rejection reasons. It cannot detect existing destination accounts, verify a user's password, prove source assurance or authorize release.
3. For an approved rehearsal, the DBA provisions a dedicated locked DEZHBAN_IMPORT user without inherited roles, DDL or tablespace quota. Apply the [temporary grants](../../db/oracle/phase-05a-grants.sql) as DBA in the PDB and unlock only during the approved window. These grants have a shorter lifetime than the schema. Keeping them outside the automatic changelog avoids re-enabling a retired importer. The login can insert credentials without reading existing password hashes. Column grants restrict updates, though Oracle object grants cannot limit account activation to new rows. Control and audit this privileged session.
4. Use **DEZHBAN_DB_URL** for the approved test PDB and **DEZHBAN_IMPORT_PASSWORD** from the secret manager. Use server-authenticated encrypted Oracle transport. Keep owner and runtime credentials out of the job. The application verifies the Oracle session user. Never run two writers per realm.
5. For test data only, use the commands below. Always inspect the [aggregate report](../../db/oracle/phase-05a-report.sql). A successful process exit does not authorize cutover.

```sh
jar=dezhban-import/target/dezhban-import-0.1.0-SNAPSHOT.jar
java -jar "$jar" check /private/manifest.json
java -jar "$jar" apply /private/manifest.json
```

An OPEN batch can resume with the identical approved input. If apply fails, consult the restricted Oracle audit and retained position counts before retrying. Do not edit the manifest in place. A second manifest for the same realm is blocked while one is OPEN. A RECONCILED manifest returns ALREADY_RECONCILED even after report cleanup. If a batch must be abandoned, an authorized administrator can [mark it ABORTED](../../db/oracle/phase-05a-abort.sql) after stopping the writer and reviewing its committed accounts. This cannot reverse committed identities. Corrected submissions need a newly approved snapshot.

For the final transfer, freeze source writes and keep destination login traffic closed until totals, restrictions, exception ownership and client subject mappings are reconciled. A new snapshot never synchronizes changes to already mapped accounts. Reconcile any source changes after an interruption separately. Once traffic moves, use one writer and a rollback build able to read both formats. Switching back blindly could restore obsolete passwords or revoked access.

After the window, lock the temporary account, end its sessions, run the [revoke script](../../db/oracle/phase-05a-revoke.sql), and verify remaining grants. Expire encrypted source files under the approved retention policy. Restrict reports and retain bindings independently of item cleanup. No automatic production data deletion is scheduled.

## 5. Tests and exercises

```sh
mvn clean verify
# Only after installing the schema and temporary grants on a disposable PDB
mvn -Poracle-it,oracle-import-it clean verify
```

The Oracle profiles require **DEZHBAN_TEST_DB_URL** and the test values of **DEZHBAN_MIGRATION_PASSWORD**, **DEZHBAN_DB_PASSWORD** and **DEZHBAN_IMPORT_PASSWORD**. Tests use synthetic records and commit data to that test PDB. The original oracle-it profile continues to work independently of the import login.

- [SnapshotTest](../../dezhban-import/src/test/java/com/khesam/importer/SnapshotTest.java) exercises changed files, wrong manifest pins, duplicate IDs, case-sensitive source keys, conflicting national IDs and aggregate-only output.
- [RowPolicyTest](../../dezhban-import/src/test/java/com/khesam/importer/RowPolicyTest.java) verifies the Keycloak-generated synthetic vectors, preservation of leading zeros, missing verification evidence, competing passwords, required actions and malformed metadata.
- [OracleImportIT](../../dezhban-import/src/test/java/com/khesam/importer/OracleImportIT.java) interrupts a write immediately before the outcome insert. Inspect the first committed user and the absent second user. Resume, sign in with the Phase 05 password service under DEZHBAN_APP, then import a later snapshot. Confirm the Argon2id credential version and subsequent failure count survive replay. The remaining cases cover collisions, account restrictions, blocked privileges and Oracle checks.
- [OraclePasswordIT](../../dezhban-server/src/test/java/com/khesam/authentication/application/OraclePasswordIT.java) exercises concurrent upgrades and revocation. Import itself creates no authentication, browser session, OAuth authorization or LOGIN_ATTEMPT. The HTTP boundary remains closed until the browser phase.

### Reference rehearsal results

On Java 25 with Oracle Free 23, the combined Maven run passed 71 default tests and 31 Oracle integration tests. The packaged CLI checked two synthetic records, applied one mobile account, excluded one Sokan account and returned ALREADY_RECONCILED on repeat. The rollback guard raised ORA-20051 with history present. After the test window the DBA revoke script left zero object grants for DEZHBAN_IMPORT. These results cover the isolated rehearsal only. Repeat against your Oracle 19c patch and synthetic records generated by the exact Keycloak 24 deployment.
