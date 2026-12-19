# Phase 05 · Password credential storage

[Phase 05 walkthrough](05-walkthrough.md) · Oracle 19c · DEZHBAN · dezhban-authentication

A mobile account may sign in with a password or WebAuthn. A Sokan account requires a hardware token. This phase adds storage for the mobile password verifier. It preserves [Phase 04's registration and invalidation rules](04-authenticators.md). No login route, session, password recovery flow or Mofatesh handoff is introduced by this design.

## Scope and reading order

| Review | Decision |
|---|---|
| Phase 05 · This document | PASSWORD_CREDENTIAL and the shared parent key. New password writes use Argon2id. Imported passwords retain the tested source representation until the first successful password login. |
| Phase 05 · [Lockout and attempt history](05-login-protection.md) | Add LOGIN_GUARD and LOGIN_ATTEMPT with a nullable OAUTH_CLIENT_ID snapshot. Commit guard decisions, verifier upgrades and audit outcomes together before reporting success or authentication failure. |
| Phase 05 · [Keycloak compatibility](05-keycloak.md) | Target Keycloak 24 built-in PBKDF2 verifiers and silent Argon2id upgrades. Enable individual profiles only after source inventory and compatibility testing. |
| Proposed Phase 05A · [Offline migration and cutover](05-keycloak.md) | Separate branch and database approval for migration mapping and reconciliation of trusted Keycloak identity and mobile verification evidence. Rehearse before switching authenticators in production. |

## Password credential and parent key

```mermaid
erDiagram
    END_USER ||--o{ AUTHENTICATOR : owns
    AUTHENTICATOR ||--o| PASSWORD_CREDENTIAL : "has a verifier when applicable"
    AUTHENTICATOR {
        NUMBER ID PK
        NUMBER USER_ID FK
        VARCHAR2 USER_TYPE
        VARCHAR2 METHOD
        VARCHAR2 STATUS
        NUMBER VERSION
    }
    PASSWORD_CREDENTIAL {
        NUMBER AUTHENTICATOR_ID PK,FK
        TIMESTAMP CREATED_AT
        TIMESTAMP MODIFIED_AT
        NUMBER VERSION
        VARCHAR2 METHOD FK
        TIMESTAMP PASSWORD_SET_AT
        VARCHAR2 PASSWORD_HASH
    }
```

The diagram abbreviates timestamps. The table below gives the exact DDL order and types. All instants use UTC and microsecond precision. Common properties come last in the future entity.

| PASSWORD_CREDENTIAL column | Oracle type | Required | Purpose |
|---|---|---|---|
| AUTHENTICATOR_ID | NUMBER(19,0) | Yes | Shared primary key, immutable and issued by the registry. No child sequence. |
| CREATED_AT | TIMESTAMP(6) WITH TIME ZONE | Yes | When this row was created in Dezhban, unchanged by rehashing. |
| MODIFIED_AT | TIMESTAMP(6) WITH TIME ZONE | No | Empty initially. Last verifier upgrade, at or after creation. |
| VERSION | NUMBER(19,0) | Yes | Starts at zero. Range 0 through 9223372036854775807. Protects concurrent verifier updates. |
| METHOD | VARCHAR2(30 CHAR) | Yes | Immutable discriminator constrained to PASSWORD. |
| PASSWORD_SET_AT | TIMESTAMP(6) WITH TIME ZONE | Conditional | Required by the service on native creation. For imported passwords use a trustworthy source password-set time or leave it unknown. Rehashing preserves it. |
| PASSWORD_HASH | VARCHAR2(512 BYTE) | Yes | Complete versioned ASCII verifier including identifier, bounded parameters, salt and derived value. Reject blank or oversized values. |

**Migration amendment.** A credential imported today may have been set years ago. Keeping PASSWORD_SET_AT separate prevents migration or rehashing from resetting password age. A source row creation timestamp is usable only if the deployed version and data establish its semantics. Keep both timestamps immutable. Unknown age must not bypass an existing expiry or required-change policy.

A one-to-one child isolates sensitive data from registry listing and management queries. It also lets the registry keep lifecycle history after the secret material is removed. No USER_ID, username, national ID, account status or second copy of the password lifecycle belongs here.

### Why repeat METHOD?

A foreign key to ID alone would accept a password attached to a passkey. Require a unique parent key on AUTHENTICATOR (ID, METHOD) and a matching child foreign key on (AUTHENTICATOR_ID, METHOD). Fix the child method to PASSWORD with a check. This costs an additional parent index. It lets Oracle reject a mismatched binding even for direct SQL and gives subsequent credential tables a reusable parent key.

The [existing population constraint](../../dezhban-authentication/src/main/resources/db/changelog/authentication/004-authenticators/sql/03-constraints.sql) then rules out Sokan owners. The [existing conditional index](../../dezhban-authentication/src/main/resources/db/changelog/authentication/004-authenticators/sql/05-password-index.sql) already limits a mobile account to one ACTIVE or DISABLED password. The child primary key prevents two verifiers per registration. The normal access path finds the account and its password registration first, then probes the child primary key. Avoid indexing the hash. Keep the table unpartitioned.

**The reverse direction matters.** A foreign key cannot guarantee that every ACTIVE password parent has a child. Registration must persist both in the [same transaction](../../dezhban-authentication/src/main/java/com/khesam/authentication/application/AuthenticatorService.java#L49). Missing, unsupported or malformed verifiers must fail closed. A password registration without a child must never be interpreted as permission to set a new password.

## Which data survives each operation?

| Operation | Registry and cutoff | Password credential |
|---|---|---|
| First authorized enrollment | Create one PASSWORD registration. Account activation remains an identity decision. | Insert the matching verifier atomically. A failed insert aborts enrollment. |
| Disable | Set DISABLED and advance the account cutoff. | Keep the verifier for authorized reactivation. Reject login while disabled. |
| Re-enable | Require a valid matching credential and authorized review. Preserve the cutoff. | Keep the verifier. |
| Revoke | Preserve the terminal REVOKED row and advance the cutoff. | Delete its verifier in the same transaction. |
| Change password | Revoke and flush the old registration, then register a new ID. Advance the cutoff once. | Delete the old verifier and insert the new one. Failure rolls back the whole replacement. |
| Upgrade encoding after successful verification | Preserve registration, creation time, account cutoff and all other authenticators. | Update only the hash, modification time and version on the original child. |

**Retention recommendation.** Preserve evidence that a password was revoked without retaining its obsolete hash. This choice precludes comparison against an arbitrary history of previous passwords. No password history requirement has been specified. If a compliance policy requires one, decide its depth, access and retention separately before adoption. Logical deletion does not erase old backup or redo copies.

The [general revoke operation](../../dezhban-authentication/src/main/java/com/khesam/authentication/application/AuthenticatorService.java#L96) must participate in verifier cleanup. Restricting cleanup to the password-change path would leave a verifier behind after an administrative revocation. The lifecycle service owns this invariant for trusted writers. Manual status updates outside that service would bypass both cleanup and account invalidation.

### A race worth reviewing

A mobile user starts login while an administrator revokes the password. Reading an ACTIVE row and successfully matching its old hash is insufficient. The expensive password check should occur outside a transaction holding write locks. Before accepting the result, recheck the account, its cutoff, the same registration ID, status and versions in a short transaction. Use a consistent account, guard, registration, credential lock order for conflicting writes. If eligibility changed, discard the stale result. A concurrent upgrade must never recreate a deleted credential or write to a replacement registration. Later session guards must also respect the original evidence time.

## Verifier format and protection

Recommend an explicit allowlist in [DelegatingPasswordEncoder](https://github.com/spring-projects/spring-security/blob/7.2.0/crypto/src/main/java/org/springframework/security/crypto/password/DelegatingPasswordEncoder.java), initially writing **Argon2id** with a versioned encoder identifier. Spring Security 7.2.0's [Argon2 implementation](https://github.com/spring-projects/spring-security/blob/7.2.0/crypto/src/main/java/org/springframework/security/crypto/argon2/Argon2PasswordEncoder.java#L116) uses Bouncy Castle. Its [encoded representation](https://github.com/spring-projects/spring-security/blob/7.2.0/crypto/src/main/java/org/springframework/security/crypto/argon2/Argon2EncodingUtils.java) carries the salt and work parameters. Separate salt and algorithm columns would create multiple sources of truth. Size the column for complete encodings and reject unsupported identifiers and invalid parameter ranges before expensive work. Validate length against every approved format. Select the actual cost after measuring latency and concurrent memory use on deployment hardware.

The [Spring Security password storage guide](https://github.com/spring-projects/spring-security/blob/7.2.0/docs/modules/ROOT/pages/features/authentication/password-storage.adoc) explains adaptive hashing and format migration. Keep raw passwords and encoded verifiers out of logs, shared account views, session principals and OAuth data. Treat access to the verifier table and backups as sensitive. [Login protection](05-login-protection.md) tracks failures in a separate per-account, per-method guard. Failed attempts never change the verifier version. Login attempt history records security decisions and contains no password history. Mandatory expiry and password reuse rules still require a business decision. Preserve source restrictions during migration.

## Migration and privilege boundaries

The [XML master](../../dezhban-server/src/main/resources/db/changelog/db.changelog-master.xml) appends the [Phase 05 changelog](../../dezhban-authentication/src/main/resources/db/changelog/authentication/005-passwords/changelog.xml) after 004. Keep the applied Phase 04 changesets unchanged. The dependency order is the parent unique constraint, password child and constraints, LOGIN_GUARD and LOGIN_ATTEMPT with their constraints and indexes, then runtime grants. Guard and audit grants follow the [separate protection design](05-login-protection.md). Separate Oracle SQL files and XML changesets carry the forward and rollback operations.

- **Preflight** · Identify any non-revoked PASSWORD registrations without credentials, including synthetic Phase 04 fixtures. They occupy the unique slot. Use a fresh test PDB for synthetic data. For actual affected accounts require authorized remediation. Never create a default hash or implicitly enable enrollment.
- **Runtime** · DEZHBAN_APP needs SELECT, INSERT and DELETE on PASSWORD_CREDENTIAL, plus UPDATE restricted to PASSWORD_HASH, MODIFIED_AT and VERSION. DELETE is specific to the verifier table. The registry keeps its existing no-delete policy. No additional DBA system privileges are proposed.
- **Recovery** · On an empty installation undo grants, child constraints and table before removing the parent key. Preserve that key if other credential tables depend on it. On a populated installation, dropping the table would destroy the ability to verify passwords. Prefer a forward correction.

## Acceptance criteria

1. Oracle rejects a verifier for a hardware token, passkey, nonexistent owner or duplicate registration.
2. The same person can hold mobile and Sokan accounts without sharing a verifier.
3. Failed initial binding or replacement leaves no partial enrollment and preserves previous evidence eligibility.
4. Revocation through either management or replacement removes the old verifier and preserves registry history.
5. A hash upgrade keeps the original password creation time and cutoff. A stale upgrade cannot undo revocation.
6. A missing child, disabled registration, suspended account or unrecognized encoding can never produce a successful password authentication.
7. An eligible imported password works unchanged. Successful verification replaces its legacy encoding once, with no change to password age, registration or cutoff. A failed or blocked login cannot upgrade a verifier.
8. Counter changes and attempt history survive ordinary authentication failures. A locked password leaves a valid mobile passkey available. The final eligibility check handles concurrent decisions.
9. No import can bypass identity assurance, relax source restrictions or replace a more recent Dezhban credential.
10. Each admitted login tied to a validated OAuth flow retains its registered public client ID even when no user is resolved. Switching clients cannot evade the accepted five-failure, 15-minute window and 15-minute password lock. Direct logins leave the client ID null.
