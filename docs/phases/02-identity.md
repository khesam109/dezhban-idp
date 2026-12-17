# Phase 02 · Accounts, profiles and contacts

**Branch** `phase/02-identity` · **Module** `dezhban-identity` · **Package** `com.khesam.identity`

Start with the [Oracle migration](../../dezhban-identity/src/main/resources/db/changelog/identity/002-accounts/changelog.xml). Then follow [Accounts](../../dezhban-identity/src/main/java/com/khesam/identity/api/Accounts.java) and [Profiles](../../dezhban-identity/src/main/java/com/khesam/identity/api/Profiles.java) into the application services. No controller exposes these operations. The Phase 01 deny-all chain remains in place.

## 1. Read the relational model

```mermaid
erDiagram
    END_USER ||--o| USER_PROFILE : owns
    END_USER ||--o{ USER_CONTACT : owns
    END_USER {
        NUMBER ID PK
        VARCHAR2 SUBJECT UK
        VARCHAR2 USERNAME UK
        VARCHAR2 USER_TYPE
        NUMBER ENABLED
        TIMESTAMP NOT_BEFORE
        NUMBER VERSION
    }
    USER_PROFILE {
        NUMBER USER_ID PK,FK
        VARCHAR2 USER_TYPE FK
        VARCHAR2 NATIONAL_ID
        VARCHAR2 FIRST_NAME
        VARCHAR2 LAST_NAME
        DATE BIRTH_DATE
        TIMESTAMP IDENTITY_VERIFIED_AT
        NUMBER VERSION
    }
    USER_CONTACT {
        NUMBER ID PK
        NUMBER USER_ID FK
        VARCHAR2 CONTACT_TYPE
        VARCHAR2 CONTACT_VALUE
        NUMBER IS_PRIMARY
        TIMESTAMP VERIFIED_AT
        VARCHAR2 STATUS
        NUMBER VERSION
    }
```

The diagram omits audit timestamps. Creation and modification times are common to all three tables. Rows can be incomplete during provisioning. **Activation requires a complete profile and an active primary mobile contact.** A mobile account additionally requires identity and phone verification evidence. A foreign key from a child cannot require that its parent have at least one child, so the application checks completeness transactionally. A manual SQL provisioning process must enforce the same invariant.

### Which identifier should I use?

| Value | Purpose |
|---|---|
| ID | Internal numeric references, backed by dedicated sequences |
| SUBJECT | Random immutable account UUID used for stable external correlation |
| USERNAME | Globally unique login identifier. The current mobile policy derives it from the national ID. |
| NATIONAL_ID | Exactly ten ASCII digits, including leading zeros. It identifies a person within a population. |
| Mofatesh correlation ID | One verification attempt. Keep it out of permanent profile and account keys. |

The same person may hold one mobile and one Sokan account. Oracle cannot create a regular unique constraint across a join. USER_PROFILE therefore repeats USER_TYPE and enforces a unique pair of NATIONAL_ID and USER_TYPE. Its composite foreign key references the unique pair of ID and USER_TYPE on END_USER. An insert cannot claim a different population to evade uniqueness. Even a disabled account retains its identity binding. Recovery must never become a second registration.

Application lookups strip surrounding whitespace and lowercase using Locale.ROOT. All writers, including manual Sokan scripts, must store the canonical username. Database uniqueness applies to the stored value. Current mobile usernames also contain national IDs. Treat usernames as sensitive in logs and avoid putting them into token subjects or metrics.

### Contact rules

Mobile values use a leading plus and international digits without formatting. Normalize national formats at the integration boundary with a trusted country policy. Email domain names are lowercased and local parts are preserved. Format validation cannot establish ownership.

The unique key on user, type and value retains disabled contacts too. A conditional unique index makes only primary rows compete on user and type. Oracle omits all-null index entries. A check prevents a disabled row from being primary. No global uniqueness applies to phone numbers.

A replacement number gets a **new, unverified row**. Verify the new contact using evidence tied to its ID, promote it and then disable the old number. The current API retains disabled records and rejects duplicate insertion of the same value. Re-enabling a retired value would need a reviewed re-verification use case.

## 2. Migrate the database

Follow the [README](../../README.md) for the credentials, runtime and build commands. Run [the Phase 02 DBA prerequisite](../../db/oracle/phase-02-grants.sql) before migration. Keep the Phase 01 changeset unchanged.

| Order | Files in the identity release | Dependency |
|---|---|---|
| 01–02 | Account and contact sequences | Owner needs CREATE SEQUENCE and matching Hibernate allocation size 50 |
| 03–05 | Account, profile and contact tables | Common fields first in DDL and last in entity mappings |
| 06–08 | Keys, checks and references | Parent key must exist before the profile composite FK |
| 09 | Conditional primary-contact index | Contact table and state checks |
| 10–14 | Runtime sequence and table grants | Grant only required operations after objects exist |

The [SQL files](../../dezhban-identity/src/main/resources/db/changelog/identity/002-accounts/sql) and [rollback files](../../dezhban-identity/src/main/resources/db/changelog/identity/002-accounts/rollback) are paired by the module XML. Hibernate validates after Liquibase in migration mode. The runtime can select and insert rows and update specified columns. It has no delete grant, no DDL grants and no update permission on subject, username, national ID, account type or contact value.

**Rollback to the Phase 01 tag drops identity data.** Test rollback only on a disposable schema. Use a forward migration for a populated production deployment. Oracle DDL can commit independently. The DBA grant is managed separately from the application changelog.

For existing Sokan provisioning scripts, use the supplied sequences, canonical alphanumeric username, fresh UUID subject, matching SOKAN_USER values in both tables, mandatory profile and primary mobile row. Insert the complete set in a transaction with the account initially disabled. Set the audit timestamps, normalize the birth date to midnight and maintain VERSION on direct updates. Never reuse the same subject for mobile and panel accounts. Sokan hardware credential enrollment belongs to Phase 08.

## 3. Follow a transaction

1. AccountService.provisionMobile validates the trusted input, derives the username and creates a disabled account. It joins an existing transaction when present. The future enrollment coordinator can include the first credential and enrollment consumption in that transaction.
2. UserProfileEntity uses @MapsId to take its ID from the account. A second sequence is unnecessary. Navigation toward the account is lazy and there is no eager profile or contact collection on the account.
3. The first mobile contact carries its own evidence timestamp. A flush sends pending SQL to Oracle so the service can recognize the named uniqueness constraints. Flushing is not committing. An exception in the outer use case still rolls everything back.
4. A simple existence check would allow two requests to proceed concurrently. Oracle enforces the unique keys. IdentityWriteFailure translates only known duplicate constraints into safe application reasons. Some Oracle releases include actual row values in diagnostics, so Hibernate's JDBC warning stream is restricted. Keep raw exceptions and bind logging away from users and ordinary logs.
5. A profile correction requires the last observed profile version. Hibernate also includes the version in the write predicate to catch a second writer after loading. A mobile correction requires newer verification evidence. Changing profile data leaves the independent account version and security cutoff alone.
6. Activating an account and changing the primary contact lock the account row first. This prevents a contact removal between the completeness check and activation. Demote and flush the previous primary before promoting its replacement because Oracle checks index uniqueness immediately.

### Where Spring Security fits

An account lookup returns an immutable view. The entity is not a UserDetails implementation. No password, device credential or security context is established by creating an account. Administrative enablement alone cannot authenticate a user.

VERSION detects conflicting writes. NOT_BEFORE rejects earlier authentication evidence. Suspension also advances this cutoff. Re-enabling an account preserves it. We round the cutoff to the next Oracle microsecond and never move it backward. A caller must still validate proof authenticity, freshness and future timestamps separately. Later session and OAuth guards must read the current account state and test the original evidence time, including after refresh.

**Trust boundary for Phase 06A.** VerifiedMobileIdentity is an internal transport record. Its timestamps cannot independently prove that Mofatesh verified anyone. Never bind it or the contact-verification operation to arbitrary browser JSON. The future service must retrieve trusted results over authenticated HTTPS, check purpose, original 30-minute deadline, browser continuity, one-time use and the relevant identity attributes. Recovery remains separate. No correlation ID is an enrollment credential on its own.

## 4. Study and verify

Run the [policy tests](../../dezhban-identity/src/test/java/com/khesam/identity/domain/IdentityPolicyTest.java), then the [Oracle tests](../../dezhban-server/src/test/java/com/khesam/OracleIdentityIT.java) with the dedicated test profile. The Oracle suite commits synthetic accounts to exercise separate transactions. Never use live data.

| Breakpoint | Observation |
|---|---|
| AccountService.provisionMobile | Hibernate allocates IDs before commit. The outer transaction can undo every write. |
| IdentityWriteFailure.translate | Concurrent attempts end in one successful registration and one controlled duplicate result. |
| ProfileService.makePrimary | Inspect the two flushes and the parent row lock. Neither intermediate state is committed. |
| AccountService.suspend | Compare account version and cutoff before and after suspension and reactivation. |

Practice explaining why an account can own zero profiles during provisioning but cannot be activated in that state. Then predict which database constraint rejects a Sokan profile attached to a mobile account and which rejects a second mobile account with a different username for the same national ID.
