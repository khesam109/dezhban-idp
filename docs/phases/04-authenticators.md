# Phase 04 · Authenticator registry and lifecycle

**Branch** `phase/04-authenticators` · Oracle 19c · DEZHBAN · [Authentication module](../../dezhban-authentication/pom.xml)

An account answers “who?” An authenticator records one way that account may prove its identity. A credential holds the method-specific verification data. A successful authentication is an event that requires fresh proof. These distinctions explain why a database row marked ACTIVE can never establish a Spring Security principal on its own.

## Scope and relationships

The authentication module owns AUTHENTICATOR. It leaves the [Phase 02 account schema](../../dezhban-identity/src/main/resources/db/changelog/identity/002-accounts/sql/03-end-user.sql) intact. A newly provisioned account can have zero authenticators. Each authenticator belongs to exactly one account, even if the same person owns accounts in both populations.

```mermaid
erDiagram
    END_USER ||--o{ AUTHENTICATOR : owns
    END_USER {
        NUMBER ID PK
        VARCHAR2 USER_TYPE
        NUMBER ENABLED
        TIMESTAMP NOT_BEFORE
    }
    AUTHENTICATOR {
        NUMBER ID PK
        TIMESTAMP CREATED_AT
        TIMESTAMP MODIFIED_AT
        NUMBER VERSION
        NUMBER USER_ID FK
        VARCHAR2 USER_TYPE FK
        VARCHAR2 METHOD
        VARCHAR2 STATUS
        TIMESTAMP REVOKED_AT
    }
```

The diagram abbreviates timestamps. The following table defines the exact Oracle types and column order. Use UTC instants at microsecond precision. Keep the common properties at the end of the eventual entity as agreed in [the foundation conventions](../decisions/001-foundation.md).

| Column | Oracle type | Required | Meaning |
|---|---|---|---|
| ID | NUMBER(19,0) | Yes | Internal sequence key, positive and bounded by Long.MAX_VALUE |
| CREATED_AT | TIMESTAMP(6) WITH TIME ZONE | Yes | Immutable registration time |
| MODIFIED_AT | TIMESTAMP(6) WITH TIME ZONE | No | Most recent lifecycle change, empty on creation |
| VERSION | NUMBER(19,0) | Yes | Optimistic lock, starts at zero and stays within the nonnegative Java long range |
| USER_ID | NUMBER(19,0) | Yes | Immutable account ID |
| USER_TYPE | VARCHAR2(30 CHAR) | Yes | Immutable account population, validated against the owner |
| METHOD | VARCHAR2(30 CHAR) | Yes | Immutable PASSWORD, WEBAUTHN or HARDWARE_TOKEN |
| STATUS | VARCHAR2(16 CHAR) | Yes | Explicit ACTIVE, DISABLED or REVOKED, with no implicit activation |
| REVOKED_AT | TIMESTAMP(6) WITH TIME ZONE | Conditional | Present exactly when revoked |

**Why store USER_TYPE twice?** Oracle can validate the pair (USER_ID, USER_TYPE) against the existing [END_USER_ID_TYPE_UK](../../dezhban-identity/src/main/resources/db/changelog/identity/002-accounts/sql/06-account-constraints.sql). A second constraint checks the method against that population on the same row. This mirrors the [profile foreign key](../../dezhban-identity/src/main/resources/db/changelog/identity/002-accounts/sql/07-profile-constraints.sql) and covers direct Sokan provisioning scripts. Without the composite key, a caller could label a Sokan account as mobile to register a password. Keep only scalar ownership values across the module boundary.

**Why no method table?** The three codes select distinct verification mechanisms. Adding a method requires a verifier and a policy change. A lookup row alone cannot implement one. A new bounded lookup would justify a small numeric key if methods later acquire independently managed data. Authenticator instances grow with users, devices and replacements, so their own IDs need the existing long-key convention.

## Eligibility and uniqueness

| Account | Password | WebAuthn | Hardware token |
|---|---|---|---|
| MOBILE_USER | At most one non-revoked registration | Zero or more passkeys | Forbidden |
| SOKAN_USER | Forbidden | Forbidden | Zero or more registered tokens |

A mobile user can use either enrolled method. Zero registered methods means there is no way to sign in. Multiple Sokan tokens allow a backup or a controlled replacement. Each individual login still requires an approved hardware token. Possession of a role never changes the table above.

| Database object | Rule and reason |
|---|---|
| AUTHENTICATOR_SEQ and primary key | Follow the [existing sequence policy](../../dezhban-identity/src/main/resources/db/changelog/identity/002-accounts/sql/01-end-user-seq.sql) with increment 50, matching allocation, cache 100, no cycle and a bounded key. |
| Owner foreign key | Reference the account pair with no cascading delete. Preserve revocation history and require deliberate account retirement. |
| Checks | Constrain account and method combinations, status, numeric bounds and revocation consistency. Modification and revocation times cannot predate creation. |
| Owner index | Start with (USER_ID, USER_TYPE, METHOD, STATUS). The leading pair covers the foreign key. A user's small set can also be read by USER_ID alone. |
| Conditional unique index | Index USER_ID only for PASSWORD rows whose status is ACTIVE or DISABLED. Every other row contributes a null key. Oracle omits these entries, following the [existing conditional uniqueness pattern](../../dezhban-identity/src/main/resources/db/changelog/identity/002-accounts/sql/09-primary-contact-index.sql). |

A disabled password keeps its slot. Allowing a second password during suspension creates ambiguity when the old one is re-enabled. During an authorized replacement, revoke and flush the old row before inserting its successor in the same transaction. A failure must roll back both writes. Two concurrent registrations compete at the unique index even when both initial reads see no password. A simple unique key on (USER_ID, METHOD, STATUS) would also forbid multiple revoked passwords and multiple live passkeys.

## Lifecycle and evidence

| Current state | Permitted change | Consequence |
|---|---|---|
| New enrollment | Create ACTIVE only with completed registration and its credential in the same transaction | An unfinished enrollment stays outside this registry. |
| ACTIVE | Disable or revoke | Stop new use immediately upon commit. |
| DISABLED | Re-enable following an authorized review, or revoke | Re-enable only if the credential is still valid. |
| REVOKED | None | Preserve metadata. Replacement receives a new ID. |

A check constraint can validate a stored state. It cannot compare old and new states. The lifecycle service must reject attempts to restore revoked rows and check VERSION for conflicting updates. This design assumes trusted database writers for transitions. Column grants limit mutable fields but cannot enforce the transition graph. If independent writers require database-enforced terminal revocation, we should review a trigger or controlled procedure before granting them write access.

**Security cutoff.** When disabling or revoking a credential, also advance the account's NOT_BEFORE through [Accounts.invalidateEvidence](../../dezhban-identity/src/main/java/com/khesam/identity/api/Accounts.java) in the same transaction. Update the account first, then the authenticator, with version checks on both. Roll back both on conflict. This conservative policy invalidates earlier evidence from every method, including a healthy passkey when a password is replaced. Re-enabling a method never moves the cutoff back. Account suspension remains separate and leaves individual registration states intact.

The cutoff only takes effect where consumers check it. Later session and token guards must check [current account eligibility](../../dezhban-identity/src/main/java/com/khesam/identity/api/AccountView.java) against the original proof time. A refresh cannot manufacture a newer authentication time. Self-contained tokens checked offline will need their own lifetime and revocation policy. No login or session invalidation endpoint exists in this phase.

## What belongs in other phases?

| Concern | Decision |
|---|---|
| Phase 05 password, 07 WebAuthn, 08 hardware | Review the corresponding credential table with its method. Use a shared authenticator ID for one-to-one ownership and enforce method consistency when adding each child. A child foreign key alone cannot require a parent to have a child. An absent or mismatched credential must always fail authentication. |
| Enrollment and challenges | Keep incomplete proofs, expiry and one-time use separate. A Mofatesh correlation ID cannot activate an authenticator. Enrollment remains subject to its own trust and deadline checks. |
| Last successful use | Leave LAST_USED_AT out of the versioned registry. Updating it on each login would cause needless contention with revocation. Decide how to record successful use when real authentication exists. |
| Partitioning | The registry is long-lived and queried by account or ID. It has no time-based purge boundary. Revisit time partitioning for challenge and event data. |

## Migration boundary and review cases

The [server XML master](../../dezhban-server/src/main/resources/db/changelog/db.changelog-master.xml) includes the [authentication changelog](../../dezhban-authentication/src/main/resources/db/changelog/authentication/004-authenticators/changelog.xml) after identity. The sequence, table, constraints, indexes and grants each have separate Oracle SQL and corresponding XML changesets. Grant DEZHBAN_APP sequence access, SELECT and INSERT on the table and UPDATE only on MODIFIED_AT, VERSION, STATUS and REVOKED_AT. Withhold DELETE and ownership changes. Reverse dependencies for rollback on an empty installation. Preserve live credential history on a populated system.

Use these invariants to review the tests below.

- A Sokan password must fail even if the insert falsely declares MOBILE_USER.
- Two concurrent mobile password registrations yield one winner. A disabled password still prevents replacement until revoked.
- Several passkeys or hardware tokens can coexist on the appropriate account. A separate account for the same person cannot inherit them.
- A stale re-enable racing revocation cannot restore a revoked credential. A failed replacement leaves both the previous registration and the account cutoff unchanged.
- A registry row by itself grants no access. The [production denial policy](../../dezhban-server/src/main/java/com/khesam/server/config/SecurityConfiguration.java) stays in effect.

## Trace the implementation

Start with the [management API](../../dezhban-authentication/src/main/java/com/khesam/authentication/api/Authenticators.java). Other modules can list registrations, disable one or revoke one. These are trusted application calls. A future management endpoint must check the caller's permissions before invoking them. An account ID parameter scopes the query and cannot authorize the caller.

| Layer | Read this code | Question to answer |
|---|---|---|
| API | [AuthenticatorView](../../dezhban-authentication/src/main/java/com/khesam/authentication/api/AuthenticatorView.java) and [failure reasons](../../dezhban-authentication/src/main/java/com/khesam/authentication/api/AuthenticatorException.java) | Which facts may leave the persistence layer without exposing credential material? |
| Domain | [AuthenticatorPolicy](../../dezhban-authentication/src/main/java/com/khesam/authentication/domain/AuthenticatorPolicy.java) | Which population and transition combinations are legal? |
| Application | [AuthenticatorService](../../dezhban-authentication/src/main/java/com/khesam/authentication/application/AuthenticatorService.java) | Which operations must commit together? |
| Persistence | [Entity](../../dezhban-authentication/src/main/java/com/khesam/authentication/data/entity/AuthenticatorEntity.java) and [repository](../../dezhban-authentication/src/main/java/com/khesam/authentication/data/repository/AuthenticatorRepository.java) | Where are the immutable owner, optimistic version and absence of a delete method enforced? |
| Identity | [Account cutoff](../../dezhban-identity/src/main/java/com/khesam/identity/application/AccountService.java#L112) | How does the authentication module invalidate earlier evidence without accessing identity repositories? |

### Exercise 1 · Follow a password replacement that fails

Debug [the rollback test](../../dezhban-server/src/test/java/com/khesam/authentication/application/OracleAuthenticatorIT.java#L91). The outer transaction models a future password change. The old row already exists in a committed transaction.

1. [Revoke](../../dezhban-authentication/src/main/java/com/khesam/authentication/application/AuthenticatorService.java#L89) checks ownership and both expected versions. The identity service advances NOT_BEFORE first. The registry then [updates and flushes](../../dezhban-authentication/src/main/java/com/khesam/authentication/application/AuthenticatorService.java#L109) the old password. Its entry in the [unique password index](../../dezhban-authentication/src/main/resources/db/changelog/authentication/004-authenticators/sql/05-password-index.sql) disappears within this transaction.
2. [Registration](../../dezhban-authentication/src/main/java/com/khesam/authentication/application/AuthenticatorService.java#L46) obtains the account population from identity. The parent insert reserves the slot for the new password. Flushing before the child insert gives the database a parent key to reference and forces duplicate detection here. Hibernate may flush other pending changes in the same persistence context too.
3. The package-private binding callback receives the generated ID. Its contract requires the matching credential to be persisted in this transaction. In the test, returning false simulates a failed bind. The unchecked exception causes the entire transaction to roll back. Inspect the old password and the account through a fresh transaction. Both versions and the original cutoff survive.
4. Repeat with the successful test binding. The old row remains REVOKED and the new one has a different ID. Verify what happens when a second transaction tries to [reserve the same slot](../../dezhban-server/src/test/java/com/khesam/authentication/application/OracleAuthenticatorIT.java#L135). Only the named password uniqueness violation maps to PASSWORD_ALREADY_REGISTERED.

**Where trust enters.** The callback's result is an internal contract with the future credential service. Oracle has no credential child table in this phase. The fixture [simulates success](../../dezhban-server/src/test/java/com/khesam/authentication/application/OracleAuthenticatorIT.java#L223) solely to exercise registry behavior. Never accept this boolean from a client. A real method must verify and persist its own credential before returning success. Keep expensive external verification outside the database transaction and revalidate mutable prerequisites when committing.

**Spring detail.** These internal entry points are package-visible methods on a class-based proxy. The [framework's transaction documentation](https://github.com/spring-projects/spring-framework/blob/v7.1.0/framework-docs/modules/ROOT/pages/data-access/transaction/declarative/annotations.adoc#L180) explains why proxy type and call site matter. A call through another Spring bean is intercepted. Self-invocation skips the proxy. The default [REQUIRED propagation](https://github.com/spring-projects/spring-framework/blob/v7.1.0/framework-docs/modules/ROOT/pages/data-access/transaction/declarative/tx-propagation.adoc) lets the account and registry operations share a physical transaction. Giving the account write its own independent commit would leave users signed out after a failed replacement.

### Exercise 2 · Observe the stale write

Set breakpoints at [credential revalidation](../../dezhban-authentication/src/main/java/com/khesam/authentication/application/AuthenticatorService.java#L69) and [the versioned flush](../../dezhban-authentication/src/main/java/com/khesam/authentication/application/AuthenticatorService.java#L112). Run [the concurrent reactivation test](../../dezhban-server/src/test/java/com/khesam/authentication/application/OracleAuthenticatorIT.java#L156) with the debugger configured to suspend only the current thread. Suspending all threads would prevent the competing transaction from finishing.

```mermaid
sequenceDiagram
    participant A as Reactivation
    participant O as Oracle
    participant B as Revocation
    A->>O: Read DISABLED at version 1
    A->>A: Begin checking the credential
    B->>O: Advance account cutoff
    B->>O: Revoke version 1 and commit version 2
    A->>O: Attempt ACTIVE where version is 1
    O-->>A: Zero rows updated
    A->>A: Optimistic lock failure and rollback
```

There are two conflict checks. [The initial comparison](../../dezhban-authentication/src/main/java/com/khesam/authentication/application/AuthenticatorService.java#L102) detects a stale caller at read time. A race after that comparison reaches Hibernate's [version predicate](../../dezhban-authentication/src/main/java/com/khesam/authentication/data/entity/AuthenticatorEntity.java#L53). A genuine concurrent update can therefore produce Spring's OptimisticLockingFailureException. Do not automatically retry a re-enable with a fresh version. Reload the current state and require a new authorized decision.

Compare [the account cutoff test](../../dezhban-server/src/test/java/com/khesam/authentication/application/OracleAuthenticatorIT.java#L62) and [wrong-owner and terminal-state checks](../../dezhban-server/src/test/java/com/khesam/authentication/application/OracleAuthenticatorIT.java#L115). A passkey can stay ACTIVE while evidence obtained earlier with that passkey becomes unacceptable. Re-enabling the password verifies its method and current validity, and leaves the cutoff alone.

### Exercise 3 · Bypass the Java policy in an isolated test

[Direct provisioning tests](../../dezhban-server/src/test/java/com/khesam/authentication/application/OracleAuthenticatorIT.java#L178) use [separate SQL fixtures](../../dezhban-server/src/test/resources/oracle/authentication) to present two bad Sokan inserts. With the true population a password violates the method check. With a forged mobile population the owner foreign key fails. [Runtime privilege checks](../../dezhban-server/src/test/java/com/khesam/authentication/application/OracleAuthenticatorIT.java#L198) also attempt to change the owner, change the method and delete a row. The database must reject all three even if a future application bug attempts them.

Read the migration in execution order. The [XML changesets](../../dezhban-authentication/src/main/resources/db/changelog/authentication/004-authenticators/changelog.xml) reference [separate Oracle scripts](../../dezhban-authentication/src/main/resources/db/changelog/authentication/004-authenticators/sql) and [reverse operations](../../dezhban-authentication/src/main/resources/db/changelog/authentication/004-authenticators/rollback).

| Order | Review |
|---|---|
| 01–03 | [Sequence](../../dezhban-authentication/src/main/resources/db/changelog/authentication/004-authenticators/sql/01-authenticator-seq.sql), [table](../../dezhban-authentication/src/main/resources/db/changelog/authentication/004-authenticators/sql/02-authenticator.sql) and [constraints](../../dezhban-authentication/src/main/resources/db/changelog/authentication/004-authenticators/sql/03-constraints.sql). Compare the sequence increment to the [entity allocation size](../../dezhban-authentication/src/main/java/com/khesam/authentication/data/entity/AuthenticatorEntity.java#L41). |
| 04–05 | [Owner index](../../dezhban-authentication/src/main/resources/db/changelog/authentication/004-authenticators/sql/04-owner-index.sql) for lookups and [conditional uniqueness](../../dezhban-authentication/src/main/resources/db/changelog/authentication/004-authenticators/sql/05-password-index.sql) for concurrency. |
| 06–07 | Runtime [sequence access](../../dezhban-authentication/src/main/resources/db/changelog/authentication/004-authenticators/sql/06-grant-seq.sql) and [restricted writes](../../dezhban-authentication/src/main/resources/db/changelog/authentication/004-authenticators/sql/07-grant-authenticator.sql). |

Each Oracle DDL statement can commit independently. Use the rollback files only during an isolated empty-installation rehearsal. Dropping a live registry destroys security history. Correct live installations with a forward migration.

### Run the lessons

From the repository root with JDK 25, run [the policy matrix](../../dezhban-authentication/src/test/java/com/khesam/authentication/domain/AuthenticatorPolicyTest.java). It covers six account/method pairs and all nine state transitions.

```sh
mvn -pl dezhban-authentication -am test -Dtest=AuthenticatorPolicyTest -Dsurefire.failIfNoSpecifiedTests=false
mvn clean verify
```

For the seven registry integration tests, follow the [Oracle test setup](../../README.md) on a dedicated disposable PDB. Run `mvn -Poracle-it clean verify`. The tests commit synthetic rows. The default H2 tests exercise Boot wiring and skip the Oracle changesets.

### Connect this to Spring Security

Revisit [the Phase 03 context exercise](../security/03-security-context.md). A Spring Security [AuthenticationProvider](https://github.com/spring-projects/spring-security/blob/7.2.0/docs/modules/ROOT/pages/servlet/authentication/architecture.adoc) will eventually verify a submitted proof and return trusted authentication. This registry supplies lifecycle facts for that decision. It never populates the SecurityContext, issues an OAuth token or validates a Mofatesh response. The application still denies HTTP access.

For the persistence details, compare [Spring Data JPA auditing](https://github.com/spring-projects/spring-data-jpa/blob/4.2.0/src/main/antora/modules/ROOT/pages/auditing.adoc) with [our UTC clock configuration](../../dezhban-server/src/main/java/com/khesam/server/config/PersistenceConfiguration.java), [SimpleJpaRepository.saveAndFlush](https://github.com/spring-projects/spring-data-jpa/blob/4.2.0/spring-data-jpa/src/main/java/org/springframework/data/jpa/repository/support/SimpleJpaRepository.java#L674) with the replacement test and [Hibernate optimistic locking](https://github.com/hibernate/hibernate-orm/blob/7.4.15/documentation/src/main/asciidoc/userguide/chapters/locking/Locking.adoc#L43) with the race. These links target the framework releases managed by Boot 4.2.0.
