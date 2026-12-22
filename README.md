# Dezhban

Dezhban is a Java authorization server reference built one phase at a time. **Phase 06A adds verified mobile enrollment and a test-only Mofatesh simulator.** The optional enrollment profile connects first-password setup to the existing HTTPS login. Browser sessions stay bounded in Tomcat. OAuth token issuance is scheduled for a later phase.

## Start here

- [Phase 07 device-bound WebAuthn review](docs/phases/07-webauthn.md) · Proposed controls, browser limits, Oracle design and approval questions.
- [Phase 06A interactive lab, service contract and tests](docs/phases/06a-walkthrough.md) · [Approved enrollment design](docs/phases/06a-mofatesh-enrollment.md) · [Oracle SQL and Liquibase](dezhban-authentication/src/main/resources/db/changelog/authentication/006a-enrollment)
- [Phase 06 approved schema](docs/phases/06-browser-sessions.md) · [How browser sessions work in Spring Security 7.2](docs/security/06-browser-sessions.md) · [Session capacity and when to use Redis](docs/phases/06-session-capacity.md) · [Code, HTTPS lab and test evidence](docs/phases/06-walkthrough.md).
- [Phase 05A guided migration and rehearsal](docs/phases/05a-walkthrough.md) · [Approved schema](docs/phases/05a-keycloak-migration.md) · [Oracle SQL and Liquibase](dezhban-server/src/main/resources/db/changelog/import/005a-keycloak) · [Offline executable](dezhban-import)
- [Phase 05 hands-on guide](docs/phases/05-walkthrough.md) · [Passwords](docs/phases/05-passwords.md), [login protection](docs/phases/05-login-protection.md) and [Keycloak migration](docs/phases/05-keycloak.md).
- [Phase 04 registry design, transaction walkthrough and race tests](docs/phases/04-authenticators.md)
- [Authenticator management API](dezhban-authentication/src/main/java/com/khesam/authentication/api/Authenticators.java) and [Oracle SQL, rollback files and XML changelog](dezhban-authentication/src/main/resources/db/changelog/authentication/004-authenticators)
- [Phase 03 guided security lab, test commands and debugger walkthroughs](docs/phases/03-security.md)
- [Production security policy](dezhban-server/src/main/java/com/khesam/server/config/SecurityConfiguration.java) and [embedded container tests](dezhban-server/src/test/java/com/khesam/SecurityBaselineTest.java)
- [Phase 02 identity model, transactions and exercises](docs/phases/02-identity.md)
- [Identity Java contracts](dezhban-identity/src/main/java/com/khesam/identity/api)
- [Phase 02 Oracle SQL, rollbacks and XML changelog](dezhban-identity/src/main/resources/db/changelog/identity/002-accounts)
- [Phase 01 walkthrough and debugger guide](docs/phases/01-foundation.md)
- [Module boundaries and database conventions](docs/decisions/001-foundation.md)
- [DBA bootstrap grants](db/oracle/phase-01-grants.sql)
- [Liquibase master changelog](dezhban-server/src/main/resources/db/changelog/db.changelog-master.xml)

Use a JDK 25 and Maven 3.9.x. The reference build used JDK 25.0.5 and Maven 3.9.16. Boot 4.2.0 manages Spring Security 7.2.0, Hibernate, the Oracle JDBC driver and Liquibase. Maven resolves the exact versions in the Boot dependency management POM. The authorization server dependency will enter with the OAuth implementation.

From the repository root, check the JDK Maven actually uses and run the build.

```sh
mvn --version
mvn clean verify
```

The default tests need no database service. They check identity and authenticator policies, HTTP access, migration startup, persistence wiring and module boundaries. Oracle changesets are skipped on H2 and schema validation is disabled only in H2 tests. Oracle integration tests validate the actual mappings. The server and the offline importer are separate executable JARs. Deploy only the server JAR on the web tier.

## Trace a password login

Run the [encoder and lockout tests](dezhban-authentication/src/test/java/com/khesam/authentication) with synthetic credentials and no database.

```sh
mvn -pl dezhban-authentication -am test -Dtest='PasswordHashesTest,FailureWindowTest' -Dsurefire.failIfNoSpecifiedTests=false
```

The [Phase 05 guide](docs/phases/05-walkthrough.md) links the provider, application transactions, Oracle migrations and concurrent login tests. It explains how the first successful password login upgrades a Keycloak verifier, why failed guesses survive a caller rollback and how a concurrent revocation defeats an otherwise correct password.

## Study the authenticator lifecycle

Run the 15 method and transition cases without a database.

```sh
mvn -pl dezhban-authentication -am test -Dtest=AuthenticatorPolicyTest -Dsurefire.failIfNoSpecifiedTests=false
```

Follow [the walkthrough](docs/phases/04-authenticators.md) into [the Oracle tests](dezhban-server/src/test/java/com/khesam/authentication/application/OracleAuthenticatorIT.java) to see why a disabled password still occupies its slot, how a failed replacement rolls back the account cutoff and how a concurrent revocation wins against a stale reactivation. The current tests bind actual password credentials. Passkeys and hardware tokens still use test bindings.

## Learn Spring Security without Oracle

Start with the [Phase 03 lab](docs/phases/03-security.md). The [13 experiments](dezhban-server/src/test/java/com/khesam/server/config/SecurityLabTest.java) run in an isolated test context. Additional tests exercise the production configuration. The example endpoints and Basic credentials exist only in test sources. This phase changes no tables, grants or Liquibase files.

1. [Trace the servlet filters](docs/security/01-servlet-filters.md) from Boot registration to MVC.
2. [Predict which chain and rule win](docs/security/02-chain-selection.md) when paths overlap.
3. [Follow a principal across requests](docs/security/03-security-context.md) and inspect session persistence.
4. [Explain a redirect, a challenge and a denial](docs/security/04-decisions.md) using the call stack.
5. [Diagnose two identical 403 responses](docs/security/05-csrf.md) with different security failures.

## Connect to Oracle 19c

Use a dedicated development or test PDB. The DBA provisions the **DEZHBAN** owner and **DEZHBAN_APP** runtime accounts with distinct credentials, a default permanent tablespace and a bounded quota for the owner. The approved schema name is unquoted `dezhban`, stored as `DEZHBAN` in Oracle. For a fresh installation run [Phase 01 grants](db/oracle/phase-01-grants.sql) and [Phase 02 grants](db/oracle/phase-02-grants.sql) in the intended PDB as the DBA. For a Phase 01 upgrade, the second file adds CREATE SEQUENCE to the owner. Phases 04 through 06A need no additional DBA grants once Phase 02 is installed. Run the migrator before starting the upgraded server. Liquibase applies the schema, constraints, indexes and runtime grants in dependency order.

Provide values via a secret manager or the process environment. Never commit credentials, put passwords in JDBC URLs or pass them as command-line arguments. For a remote service use the DBA-approved encrypted JDBC Thin connection, server identity verification and trust configuration. Do not use a production database for tests.

| Variable | Process | Meaning |
|---|---|---|
| `DEZHBAN_DB_URL` | Migration or server | JDBC Thin service URL for the selected PDB |
| `DEZHBAN_MIGRATION_PASSWORD` | Migration only | Schema owner password |
| `DEZHBAN_DB_PASSWORD` | Server only | Runtime account password |
| `DEZHBAN_TEST_DB_URL` | Opt-in Oracle test only | Dedicated test PDB JDBC Thin URL |

### 1. Migrate

Run in a dedicated process with the URL and owner credential. Activate only the migrate profile. It starts without HTTP, applies the XML changelog and exits. Check for exit status zero before starting the web process. Repeating the command should find no pending changes.

```sh
java -jar dezhban-server/target/dezhban-server-0.1.0-SNAPSHOT.jar --spring.profiles.active=migrate
```

### 2. Start the server

Start a separate process with the URL and runtime password. Keep the owner password out of its environment. No active profile is required. The runtime disables Liquibase, disables SQL initialization and uses Hibernate schema validation.

```sh
java -jar dezhban-server/target/dezhban-server-0.1.0-SNAPSHOT.jar
```

After the startup message, check the security baseline from another terminal.

```sh
curl -i http://localhost:8080/login
```

Expect **403 Forbidden**. Cleartext requests cannot start a login. Follow the [HTTPS walkthrough](docs/phases/06-walkthrough.md) to serve the sign-in page with a trusted certificate. There is no generated password. Check the Oracle integration test separately for migration and privilege evidence.

### 3. Run the Oracle integration test

In an isolated test environment supply `DEZHBAN_TEST_DB_URL` and both **test** passwords using the names above. Use a dedicated PDB with the accounts and grants already provisioned. The suite applies the master changelog multiple times, checks account privileges and exercises application transactions including competing inserts. It commits synthetic accounts and authenticator rows and never drops the schema. Use only a disposable test PDB. The explicit Maven profile fails if the test service is missing.

```sh
mvn -Poracle-it clean verify
```

See `dezhban-server/target/surefire-reports` and `dezhban-server/target/failsafe-reports` for results. Repeat against the actual 19c release before treating the deployment as verified.

### 4. Rehearse a Keycloak import separately

Follow the [Phase 05A lab](docs/phases/05a-walkthrough.md) for the approved manifest, verified identity evidence, temporary DBA grants and the additional `oracle-import-it` test profile. The standard migration installs the tables without granting import access. Only the offline process needs the approved digest and, in apply mode, a dedicated DEZHBAN_IMPORT login. A reconciled batch can still contain quarantined users.

## Password deployment checks

Before enabling any login traffic, review the [Phase 05 deployment checklist](docs/phases/05-walkthrough.md). Provision a private durable directory for emergency audit markers and set `DEZHBAN_AUDIT_EMERGENCY_DIRECTORY` to its absolute path. Reconcile incomplete Phase 04 test registrations, benchmark Argon2id and configure audit retention, restricted readers and alerting. The provider accepts trusted server-side login context. The browser adds local throttles. Size the session cap, configure upstream limits and verify the TLS and source address topology before exposing the service. OAuth client resolution belongs to the authorization phase.

## Learning sequence

| Phases | Focus |
|---|---|
| 01–03 | Boot and persistence, identity, Spring Security filter chains |
| 04 | Authenticator registry and lifecycle |
| 05 | Password credentials, Keycloak-compatible verification, silent upgrades, temporary lockout and login attempt history |
| [05A](docs/phases/05a-walkthrough.md) | Offline Keycloak migration, identity reconciliation, rehearsal and cutover planning |
| [06 · walkthrough](docs/phases/06-walkthrough.md) | [Browser sessions](docs/security/06-browser-sessions.md), login protection and correlation with sign-in outcomes |
| [06A · enrollment lab](docs/phases/06a-walkthrough.md) | Verified Mofatesh enrollment, first password and end-to-end browser sign-in |
| [07 · design review](docs/phases/07-webauthn.md) | Optional device-bound WebAuthn after mobile password login |
| 08 | Sokan hardware login with shared attempt history and method-specific controls |
| 09–10 | Effective permissions, scope rules and client registration |
| 11–16 | Authorization Server, PKCE, grant persistence, revocation, resource servers, consent and refresh |
| 17–19 | Administration, operational hardening and OpenID Connect |

The mobile account accepts password **or** WebAuthn. The administrator uses a separate Sokan account and an approved hardware credential. Roles cannot substitute for a required method. These are design commitments for later phases.

Each phase begins with database review. A phase branch contains the reference implementation, tests and notes. After review and acceptance, merge the completed phase into `main` and branch the next phase from that result.
