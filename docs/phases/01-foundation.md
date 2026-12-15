# Phase 01 · From a Maven reactor to an HTTP denial

**Branch** `phase/01-foundation` · **Entry point** `com.khesam.DezhbanApplication`

## 1. Read the build from the root

The root POM has two jobs. Its modules list tells the Maven reactor what to build. Its parent relationship passes Boot dependency management, plugin defaults and the Java release to the children. A module listing does not create a Java dependency. Open the authentication and clients POMs to see the explicit feature dependencies.

Five feature JARs currently expose only marker types for architecture tests. Adding fake services to fill these modules would commit us to business contracts before the database reviews. The server depends on all five. Only the server applies the Boot repackage plugin, so downstream modules consume ordinary classpath JARs.

The main class sits at the common package root. Boot discovers sibling packages below it for component registration and auto-configuration base packages. A Maven module boundary alone does not isolate Spring beans. ArchUnit checks dependencies across the assembled classpath.

## 2. Trace the two startup paths

| Point | Migration profile | Normal runtime |
|---|---|---|
| Account | DEZHBAN | DEZHBAN_APP |
| Web application | None | Servlet |
| Liquibase | Enabled | Disabled |
| Hibernate DDL policy | Validate | Validate |
| Outcome | Exit after initialization | Serve secured HTTP |

Spring Boot binds the datasource settings. Hikari initializes each new physical Oracle connection with a UTC session timezone. Hibernate uses UTC for JDBC timestamp operations. Neither setting changes the operating system clock. Use explicit instants and a controlled clock in future business logic.

The XML master records a Liquibase tag before any business objects. Liquibase creates DATABASECHANGELOG and DATABASECHANGELOGLOCK and records the changeset identity. On another execution Liquibase recognizes the same change. The tag marks the starting state and does not provide a backup. The DBA grants are outside Liquibase because the owner needs the privileges before Liquibase can create its ledger.

Hibernate validation checks mappings visible to the persistence unit. There are no business entities yet, so the runtime cannot infer migration completion from those mappings. A deployment must check the migration process result. Use OracleFoundationIT to verify the ledger and current privileges independently.

## 3. Trace a GET to /login

1. The servlet container invokes Spring's DelegatingFilterProxy for the security filter bean.
2. FilterChainProxy selects the first matching SecurityFilterChain. This phase defines one chain whose default matcher covers every request.
3. Security context processing makes the current Authentication available. Anonymous authentication can supply an anonymous principal when no login exists.
4. AuthorizationFilter evaluates the rule registered by SecurityConfiguration. The unconditional denial applies even to an authenticated administrator. MVC never needs to locate a controller.
5. ExceptionTranslationFilter handles the denial. For an anonymous principal it uses the authentication entry point. With no login mechanism enabled the default response here is 403. An authenticated principal lacking access also receives 403 via access-denied handling. Other configurations can redirect or return 401.

Two independent Boot behaviors matter. A custom filter chain replaces the default web access policy. The default account is controlled by a separate auto-configuration. We explicitly exclude that configuration to avoid issuing a generated password before a real identity source exists. CSRF remains enabled. Use GET when studying authorization so a missing CSRF token cannot mask an access-rule error.

### Debugger exercise

Run SecurityBaselineTest and place breakpoints in the following methods in the resolved Spring Security 7.2.0 sources.

| Breakpoint | Inspect |
|---|---|
| FilterChainProxy.doFilterInternal | Selected filter list and order |
| AuthorizationFilter.doFilter | Matched rule and decision |
| ExceptionTranslationFilter.doFilter | Anonymous entry point versus authenticated denial |
| Http403ForbiddenEntryPoint.commence | Final anonymous response |

Compare the anonymous and simulated administrator tests. Spring Security Test supplies a principal to the second request. It does not verify a password. A 404 would suggest the request reached MVC. A redirect would suggest an unexpected interactive login path.

## 4. Verify the boundaries

| Test | What it proves |
|---|---|
| ModuleBoundariesTest | No feature cycles, permitted cross-feature imports, no server access to feature data classes |
| SecurityBaselineTest | No generated account or migration bean, JPA startup and denial of both anonymous and authenticated requests |
| MigrationTest | Two isolated non-web application starts against one in-memory ledger produce one tag and release the lock |
| OracleFoundationIT | Oracle session identity, UTC, repeated migration, released lock, ledger invisibility and selected runtime DDL privilege checks |

The Oracle test checks specific privileges and visibility. It is not a complete database privilege audit. Only a DBA can certify inherited grants, tablespace quotas, PDB isolation and deployment credentials. H2 coverage stops at the portable Phase 01 baseline. Once Oracle-specific SQL enters the master, keep portable tests scoped to portable changes and run the full migration suite on Oracle.

## 5. Questions to answer before Phase 02

- Why does adding a module to the root reactor leave its classes unavailable to other modules?
- Which independent settings prevent DDL in the server and HTTP in the migrator?
- Why does an authenticated administrator receive 403 before an admin controller exists?
- Why can the server start with empty mappings even if a migration was missed?
