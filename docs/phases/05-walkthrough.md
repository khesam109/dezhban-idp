# Phase 05 · Trace a mobile password login

[Schema](05-passwords.md) · [Lockout, history and OAuth attribution](05-login-protection.md) · [Keycloak 24 migration contract](05-keycloak.md)

**Start with the failure case.** Someone submits a wrong password. Spring throws BadCredentialsException. Oracle must still remember the failure. Then consider the inverse. A correct password matches while an administrator revokes it. The caller must leave unauthenticated. Both cases depend on where the transaction starts and ends.

## Run it

Use JDK 25 and Maven 3.9.x from the repository root. Start with eight portable tests.

```sh
mvn -pl dezhban-authentication -am test -Dtest='PasswordHashesTest,FailureWindowTest' -Dsurefire.failIfNoSpecifiedTests=false
```

Read [the Keycloak fixtures](../../dezhban-authentication/src/test/java/com/khesam/authentication/security/encoding/PasswordHashesTest.java) and [the fixed-window boundaries](../../dezhban-authentication/src/test/java/com/khesam/authentication/domain/FailureWindowTest.java). Then follow the [Oracle test setup](../../README.md) with a disposable PDB and run `mvn -Poracle-it clean verify`. The [13 password integration tests](../../dezhban-server/src/test/java/com/khesam/authentication/application/OraclePasswordIT.java) commit synthetic records. They use a separate owner connection to inspect audit outcomes. Never give those privileges to the web process.

The lab uses real Spring Security 7.2.0 [ProviderManager](https://github.com/spring-projects/spring-security/blob/7.2.0/core/src/main/java/org/springframework/security/authentication/ProviderManager.java#L166), the Dezhban provider, Oracle transactions and the runtime grants. The [production chain](../../dezhban-server/src/main/java/com/khesam/server/config/SecurityConfiguration.java) still denies HTTP access. Phase 06 will own the browser, ingress throttling, session rotation and security context persistence.

## Follow the successful path

```mermaid
sequenceDiagram
    participant P as Spring ProviderManager
    participant D as PasswordAuthenticationProvider
    participant L as PasswordLogin
    participant H as PasswordHashes
    participant O as Oracle
    P->>D: Unauthenticated username and password
    D->>L: Login with trusted flow metadata
    L->>O: Read account and snapshot
    O-->>L: End read transaction
    L->>H: Verify submitted password
    opt Valid legacy credential
        L->>H: Compute native Argon2id
    end
    L->>O: Lock rows and recheck evidence
    L->>O: Apply verifier, guard and audit changes
    O-->>L: Commit
    L-->>D: Verified mobile principal
    D-->>P: Authenticated token with password factor
```

1. Debug [the first test](../../dezhban-server/src/test/java/com/khesam/authentication/application/OraclePasswordIT.java#L134) and step into [the provider](../../dezhban-authentication/src/main/java/com/khesam/authentication/security/PasswordAuthenticationProvider.java). The input is an unauthenticated UsernamePasswordAuthenticationToken. The application receives a [LoginContext](../../dezhban-authentication/src/main/java/com/khesam/authentication/api/LoginContext.java) only from server-side code. Ordinary request details cannot establish OAuth client identity.
2. [PasswordLogin.authenticate](../../dezhban-authentication/src/main/java/com/khesam/authentication/application/PasswordLogin.java#L63) suspends an outer transaction. Initial lookups return immutable account and registration views. The credential snapshot remains private and redacts its string representation. Avoid evaluating password or verifier fields in production diagnostics.
3. [PasswordHashes](../../dezhban-authentication/src/main/java/com/khesam/authentication/security/encoding/PasswordHashes.java) validates the stored identifier, cost and lengths before running the selected encoder. Unknown accounts and blocked submissions receive bounded dummy work. This reduces obvious timing differences. Mixed PBKDF2 and Argon2 costs can still differ. Test actual latency distributions and enforce ingress limits.
4. [The final decision](../../dezhban-authentication/src/main/java/com/khesam/authentication/application/PasswordLogin.java#L143) locks the account through [identity's API](../../dezhban-identity/src/main/java/com/khesam/identity/api/Accounts.java), then guard, registration and credential. [PasswordStore](../../dezhban-authentication/src/main/java/com/khesam/authentication/data/repository/PasswordStore.java) uses managed entities inside that transaction. Check the versions, owner and status before permitting any change. The account lock also serializes the decision with suspension. It costs one short per-account critical section.
5. The [principal](../../dezhban-authentication/src/main/java/com/khesam/authentication/api/PasswordPrincipal.java) carries a stable subject, internal IDs, evidence time and correlation, without the username, password or hash. The password factor conveys method evidence. It grants no OAuth scope or administrator role. The provider clears input credentials in a finally block. The returned token is not automatically placed in the holder or session. Revisit [the Phase 03 context lesson](../security/03-security-context.md) before adding browser login.

### Why a dedicated provider?

[DaoAuthenticationProvider](https://github.com/spring-projects/spring-security/blob/7.2.0/core/src/main/java/org/springframework/security/authentication/dao/DaoAuthenticationProvider.java#L136) demonstrates the standard upgrade hook. Here one decision must serialize the guard, credential version, account cutoff and audit row. A separate success listener would observe the decision too late to guarantee a single commit. Keep the Spring adapter thin and let the application service decide. The [Spring transaction propagation guide](https://github.com/spring-projects/spring-framework/blob/v7.1.0/framework-docs/modules/ROOT/pages/data-access/transaction/declarative/tx-propagation.adoc) explains how an outer transaction can change rollback behavior. Avoid calling the provider while holding locks in a suspended transaction.

## Exercises in failure and concurrency

For thread tests suspend only the current thread at a breakpoint. The other participant must finish for an interleaving to be observable.

| Experiment | What to inspect |
|---|---|
| [Outer rollback and switching clients](../../dezhban-server/src/test/java/com/khesam/authentication/application/OraclePasswordIT.java#L156) | Wrong password returns a domain outcome after Oracle commits. Spring raises its exception later. The fifth wrong password begins a 15-minute lock. Switching clients leaves that lock intact. |
| [Unknown username and forged details](../../dezhban-server/src/test/java/com/khesam/authentication/application/OraclePasswordIT.java#L175) | A valid flow can identify a client without identifying a user. An arbitrary map does not establish a client. The runtime cannot read or edit the audit row. |
| [Migration fixture](../../dezhban-server/src/test/java/com/khesam/authentication/application/OraclePasswordIT.java#L193) | A bad guess leaves the legacy verifier untouched. The first success changes only the encoding, modification time and version. The next success uses the native reader. |
| [Simultaneous upgrades](../../dezhban-server/src/test/java/com/khesam/authentication/application/OraclePasswordIT.java#L212) | The loser sees a new child version and verifies once against the winning value after releasing locks. Each submission has one outcome. |
| [Two failures at four](../../dezhban-server/src/test/java/com/khesam/authentication/application/OraclePasswordIT.java#L222) | Two comparisons may run concurrently. The second decision sees the first commit, records BLOCKED and leaves the count at five. |
| [Revocation during verification](../../dezhban-server/src/test/java/com/khesam/authentication/application/OraclePasswordIT.java#L233) | A stale match cannot restore a revoked row. The account cutoff changed. |
| [A real password change](../../dezhban-server/src/test/java/com/khesam/authentication/application/OraclePasswordIT.java#L245) | The old registration stays revoked and its verifier is deleted. A new registration replaces it. |
| [Missing data](../../dezhban-server/src/test/java/com/khesam/authentication/application/OraclePasswordIT.java#L257) and [suspension](../../dezhban-server/src/test/java/com/khesam/authentication/application/OraclePasswordIT.java#L273) | Corrupt state fails closed. A missing guard cannot silently reset a lock. |
| [Oracle constraints](../../dezhban-server/src/test/java/com/khesam/authentication/application/OraclePasswordIT.java#L285) | Direct SQL cannot attach a password to another method or duplicate the shared primary key. |
| [Audit outage](../../dezhban-server/src/test/java/com/khesam/authentication/application/OraclePasswordIT.java#L297) and [single insert failure](../../dezhban-server/src/test/java/com/khesam/authentication/application/OraclePasswordIT.java#L316) | The decision rolls back. A fresh transaction records SYSTEM_ERROR. A second failure emits a reconciliation marker and authentication remains unavailable. The simulated errors intentionally appear in test logs. |

## Persistence and operations

The [management API](../../dezhban-authentication/src/main/java/com/khesam/authentication/api/Passwords.java) is for trusted application calls after authorization. [PasswordService](../../dezhban-authentication/src/main/java/com/khesam/authentication/application/PasswordService.java) hashes before starting its write template. The [registry](../../dezhban-authentication/src/main/java/com/khesam/authentication/application/AuthenticatorService.java#L96) owns terminal revocation and verifier removal. [PASSWORD_SET_AT](../../dezhban-authentication/src/main/java/com/khesam/authentication/data/entity/PasswordCredentialEntity.java) survives silent upgrades. [FailureWindow](../../dezhban-authentication/src/main/java/com/khesam/authentication/domain/FailureWindow.java) isolates the time rules from [guard persistence](../../dezhban-authentication/src/main/java/com/khesam/authentication/data/entity/LoginGuardEntity.java). The [append-only entity](../../dezhban-authentication/src/main/java/com/khesam/authentication/data/entity/LoginAttemptEntity.java) has no query API for the runtime.

The [Liquibase master](../../dezhban-server/src/main/resources/db/changelog/db.changelog-master.xml) includes [13 Oracle changesets](../../dezhban-authentication/src/main/resources/db/changelog/authentication/005-passwords/changelog.xml) after the registry. Review the [forward scripts](../../dezhban-authentication/src/main/resources/db/changelog/authentication/005-passwords/sql) in order. The added parent key comes first. The credential, guard and audit tables and constraints follow. Three indexes support user history, registration references and retention. The final grants preserve column restrictions and [INSERT-only audit access](../../dezhban-authentication/src/main/resources/db/changelog/authentication/005-passwords/sql/13-grant-login-attempt.sql). Rehearse [rollback](../../dezhban-authentication/src/main/resources/db/changelog/authentication/005-passwords/rollback) only on an empty disposable installation. A populated deployment needs a forward recovery plan.

### Deployment checklist

- Validate migrations and locking on the actual Oracle 19c patch level. Reconcile Phase 04 fixtures without granting access to orphan registrations. The enabled password provider does not perform an offline import. See [Phase 05A prerequisites](05-keycloak.md).
- Benchmark the starting Argon2id profile of 19,456 KiB, two iterations and one lane, using 16-byte salts and 32-byte results. Bouncy Castle 1.87 backs Spring's encoder. Four concurrent encoding or verification operations per application instance are allowed. Excess requests fail closed without consuming password attempts. Include double work on the first migrated login. If tuning changes the stored profile, introduce a new encoder ID and retain the previous reader.
- Input validation rejects empty values, embedded NUL, malformed surrogate sequences and inputs longer than 1,024 UTF-16 code units. No password trimming or case conversion occurs. Assess compatibility before migration. This bound does not replace the strength and breach checks required at the future enrollment boundary.
- Provide a private, writable durable directory on storage independent of Oracle. Set `DEZHBAN_AUDIT_EMERGENCY_DIRECTORY` or the Spring property `dezhban.audit.emergency-directory`. The default is `.dezhban-audit` under the JVM user's home. Provision it before use. [AuditFallback](../../dezhban-authentication/src/main/java/com/khesam/authentication/application/AuditFallback.java) writes a new synchronous marker per uncertain attempt. Alert on LOGIN_AUDIT_UNCONFIRMED and LOGIN_AUDIT_SPOOL_FAILED. Reconcile the marker against Oracle by attempt ID with a restricted reader. Never replay a login or counter update. Losing both sinks can leave a history gap.
- Arrange a separate restricted audit reader, alerting and time-bounded purges under the approved retention policy. The suggested 90 days requires operational approval. Runtime credentials cannot purge evidence. Client IDs remain null until trusted authorization context exists. [Phase 11](05-login-protection.md) must resolve the registered client before browser login.
