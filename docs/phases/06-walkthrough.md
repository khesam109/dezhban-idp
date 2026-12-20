# Phase 06 · Follow a mobile password from the browser to Oracle

[Spring Security lesson and sequence diagram](../security/06-browser-sessions.md) · [Oracle design](06-browser-sessions.md) · [Memory experiment and deployment gate](06-session-capacity.md)

Start with an existing, active mobile account and an active password registration. This phase supports one local destination, `/account`. It deliberately has no signup, password reset, Sokan sign-in, OAuth endpoint or token issuance. The next enrollment phase will consume verified Mofatesh evidence. A submitted username, national ID or correlation ID cannot create an account here.

## 1. Reproduce the flow

The fastest way to see a complete login is [OracleBrowserIT](../../dezhban-server/src/test/java/com/khesam/server/security/browser/OracleBrowserIT.java). It creates a temporary signing certificate for loopback HTTPS, trusts it only in a test client, provisions a synthetic account through the feature APIs and inspects history through the test owner. Its fault injector and fixture password exist only in test sources.

Run from the project root with JDK 25 and Maven 3.9.x. The first command uses test doubles and H2. The second needs **a disposable Oracle PDB**, the [test credentials and grants](../../README.md#connect-to-oracle-19c) and a JDK with keytool. It commits synthetic data.

```sh
mvn -pl dezhban-server -am -Dtest=BrowserFlowTest,SecurityBaselineTest,SecurityLabTest \
  -Dsurefire.failIfNoSpecifiedTests=false test
mvn -pl dezhban-server -am -Poracle-it -Dit.test=OracleBrowserIT verify
```

For a manual exercise, [migrate first](../../README.md#1-migrate). Supply the runtime DB connection, a private writable `DEZHBAN_AUDIT_EMERGENCY_DIRECTORY` and a trusted development PKCS12 keystore whose certificate matches the hostname. Bind `SERVER_SSL_KEY_STORE_PASSWORD` through your secret manager. Exclude the migration password from this process.

```sh
export SERVER_SSL_ENABLED=true
export SERVER_SSL_KEY_STORE=file:/secure/dev/dezhban.p12
export SERVER_SSL_KEY_STORE_TYPE=PKCS12
export SERVER_ADDRESS=127.0.0.1
export SERVER_PORT=8443
java -jar dezhban-server/target/dezhban-server-0.1.0-SNAPSHOT.jar
```

For a certificate valid for localhost, open `https://localhost:8443/account`. Use a synthetic test account with a password you control. There is no default user. A plain HTTP startup is useful for testing rejection only. Keep certificate verification enabled.

1. Inspect the network panel with log preservation enabled. The first 303 leads to the login GET. The GET sets a session cookie. Observe the cookie flags without copying its value.
2. Open a second login tab. Each page has its own hidden flow. Spring masks the CSRF token for each rendering. Different form values can still represent the same server-side token.
3. Submit a wrong password once, then the correct one in the first tab. Expect 401 with a generic retry form, then 303 and a new cookie. Reloading the account page requires no password and creates no new login attempt.
4. A stale form in the second tab cannot replace the identity. Reload it to see the current login. POST the sign-out form and revisit the account page. A fresh login is required. Repeat with a restart in place of sign-out to observe local session loss.

Do not export browser traces, request bodies, cookies or heap dumps containing real credentials.

## 2. Debug the filter chain

[BrowserSecurityConfiguration](../../dezhban-server/src/main/java/com/khesam/server/config/BrowserSecurityConfiguration.java) builds a chain for three paths with `IF_REQUIRED`. [SecurityConfiguration](../../dezhban-server/src/main/java/com/khesam/server/config/SecurityConfiguration.java) denies everything else. Only that stateless, actionless fallback omits CSRF and logout. This prevents unknown POSTs from using CSRF generation to allocate sessions. Any future state-changing browser endpoint needs the protected chain. An unscoped permit rule on the fallback would violate this assumption.

| Breakpoint | What to inspect |
|---|---|
| [BrowserEntryFilter.eligible](../../dezhban-server/src/main/java/com/khesam/server/security/browser/BrowserEntryFilter.java) | The holder initially has a deferred context. Resolve it at admission so a delayed request cannot acquire another tab's login later. Check the incoming ID against the current session and require a matching published attempt for protected use. An anonymous account GET uses a fixed redirect and NullRequestCache. |
| [LoginController.login](../../dezhban-server/src/main/java/com/khesam/server/web/LoginController.java) and [templates](../../dezhban-server/src/main/resources/browser) | A permitted HTTPS login GET creates anonymous state. Rendering reads the deferred CSRF token. The account page contains a POST sign-out form and no identity fields. |
| [LoginAdmissionFilter](../../dezhban-server/src/main/java/com/khesam/server/security/browser/LoginAdmissionFilter.java) and [LoginFlowStore.claim](../../dezhban-server/src/main/java/com/khesam/server/security/browser/LoginFlowStore.java) | Spring has already checked CSRF. Require a single value for each mandatory field. Only one claim can win per session. The monitor protects short state changes, so hash work and Oracle I/O run outside it. Each claim carries server-generated metadata. |
| [UsernamePasswordAuthenticationFilter](https://github.com/spring-projects/spring-security/blob/7.2.0/web/src/main/java/org/springframework/security/web/authentication/UsernamePasswordAuthenticationFilter.java) and [provider](../../dezhban-authentication/src/main/java/com/khesam/authentication/security/PasswordAuthenticationProvider.java) | The details source supplies the flow correlation and pseudonymous source tag. A submitted client_id is ignored. [PasswordLogin](../../dezhban-authentication/src/main/java/com/khesam/authentication/application/PasswordLogin.java) commits the attempt, lockout changes and any silent upgrade. A successful result carries one password factor. |
| [BrowserLoginCompletion.rotate](../../dezhban-server/src/main/java/com/khesam/server/security/browser/BrowserLoginCompletion.java) | Check the claimed session, original ID, deadline and proof correlation. Invoke Spring's fixation strategy, verify rotation, renew CSRF and switch the idle interval. |
| [BrowserSecurityContextRepository.saveContext](../../dezhban-server/src/main/java/com/khesam/server/security/browser/BrowserSecurityContextRepository.java) | Save a fresh principal and factor graph with null credentials and details. The repository cannot create a replacement session. Read back the exact object from the original session before continuing. |
| [BrowserLoginCompletion.complete](../../dezhban-server/src/main/java/com/khesam/server/security/browser/BrowserLoginCompletion.java) | Recheck evidence and the claim. Commit the session result, publish the winning attempt, clear all pending forms and send 303. The holder is cleared at request exit. |
| [SessionEvidenceGuard.accepts](../../dezhban-server/src/main/java/com/khesam/server/security/browser/SessionEvidenceGuard.java) | On the next protected request check the original proof time, subject, mobile type, active account, cutoff and registration. A later guessing lockout alone does not revoke a prior login. Logout can invalidate a local session during an Oracle outage. |

**Why wire the password filter explicitly?** Spring's [processing filter](https://github.com/spring-projects/spring-security/blob/7.2.0/web/src/main/java/org/springframework/security/web/authentication/AbstractAuthenticationProcessingFilter.java) invokes the session strategy before saving the context and invokes the success handler afterwards. A success handler alone cannot clean up a failed rotation or save. The admission filter surrounds all three stages. A bare filter also needs an explicit session strategy and a repository shared with the chain. Register these filters inside the security chain only, avoiding a second servlet registration.

**Why a publication check?** The context becomes visible in Tomcat memory before Oracle returns from commit. A request arriving in that interval gets 409. Checking only `isAuthenticated()` would expose an unconfirmed login. This check is local to the browser chain. Any future authorization chain that restores this session must share the publication and evidence checks before it can trust the principal.

## 3. Read the durable evidence

The [master XML](../../dezhban-server/src/main/resources/db/changelog/db.changelog-master.xml) includes [006 after 005a](../../dezhban-authentication/src/main/resources/db/changelog/authentication/006-browser/changelog.xml). The changesets create the [table](../../dezhban-authentication/src/main/resources/db/changelog/authentication/006-browser/sql/01-result.sql), [key and state constraints](../../dezhban-authentication/src/main/resources/db/changelog/authentication/006-browser/sql/02-constraints.sql), [time index](../../dezhban-authentication/src/main/resources/db/changelog/authentication/006-browser/sql/03-time-index.sql) and [INSERT grant](../../dezhban-authentication/src/main/resources/db/changelog/authentication/006-browser/sql/04-runtime.sql). No live session, CSRF token or serialized authentication is written to Oracle.

Use the [history query](../../dezhban-server/src/test/resources/oracle/browser/history.sql) with a synthetic user ID under a restricted audit reader in a test environment. The browser process has no SELECT, UPDATE or DELETE permission on the child table.

| Scenario | Password history | Session evidence |
|---|---|---|
| Invalid CSRF or foreign flow | No attempt | No child |
| Wrong password then successful retry | Two attempts sharing one correlation | Only the second has SAVED |
| Session lost during proof | Success can already be durable | FAILED if recording succeeds |
| Audit commit outcome unknown | Previous password decision stands | Invalidate session and reconcile independently |
| Restart after successful sign-in | Unchanged | SAVED remains historical evidence |

[SessionResultService](../../dezhban-authentication/src/main/java/com/khesam/authentication/application/SessionResultService.java) uses an independent transaction and [persist](../../dezhban-authentication/src/main/java/com/khesam/authentication/data/repository/SessionResultStore.java) for the assigned attempt ID. Merge could require a forbidden read. The FK enforces parent existence. Only the trusted successful provider path may call this API. The FK alone cannot prove the parent was successful.

On uncertainty, [AuditFallback](../../dezhban-authentication/src/main/java/com/khesam/authentication/application/AuditFallback.java) emits `SESSION_AUDIT_UNCONFIRMED` and attempts a synchronous `<attempt>.session.log` marker. Route the log to restricted monitoring. Alert on spool failure too. Reconcile by attempt ID with audit-reader privileges. Never retry the password decision, infer a conflicting child or restore access from an audit row. A network interruption after commit can leave SAVED without a usable browser.

**Rollback.** Drain writers first. Prefer rolling back the application while keeping the additive audit schema intact. [Rollback SQL](../../dezhban-authentication/src/main/resources/db/changelog/authentication/006-browser/rollback) runs in reverse dependency order. The first guard raises ORA-20061 when history exists. Preserve evidence under the retention policy and respect holds. Oracle DDL commits independently, so verify the schema and Liquibase ledger before resuming any interrupted migration.

## 4. Tune the deployment

[BrowserPolicy](../../dezhban-server/src/main/java/com/khesam/server/security/browser/BrowserPolicy.java) binds the `dezhban.browser` prefix. [Boot configuration](../../dezhban-server/src/main/resources/application.properties) sets the initial session timeout, cookie flags and persistence. Values below are initial policy choices for this reference implementation.

| Property | Default | Enforcement |
|---|---:|---|
| `max-sessions` | 10,000 | Tomcat manager ceiling, configurable with `DEZHBAN_MAX_SESSIONS`. Includes anonymous sessions. Reserve space for concurrent creations and cleanup lag. |
| `max-flows` / `flow-lifetime` | 5 / 5m | Per browser. Failed credentials keep the original expiry. Expired forms are ineligible immediately and removed on new form creation. |
| `server.servlet.session.timeout` (Boot) | 10m | Anonymous idle timeout. Tomcat can reclaim expired sessions later. |
| `idle` / `absolute` | 15m / 8h | Tomcat inactivity after rotation and an independent proof-age limit checked by Dezhban on access. |
| `forms-per-minute` / `submissions-per-minute` | 120 / 60 | Per observed peer, separate fixed minute counters for login GET and POST. |
| `identifier-per-minute` | 15 | Per normalized username before expensive verification. Independent of durable account lockout. |

[BrowserThrottle](../../dezhban-server/src/main/java/com/khesam/server/security/browser/BrowserThrottle.java) uses HMAC tags with an ephemeral daily key. The in-memory map admits at most 50,000 distinct buckets across all three categories per minute. A process restart resets the counters and key. Fixed windows permit bursts across the boundary. Treat these limits as supplementary. Shared mobile NAT can group many legitimate users. Measure and tune with realistic network topology, apply upstream rate and connection limits, and track 429 and 503 separately.

Direct TLS is the reference deployment. The server ignores forwarding headers and uses the connection peer. A terminating reverse proxy with HTTP upstream will fail secure-request checks. A proxy with HTTPS upstream can still collapse every user into a single peer. Before deploying behind one, design and verify trusted peer restoration, network restrictions, header stripping and TLS handling together. Never trust arbitrary client-provided IP headers.

| Response | How to interpret it |
|---|---|
| 303 | Local redirect after sign-in or logout, or to obtain a login page. |
| 400 / 413 | Malformed form, duplicate required login fields, query on POST, unsupported media type or missing/excessive body length. Require URL-encoded forms with Content-Length up to 16 KiB. Enforce size limits at ingress too. |
| 401 | Generic credential rejection. Retry within the same flow until expiry. |
| 403 | Includes missing CSRF, missing session on POST, insecure transport or a denied route. |
| 409 | Stale, foreign or busy flow, pending publication or attempted account switch. Reload after any active submission finishes. |
| 429 | Form or rate budget exhausted. Wait for expiry. |
| 503 | Session capacity or infrastructure failure. A full manager supplies Retry-After. Investigate operational alerts before repeating a login. |

## 5. Match the evidence to the risk

- [SecurityBaselineTest](../../dezhban-server/src/test/java/com/khesam/SecurityBaselineTest.java) exercises chain selection, cleartext rejection, CSRF, malformed forms and rejected requests without sessions. [SecurityLabTest](../../dezhban-server/src/test/java/com/khesam/server/config/SecurityLabTest.java) prints the actual filter order.
- [BrowserFlowTest](../../dezhban-server/src/test/java/com/khesam/server/security/browser/BrowserFlowTest.java) controls the clock, races two submissions and simulates lost bindings, rotation failure, missing saves, stale account evidence and a session disappearing after audit. Check that pending state cannot be used and no second result is guessed.
- [OracleBrowserIT](../../dezhban-server/src/test/java/com/khesam/server/security/browser/OracleBrowserIT.java) uses embedded HTTPS, separate cookie jars and Oracle. It checks retry correlation, cross-browser rejection, cookie rotation, stale CSRF, logout, restart, audit grants, a forced rollback after a legacy upgrade and capacity recovery.
- [SessionCapacityLab](../../dezhban-server/src/test/java/com/khesam/server/security/browser/SessionCapacityLab.java) is an opt-in heap experiment. The [results](06-session-capacity.md#synthetic-heap-sample) support keeping the initial design small. A JWT sent to a future resource server need not reach this browser chain. Browser sessions and API concurrency must be measured separately.

**Reference verification.** The full `mvn -Poracle-it,oracle-import-it clean verify` rehearsal used JDK 25.0.5, Maven 3.9.16 and a disposable Oracle Free 23.26.4 database. It passed 114 tests across the modules, including the offline importer, with no skips. The opt-in capacity experiment ran separately. Running the rollback guard against populated history raised ORA-20061 as expected.

Before release, repeat on the actual Oracle 19c patch level and TLS topology. Rehearse full idle timeouts, session churn and login bursts, Oracle unavailability and crash recovery with monitoring enabled. Check memory, pause time, p95/p99 latency, database waits and loss of sessions during replacement. A single instance loses active sessions on restart and cannot fail over seamlessly. Revisit shared storage when availability requirements change or measured session retention exceeds the agreed budget.
