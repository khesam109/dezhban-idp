# Phase 18B · Service health and observability

**Proposal for review** · Based on [Phase 18A](18a-walkthrough.md) at `e10e937`. This branch contains design documentation only.

## 1. Database decision

**Keep the single DEZHBAN schema unchanged.** Use one bounded, read-only sample on the existing runtime connection pool. Store only its most recent outcome and completion time in memory. An external monitoring system retains metric history. The existing Oracle audit records and restricted emergency files remain the evidence for individual incidents.

| Question | Proposed answer |
|---|---|
| Can the running issuer borrow a connection and reach the primary? | Use the same Hikari pool and Oracle service as requests. Read one row from DUAL with the database role and session user. Require PRIMARY and DEZHBAN_APP. |
| Can it still resolve the access-token table? | Include a zero-row reference to DEZHBAN.OAUTH_ACCESS_TOKEN in that same statement to check SELECT access without reading customer rows. Use the [existing grant](../../dezhban-grants/src/main/resources/db/changelog/grants/012-authorization-code/sql/05-runtime.sql). |
| Does that prove every operation can commit? | No. A read cannot prove DML privileges, free tablespace, the intended PDB or future commits. Validate service identity in deployment and monitor real operation failures. |
| Where does the SQL live? | After approval, a separate Oracle resource in `dezhban-server/src/main/resources/operations/`. This is a deployment dependency check. It returns no grant or token data. |
| What changes in production? | No DDL, Liquibase changeset, sequence, index, partition, new account, runtime privilege or Hibernate mapping. No probe writes or scheduled scans of audit tables. |

Do not reuse the [18A signing-key query](../../dezhban-grants/src/main/resources/grants/lifecycle/signing-key-usage.sql) on a timer. It groups outstanding JWTs for a deployment decision. Readiness should cost the same whether the service holds ten or three million accounts. Writing a heartbeat row would create avoidable commit traffic and still leave operators blind during an Oracle outage.

**Sampling policy for the first rehearsal.** Start one check immediately and schedule the next five seconds after completion. Use a single dedicated worker, a two-second JDBC statement timeout on its own statement and a 15-second maximum sample age measured with monotonic time. The first successful sample admits traffic when Spring is ready. A failed result or stale sample removes readiness. Require two consecutive successes to recover after failure. Never start overlapping samples or run SQL on a health request. A stalled borrow, network call or scheduler can make a sample stale even if JDBC never returns. Discard a late success whose check exceeded the freshness budget. Monitor pool waits separately. Do not silently shorten the shared pool's timeouts. Confirm all timings on the remote Oracle 19c service.

## 2. What the operator should see

Suppose Oracle stops responding while the JVM and Tomcat remain responsive. Restarting Dezhban loses every local browser session and cannot repair Oracle. Meanwhile the banking API cannot establish token activity. Mark the issuer unready, keep it alive and require the API to fail closed. Existing traffic may still arrive until the router reacts, so authorization checks continue to enforce their own failure handling.

| Condition | Liveness | Readiness | Operator action |
|---|---|---|---|
| Browser process still starting or 18A rejected startup | Listener may be absent | No traffic | Use a startup grace period. Inspect release evidence. |
| Spring live, still waiting for the first Oracle success | 200 | 503 | Wait for initialization. |
| Spring ready and Oracle sample healthy | 200 | 200 | Admit requests. |
| Oracle unavailable, wrong role, exhausted pool or sample stale | 200 | 503 | Check the primary service and pool. Avoid restart loops. |
| Certificate validator, Mofatesh hand-off or one optional login method fails | 200 | 200 if core checks pass | Alert on affected operations. Preserve their existing denials and outage behavior. |
| Emergency audit marker cannot be written | 200 | Based on core checks | Page immediately. Investigate both persistence paths. Never publish an unaudited login. |
| Drain or shutdown has begun | 200 while still live | 503 or disconnected | Stop routing and wait for in-flight work. |
| Spring declares liveness broken | 503 if reachable | 503 | Investigate and restart under the deployment policy. |

Spring Boot cautions against including shared dependencies in readiness. Here, normal issuance and online introspection require the primary. With one instance, loss of readiness can leave the router with **zero available targets**. Return a service-unavailable response and never fall back to offline token acceptance. A failed management TLS handshake, monitoring outage or missing scrape alone must not trigger an automatic JVM restart. Revisit this policy before adding replicas.

## 3. Private management boundary

I recommend **Spring Boot Actuator on a separate loopback HTTPS port**, consumed by a local monitoring agent. The proposal assumes an agent in the same network namespace and an independently provisioned monitoring certificate. Confirm those deployment details before activation. A host-level agent outside a container cannot reach the container's loopback directly.

| Option | Assessment |
|---|---|
| Public issuer port with IP rules | Fewer listeners, but mixes operational routes with OAuth, browser redirects and proxy rules. |
| Dedicated loopback listener with a monitoring client certificate | Recommended. Restricts the exposed surface even when another local process can reach the port. Requires agent credentials and certificate rotation. |
| Custom health controller and metrics format | Avoids Actuator dependencies but duplicates health-group, availability and registry behavior. |

Add Boot's Actuator starter and the BOM-managed Micrometer Prometheus registry to the server only after approval. Keep management routes, the sampler and export off by default. Opt in with an `operations` profile for the servlet issuer with `authorization-code` and `token-lifecycle`. Reject migration, provisioning, authorization lab, shared port, non-loopback binding and missing TLS requirements. Keep [signing-guard](18a-walkthrough.md) independent. An enabled operations profile cannot override its decisions.

Require mutual TLS for the monitoring connection only, with a dedicated trust store restricted to the agent identity or its single-purpose issuing CA. Do not reuse the hardware-login CA, OAuth signing key, browser credentials, administration token or introspection caller secret. The Dezhban–Mofatesh trust arrangement is unchanged.

| Exact management request | Success | Failure |
|---|---|---|
| `GET /actuator/health/liveness` | 200 with status only | 503 or unreachable |
| `GET /actuator/health/readiness` | 200 with status only | 503 or unreachable |
| `GET /actuator/prometheus` | 200 with approved metrics only | Scrape alert, no authentication side effects |

Protect the management listener with a dedicated stateless Spring Security chain. Check the actual local connector and exact method and path. A request header cannot establish the port or identity. Allow no query parameters, bearer credentials or browser cookies on management requests. Deny every other path, including the health root, component paths, discovery, metrics browser, environment, mappings, loggers, heap dumps and shutdown. Disable additional main-port probe paths and JMX exposure. Return no component details, exceptions, cookies, redirects or cacheable probe responses. Keep browser CSRF protection intact. Retain the [deny-all fallback](../../dezhban-server/src/main/java/com/khesam/server/config/SecurityConfiguration.java) on the issuer. Verify this with real HTTPS requests to both ports. Having a custom security chain means we must explicitly verify Actuator access.

A second connector can remain responsive when the issuer connector is saturated. Add a low-rate external check of the public TLS handshake and an existing deliberately denied path with a known response. It should send no credentials, create no login session and stay separate from JVM liveness.

## 4. Metrics, alerts and privacy

Use a registry allowlist with a finite set of meter names and permitted tag values. Reject unexpected tags before registration. Disable generic request, datasource URL, tracing, exemplars and automatic environment metadata that have not passed review. Start with the following signals.

| Signal | Measurement and limits |
|---|---|
| JVM, Tomcat and Hikari | Heap use, GC pause duration, active sessions versus [configured ceiling](../../dezhban-server/src/main/java/com/khesam/server/config/BrowserSecurityConfiguration.java), active and waiting connections, sample age and readiness. Exclude individual sessions, SQL and pool URLs. |
| OAuth traffic | Request count and duration for fixed operations authorize, token, introspect and revoke. Fixed outcomes success, rejected, throttled and unavailable. Count each request once. Use fixed histogram buckets for cross-instance aggregation. |
| Introspection | Count final active and inactive decisions after the last caller eligibility check in [IntrospectionProvider](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/IntrospectionProvider.java). Count caller rejection, throttling and outages separately at [admission](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/LifecycleAdmissionFilter.java). |
| Browser authentication | Count established sessions only after [audit and publication](../../dezhban-server/src/main/java/com/khesam/server/security/browser/BrowserLoginCompletion.java). Track aggregate denials and unavailable operations separately. Never label an unknown user, password mismatch or locked account individually. |
| Audit and expiry | Count unconfirmed login and session audit writes, failed emergency marker writes and remaining lifetime of the active signing certificate. No attempt, path, serial number, fingerprint or key ID labels. |

**HTTP 200 does not establish token activity.** An authenticated API can receive 200 with `active=false` for an expired or revoked JWT. A database outage must remain an availability failure. Never count an inactive token as proof of infrastructure failure or turn an introspection outage into a definitive token denial.

**Initial paging rules for rehearsal.** Page immediately on an unconfirmed audit write or failed emergency marker. Alert on readiness down for 30 seconds or three missed scrapes. Warn on sustained session use above 80% of the actual ceiling, pool waiters for one minute, and signing certificate expiry within 30 days. Escalate expiry at seven days. Measure p95 and p99 latency and unavailability by operation before setting traffic-based targets in 18C. Track inactive responses as a trend. Keep alerts independent of account identifiers. The agent and alert destination are deployment responsibilities.

**Privacy rule.** No usernames, national IDs, mobile numbers, subjects, client IDs, tokens, cookies, credentials, headers, query strings, raw paths, IPs, exception messages or audit identifiers in metric labels or exported diagnostics. Keep raw SQL and bind logging disabled. The current [AuditFallback](../../dezhban-authentication/src/main/java/com/khesam/authentication/application/AuditFallback.java) writes attempt and flow references to the emergency marker and also to the application log. [PasswordLogin](../../dezhban-authentication/src/main/java/com/khesam/authentication/application/PasswordLogin.java) also logs an attempt reference on failure. Restrict reconciliation identifiers to protected evidence. Use fixed event codes in general logs. Preserve attempt and flow references in the protected marker and a restricted audit log routed independently of the marker directory. Reconcile by attempt ID as in [Phase 06](06-walkthrough.md). If both writes fail, page from the restricted channel and use the same identifier to investigate the uncertain Oracle commit. Test restricted routing before removing identifiers from general logs. Metrics are best effort and cannot establish an audit commit.


## 5. Ownership and framework integration

Keep the existing Maven boundaries. Proposed names under `com.khesam` are subject to approval. Spring wiring stays in `server.config`. No feature module imports the server or Prometheus.

| Package and component | Responsibility and main dependencies |
|---|---|
| `server.config.OperationsConfiguration` | Boot wiring for the opt-in profile, configuration validation, health groups, local scheduler and meter filtering. Explicitly exclude the default database indicator from probes so it cannot make a second synchronous call. |
| `server.config.ManagementSecurityConfiguration` | Spring Security rules for the management listener. Verify how the child management context shares the parent security infrastructure. Reject application routes on that connector and management routes on the public one. |
| `server.operations.OracleReadiness` | Spring JDBC sampler with a single immutable in-memory result and bounded reason codes. Owns the SQL resource and freshness rules. |
| `server.operations.OracleReadinessHealthIndicator` | Boot adapter reading the last sample without I/O. Combine with Boot readiness and liveness state for admission. Do not write a global availability event on each sample. |
| `server.operations.SecurityMetrics` | Micrometer adapter recording only fixed outcomes and durations from security filters and completed decisions. Registration and export failures must leave request and transaction outcomes unchanged. |
| `authentication.api.AuditSignals` and existing `authentication.application.AuditFallback` | Minimal optional callback for fixed audit failure types. The server implements the callback. Keep marker creation and its failure handling in the authentication module. Pass no exception, attempt or flow data through the callback. |

Instrument [browser completion](../../dezhban-server/src/main/java/com/khesam/server/security/browser/BrowserLoginCompletion.java), [authorization admission](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/AuthorizationRequestPolicy.java), [token admission](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/TokenAdmissionFilter.java) and the lifecycle chain without moving their security decisions. Read the primary Tomcat manager's counters without allocating or enumerating sessions. A failed telemetry callback must never suppress the emergency file write, create a second audit result or unlock access.

**Version check.** The [project parent](../../pom.xml) selects Boot 4.2.0, whose BOM manages Micrometer 1.18.0. I checked the published artifacts and configuration metadata for [separate management contexts](https://repo.maven.apache.org/maven2/org/springframework/boot/spring-boot-actuator-autoconfigure/4.2.0/spring-boot-actuator-autoconfigure-4.2.0-sources.jar), [health groups and indicators](https://repo.maven.apache.org/maven2/org/springframework/boot/spring-boot-health/4.2.0/spring-boot-health-4.2.0-sources.jar), [the Prometheus scrape endpoint](https://repo.maven.apache.org/maven2/org/springframework/boot/spring-boot-micrometer-metrics/4.2.0/spring-boot-micrometer-metrics-4.2.0-sources.jar) and Micrometer's `MeterFilter.denyUnless`. Boot 4.2 places `HealthIndicator` in `org.springframework.boot.health.contributor`. The installed framework supports the proposed building blocks. The combined security behavior still requires integration tests.

## 6. Acceptance and rollout

1. **Baseline.** Extend [SecurityBaselineTest](../../dezhban-server/src/test/java/com/khesam/SecurityBaselineTest.java). Without opt-in, verify no management listener, probe mappings, sampling or exported metrics. With the profile active, exercise real HTTPS on both ports. Test a valid agent, missing and untrusted certificates, spoofed headers, alternate methods, encoded paths, extra query fields, browser cookies, OAuth bearer tokens and administrative routes. Require no session creation or login redirect.
2. **Failure and recovery.** Use a controlled clock and a blocked JDBC call. Exercise first success, timeout, stale evidence, recovery, draining, shared-pool exhaustion and wrong Oracle role. On an isolated PDB confirm that 1,000 repeated probes cause no extra SQL. Keep liveness independent. Use a separate public-connector check to expose false confidence from a healthy management port.
3. **Protocol behavior.** Follow the [resource server lab](14-walkthrough.md). Verify active and inactive responses, caller denial, throttling and Oracle outage produce distinct measurements. Keep the existing HTTP and OAuth contract. Confirm the [18A signing check](18a-walkthrough.md) still prevents startup and that [module boundaries](../../dezhban-server/src/test/java/com/khesam/ModuleBoundariesTest.java) hold.
4. **Audit and privacy.** Extend [OraclePasswordIT](../../dezhban-server/src/test/java/com/khesam/authentication/application/OraclePasswordIT.java) and [session audit coverage](06-walkthrough.md). Inject an uncertain commit, failed marker write and failed metric callback separately and together. Reconcile retained markers against Oracle. Verify that only authorized incident responders receive identifiers. Capture logs, probe responses and scrapes with synthetic secret canaries. Send randomized paths and IDs and assert that meter count stays bounded.
5. **Deployment.** Provision the agent and dedicated trust material before enabling the profile. Test monitoring credential renewal, restricted evidence shipping, scrape-loss detection and alert routing. Review proxy, agent and database diagnostics independently. Disable the profile and remove listener settings to roll back. Coordinate the restart using [18A](18a-walkthrough.md). No data rollback is required.

**Approval requested for 18B.** Approve the unchanged schema, cached Oracle readiness, three private routes, agent certificate requirement and bounded metrics. The agent location and monitoring PKI are proposed deployment assumptions. If the collector runs on another host, review that topology before widening network exposure. Capacity targets and retention decisions remain in [18C and 18D](18-operational-hardening.md#6-remaining-operational-roadmap).
