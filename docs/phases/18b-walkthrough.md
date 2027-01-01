# Phase 18B · Observe the issuer without exposing it

Start with the [approved design](18b-health-observability.md). The `operations` profile adds three read-only routes to a separate management listener. It requires the servlet issuer, `authorization-code` and `token-lifecycle`. The feature is off by default. There is no new Oracle account, schema object, grant or Liquibase migration.

## 1. Follow two requests through Spring Security

A banking API authenticates to the public issuer and posts an access token to `/oauth2/introspect`. A monitoring agent presents a TLS client certificate and reads `/actuator/health/readiness` on loopback. Giving these callers each other's credentials would grant no additional access.

1. [OperationsConfiguration](../../dezhban-server/src/main/java/com/khesam/server/config/OperationsConfiguration.java) validates the operating mode, listener, TLS, probe groups and protected audit directories before normal bean startup. [Signing guard](18a-walkthrough.md) remains independent. When selected, a missing verification key still prevents startup.
2. With a distinct management port Boot creates a child application context and a second Tomcat connector. The child delegates security to the parent. [ManagementSecurityConfiguration](../../dezhban-server/src/main/java/com/khesam/server/config/ManagementSecurityConfiguration.java) selects the **entire local port** before browser or OAuth matchers. A client cannot change `getLocalPort()` by sending a different Host or forwarded header. Keep the public [deny-all chain](../../dezhban-server/src/main/java/com/khesam/server/config/SecurityConfiguration.java) last.
3. Tomcat requires a trusted monitoring certificate during the handshake. The management matcher also checks the container's certificate attribute, HTTPS, dispatcher, verb and literal request URI. Its `permitAll` applies only to those authenticated transport requests. There is no username, client secret, OAuth scope, session, saved request or login redirect. Any other request on this connector is denied. CSRF is disabled only on this stateless chain. The [browser chain](../../dezhban-server/src/main/java/com/khesam/server/config/BrowserSecurityConfiguration.java) retains its own CSRF protections.
4. Actuator's health groups read Spring availability state and the [cached indicator](../../dezhban-server/src/main/java/com/khesam/server/operations/OracleReadinessHealthIndicator.java). Refreshing a probe never starts a database operation. The scrape endpoint exports only [approved meters](../../dezhban-server/src/main/java/com/khesam/server/operations/SecurityMetrics.java).

| Management request | Healthy response | Meaning of failure |
|---|---|---|
| `GET /actuator/health/liveness` | 200, status only | Spring has declared the process broken, or the agent cannot reach the listener. Investigate before restarting. |
| `GET /actuator/health/readiness` | 200, status only | 503 during drain, an unhealthy or stale Oracle sample, or broken liveness. Stop routing. |
| `GET /actuator/prometheus` | 200, metrics exposition | Investigate collection and agent trust independently from API authentication. |

Missing or untrusted certificates fail TLS, before an HTTP status exists. Omit cookies, Authorization and query strings even with a valid certificate. Discovery, health details, dumps, environment and shutdown are outside the allowlist. On the public issuer the three paths receive 403. Test public TLS and a deliberately denied path separately. A healthy management connector cannot prove that the issuer's request threads are available.

For framework context, see Boot 4.2.0's published sources for [management contexts](https://repo.maven.apache.org/maven2/org/springframework/boot/spring-boot-actuator-autoconfigure/4.2.0/spring-boot-actuator-autoconfigure-4.2.0-sources.jar), [availability probes](https://repo.maven.apache.org/maven2/org/springframework/boot/spring-boot-health/4.2.0/spring-boot-health-4.2.0-sources.jar) and [Prometheus export](https://repo.maven.apache.org/maven2/org/springframework/boot/spring-boot-micrometer-metrics/4.2.0/spring-boot-micrometer-metrics-4.2.0-sources.jar). Review [Spring Security chain selection](../security/02-chain-selection.md) alongside the two real listeners.

## 2. Simulate an Oracle outage

[OracleReadiness](../../dezhban-server/src/main/java/com/khesam/server/operations/OracleReadiness.java) owns one daemon worker and a volatile immutable snapshot. The first check starts immediately. The next starts five seconds **after completion**. The worker borrows from the runtime pool and runs [this single read](../../dezhban-server/src/main/resources/operations/readiness.sql). The empty UNION branch checks table resolution and SELECT access. It returns no token data. The expected session is DEZHBAN_APP on PRIMARY. This check cannot prove the identity of the PDB, free space, write privileges or successful future commits.

| Timeline | Result |
|---|---|
| No completed sample | Unready |
| First timely success | Ready when Boot also accepts traffic |
| Failed sample | Unready immediately on publication |
| Worker stalled or sample at least 15 seconds old | Unready even if the driver has not returned |
| Result arriving after a 15-second call | Discarded as a success |
| First fresh success after failure or a stale gap | Still unready |
| Second consecutive fresh success | Ready if Spring also accepts traffic |

The two-second JDBC statement timeout belongs to the sampler's template. It does not bound borrowing a connection or a broken socket. Configure pool, network and driver timeouts separately. The freshness check uses elapsed time, independent of UTC corrections. The current deployment deliberately has one instance. An outage may leave the router with zero ready targets. Return 503 and keep the API closed. Avoid restarts on a shared dependency failure. Restarting destroys Tomcat sessions and cannot restore Oracle.

## 3. Read the metrics correctly

[SecurityRequestMetricsFilter](../../dezhban-server/src/main/java/com/khesam/server/operations/SecurityRequestMetricsFilter.java) wraps the public chain once. A finite map translates exact paths to operations. Raw paths never become labels. [SecurityMetrics](../../dezhban-server/src/main/java/com/khesam/server/operations/SecurityMetrics.java) allocates timers up front and filters meter registrations. A registry error cannot rewrite an authentication response.

| Prometheus series | Interpretation |
|---|---|
| `dezhban_requests_seconds_count`, `_sum`, `_bucket` | Five operations and four outcomes. Histograms use seconds. Success on an OAuth route describes the HTTP exchange. A redirect alone cannot establish browser login success. |
| `dezhban_introspection_total` | Final `active` or `inactive` after the last resource-server eligibility check. Caller rejection, throttling and outages appear in request outcomes. |
| `dezhban_issuer_ready`, `dezhban_oracle_ready`, `dezhban_oracle_age_seconds` | Overall admission, Oracle sample state and time since completion. Age is NaN before the first sample. |
| `dezhban_sessions_active`, `dezhban_sessions_limit` | Primary Tomcat manager counters. Anonymous and abandoned sessions consume capacity too. |
| `dezhban_connections_active`, `dezhban_connections_waiting` | Live Hikari pool gauges without borrowing an additional connection. |
| `dezhban_heap_bytes`, `jvm_gc_pause_seconds_*` | Used heap and aggregate GC pauses. JVM cause labels are removed. A pause series may appear only after a collection. |
| `dezhban_signing_remaining_seconds` | Active OAuth signing certificate lifetime. Separately monitor web and agent TLS certificates. |
| `dezhban_audit_failures_total` | Fixed login, session, emergency marker and restricted log failure categories. One failed decision can produce several distinct signals. |

Set breakpoints at [BrowserLoginCompletion.complete](../../dezhban-server/src/main/java/com/khesam/server/security/browser/BrowserLoginCompletion.java) and [IntrospectionProvider.authenticate](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/IntrospectionProvider.java). The login outcome requires both an audited result and publication. On introspection, an expired JWT can produce HTTP 200 with `active=false`. An Oracle failure produces 503. Conflating those two situations would hide an outage in the rejection rate.

Use the following PromQL expressions for the starting dashboard. The latency query aggregates buckets before calculating a percentile. Replace 0.95 with 0.99 for p99. The current top finite bucket is three seconds. Review saturation of that bucket before drawing conclusions about longer tail latency.

```promql
histogram_quantile(0.95, sum by (le, operation) (rate(dezhban_requests_seconds_bucket{job="dezhban"}[5m])))
sum by (decision) (rate(dezhban_introspection_total{job="dezhban"}[5m]))
sum by (operation) (rate(dezhban_requests_seconds_count{job="dezhban",outcome="UNAVAILABLE"}[5m]))
dezhban_sessions_active{job="dezhban"} / dezhban_sessions_limit{job="dezhban"}
```

## 4. Prepare the deployment

Use the [Oracle prerequisites](../../README.md#connect-to-oracle-19c) and [18A signing release procedure](18a-walkthrough.md). Keep the production guard enabled independently. Do not copy management settings to migration jobs. The following additions assume the same network namespace for the server and its agent.

1. Prepare an HTTPS server certificate with an IP subject alternative name for `127.0.0.1`. Store its private entry in the management server PKCS12. Give the agent the public CA chain needed to verify that listener.
2. Provision the agent's own client key and certificate. Put only its trusted public certificate or a single-purpose agent CA in the management **trust** store. Every certificate accepted for client authentication by that store can access the three routes. Never install a general corporate root there. Use dedicated trust and key files. Deployment owns trust-store contents, certificate lifetime monitoring and renewal.
3. Create two distinct absolute directories owned by the runtime user with restricted permissions, for example 0700. Use independent storage failure domains for the emergency marker directory and the restricted audit log. Neither directory may contain the other. The startup checks can verify actual directories and write access, but cannot prove storage independence, retention or collector delivery.
4. Configure the [operations profile](../../dezhban-server/src/main/resources/application-operations.properties) in addition to the selected issuer profiles. Supply passwords through a protected secret source. Keep all private keys and server credentials out of the agent's environment.

Example additions to external Boot configuration for a guarded release with a public TLS listener already configured. Retain the other feature profiles the deployment requires.

```properties
spring.profiles.active=authorization-code,token-lifecycle,signing-guard,operations
server.ssl.enabled=true
management.server.port=9444
management.server.ssl.key-store=file:/secure/management/listener.p12
management.server.ssl.trust-store=file:/secure/management/agent-trust.p12
dezhban.audit.emergency-directory=/protected/audit-markers
dezhban.audit.restricted-directory=/independent/restricted-audit
```

Inject `MANAGEMENT_SERVER_SSL_KEYSTOREPASSWORD` and `MANAGEMENT_SERVER_SSL_TRUSTSTOREPASSWORD` for the management listener. If needed, also inject the separate key password. The profile sets the address, TLS requirement and probe membership. Leave forwarded headers disabled. Never publish the port, add a reverse proxy route or weaken certificate verification for an external collector. Use a local agent to forward samples to your approved monitoring environment. Before rotating client trust, test overlap of old and new **public** certificates, switch the agent and then remove old trust. Coordinate restarts with the single-instance release procedure.

### Audit failure handling

[AuditFallback](../../dezhban-authentication/src/main/java/com/khesam/authentication/application/AuditFallback.java) attempts a synchronous, create-new emergency marker and, when configured, an independent protected copy. Only those files include attempt and flow references. Ship each location to a restricted incident destination. Exclude both from general log forwarding and metric collection. Deduplicate by event type and attempt ID, since a single incident can generate both copies. Outside `operations`, the second directory is optional. General logs use fixed event codes in every profile.

| Event | Response |
|---|---|
| `LOGIN_AUDIT_UNCONFIRMED` or `SESSION_AUDIT_UNCONFIRMED` | Page on the event immediately. Use an authorized audit reader and the protected record to determine whether Oracle committed. Never retry a password decision or restore a session from a marker. |
| `LOGIN_AUDIT_SPOOL_FAILED` | Inspect the restricted copy, marker volume, permissions, capacity and collector. |
| `RESTRICTED_AUDIT_LOG_FAILED` | Inspect the primary marker and independent storage. Treat simultaneous loss as a possible audit gap. |

The [optional callback](../../dezhban-authentication/src/main/java/com/khesam/authentication/api/AuditSignals.java) receives fixed categories after file operations. A counter provides a secondary signal. A process can exit before the next scrape, or an incident can precede the first sample. Never rely on counters alone for paging or reconciliation. Disable SQL bind tracing, request-body logging, unrestricted diagnostic dumps and sensitive header recording in the surrounding infrastructure.

### Scraping and alerts

Merge the [scrape fragment](../../ops/prometheus/scrape.yml) into the local agent's configuration. Adapt the certificate paths and target port. Load the [seven alert rules](../../ops/prometheus/alerts.yml) at the evaluating Prometheus instance. Route severity `page` and `warning` to the appropriate on-call destinations separately. The repository contains no real notification credentials or recipients.

```sh
cd ops/prometheus
promtool check config --syntax-only scrape.yml
promtool check rules alerts.yml
promtool test rules alerts-test.yml
```

A 15-second scrape interval and 30 seconds of continuous failure correspond to three failed evaluations. Check agent trust and the process independently before restarting. A 30-second readiness alert can instead mean pool exhaustion or a stopped Oracle service. Pool waiters for one minute and session consumption above 80% for five minutes are initial warnings. Expiry enters warning at 30 days and paging at seven days. These are rehearsal thresholds. Calibrate them against [Phase 18C measurements](18-operational-hardening.md#6-remaining-operational-roadmap). Test the final combined configuration with `promtool check config` and the actual certificate files before rollout.

For rollback, remove `operations` and all management listener overrides, restore the previous deployment settings and restart under the [18A procedure](18a-walkthrough.md#3-cutover-and-recovery). Preserve independent audit evidence. The restart loses local browser sessions. There is no data rollback.

## 5. Reproduce the tests

Start with the [default security baseline](../../dezhban-server/src/test/java/com/khesam/SecurityBaselineTest.java), [configuration checks](../../dezhban-server/src/test/java/com/khesam/server/config/OperationsConfigurationTest.java), [readiness clock tests](../../dezhban-server/src/test/java/com/khesam/server/operations/OracleReadinessTest.java), [cardinality tests](../../dezhban-server/src/test/java/com/khesam/server/operations/SecurityMetricsTest.java) and [audit sink tests](../../dezhban-server/src/test/java/com/khesam/authentication/application/AuditFallbackTest.java). For the next command provide the [isolated Oracle test settings](../../README.md#3-run-the-oracle-integration-test). Never run the fixtures against a shared or production PDB.

```sh
mvn -Poracle-it clean verify -Dit.test=OracleOperationsIT,OraclePasswordIT,OracleBrowserIT,OracleCodeIT,OracleDpopIT,OracleRenewalIT
```

[OracleOperationsIT](../../dezhban-server/src/test/java/com/khesam/server/security/browser/OracleOperationsIT.java) uses generated keys and two real Tomcat listeners. Observe TLS failures, public rejection, drain, login, issuance and online decisions. Holding both connections forces readiness and introspection to 503 while liveness remains 200. Releasing the connections restores service after two fresh samples. [OraclePasswordIT](../../dezhban-server/src/test/java/com/khesam/authentication/application/OraclePasswordIT.java) exercises an actual transaction rollback and compares protected evidence. The Android regression runs repeated positive and intentionally invalid exchanges from loopback with a test-only request limit of 120 per minute. The runtime default remains 60.

We rehearsed with Oracle Free 23, a packaged Java 25 issuer and a local Prometheus 2.53.3 process using disposable certificates. Prometheus ingested `dezhban_issuer_ready` over mutual TLS and the public port denied the same monitoring route. Repeat on the remote Oracle 19c patch level with the actual PKI, storage, ingress, monitoring and incident routing. Verify that neither the proxy nor monitoring agent appends sensitive labels or records request secrets. This rehearsal did not send a real alert or deploy a production monitoring service.
