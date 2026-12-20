# Phase 06 · Sizing browser sessions for a mobile authorization server

[Database review](06-browser-sessions.md) · [Browser session lesson](../security/06-browser-sessions.md) · [Password verification and lockout](05-walkthrough.md)

## Recommendation

Start the single-instance reference implementation with **bounded Tomcat sessions**. Treat Redis as the next storage option if the measured live session population does not fit the JVM budget or the deployment needs shared sessions. Require a capacity rehearsal before opening production traffic. The [synthetic heap sample](#synthetic-heap-sample) measures resident state only.

Dezhban has more than three million registered mobile users. The working estimate is over 5,000 concurrent users, with no measured peak browser arrival rate yet. Use 5,000 as one scenario, never as a ceiling. The important distinction is which system holds state while those people use the app.

| Possible meaning of 5,000 concurrent users | What to size |
|---|---|
| 5,000 people are using the mobile app with valid JWT access tokens | API throughput and resource-server verification. There may be few, many or no matching live Dezhban browser sessions. |
| 5,000 browser sessions currently reside in Dezhban | Retained memory for anonymous and signed-in sessions, including idle browsers. No dedicated thread per idle session. |
| 5,000 password submissions are in flight together | Admission, CPU, hashing memory, database capacity and response latency. External session storage cannot supply this throughput. |
| 5,000 new browser sessions start every minute | If sustained for 15 minutes with a 15-minute mean lifetime, roughly 75,000 can coexist. A one-minute burst alone creates only 5,000. |

## 1. Follow traffic before choosing a store

```mermaid
flowchart LR
    App[Native app] -->|Interactive authorization| Browser[System browser]
    Browser -->|Cookie and CSRF on forms| Web[Dezhban browser chain]
    Web -->|Live sign-in state| Session[Tomcat memory]
    Web -->|Accounts and audit| Oracle[(Oracle)]
    App -->|Code and PKCE verifier| Token[Dezhban token endpoint]
    Token -->|Grant and token lifecycle| Oracle
    Token -->|JWT access token| App
    App -->|Bearer JWT| API[Resource server]
    API -->|Local validation| Keys[Cached public keys and claim policy]
```

The OAuth routes above belong to later phases. Phase 06 supplies the browser side. Embedded Tomcat owns HttpSession objects through its session manager. Keep per-user data out of the shared ServletContext.

1. **Browser authorization.** A first-party native client opens the system browser. A form, CSRF token and pending continuation can allocate a session before anyone succeeds. Authentication rotates the ID of that same session. Count abandoned forms and failed sign-ins as well as successful ones. Several tabs often share a cookie. Several devices can generate several sessions for one account.
2. **Code exchange.** The native app sends the code and PKCE verifier to the token endpoint. The Dezhban browser cookie stays in the browser. Enforce the grant and client requirements independently of the browser cookie. Persist authorization and issued-token information under the later Oracle design.
3. **API use.** Resource servers can validate a signed JWT locally using cached, trusted issuer keys and explicit algorithm, issuer, audience, time and scope checks. Key discovery and rotation can require network calls. Ordinary API calls need no authorization-server session lookup. They must not extend Dezhban's idle timer. Do not forward Dezhban cookies to APIs or create a Redis entry for each JWT.
4. **Renewal.** A permitted refresh-token grant uses the token endpoint and its own grant state. An authorization request after expiry can revisit the browser and reuse or create a session. In Spring Security 7.2.0, the standard [OAuth2RefreshTokenGenerator](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/token/OAuth2RefreshTokenGenerator.java#L55) skips refresh tokens for Authorization Code clients authenticated with NONE. A first-party native app ordinarily remains a public client. PKCE does not make it confidential. Do not build a capacity forecast around automatic refresh until the client design is approved.
5. **Revocation.** Logout destroys the selected browser session. A locally validated JWT can remain usable until expiry. Immediate access-token revocation needs a separate policy, for example a resource-server status check or introspection. Such checks introduce their own throughput and availability requirements. Redis browser sessions do not enforce token revocation.

For example, suppose the browser finishes authorization at 09:00 and the app calls an API every second. With no further browser activity, the session can time out at 09:15 even while a longer-lived JWT remains valid. A new authorization request at 09:10 might refresh the session's idle timer and allow single sign-on. At 09:20, a browser that has been idle since 09:00 must authenticate again. This example assumes no other browser requests and no earlier revocation.

Use separate security policies for interactive browsing and bearer APIs. Keep IF_REQUIRED for interactive authorization. Use STATELESS for bearer-only resource-server chains and avoid request caching there. Ensure token exchange and refresh neither require nor create browser sessions. Applying STATELESS to every authorization-server route would break browser continuity. Test that API and token calls do not create cookies or extend a browser session, including when routed through a common gateway.

## 2. Estimate retained memory

For a sustained arrival pattern, average resident sessions are approximately **new sessions per second × mean time resident in seconds**. Measure the complete lifetime, including anonymous time, repeated visits, idle time after the last request and expiry cleanup lag. A login retry, ID rotation or SSO reuse may create no new session. For peaks use actual creation and expiry time series, including synchronized renewals and bursts. A daily average can conceal a short login surge.

For a mixed population, add the memory retained by anonymous sessions and by authenticated sessions separately. Use the incremental retained heap of the complete object graph, including Tomcat bookkeeping, session attributes, security context, CSRF data and pending flows. Serialized byte length is a different quantity.

**Sensitivity analysis only.** The per-session sizes below are hypothetical. MiB and GiB use powers of 1024. Figures exclude the rest of the application, request allocations, native memory and GC reserve.

| Resident browser sessions | 4 KiB each | 8 KiB each | 16 KiB each |
|---:|---:|---:|---:|
| 5,000 | 19.5 MiB | 39.1 MiB | 78.1 MiB |
| 25,000 | 97.7 MiB | 195.3 MiB | 390.6 MiB |
| 75,000 | 293.0 MiB | 585.9 MiB | 1.14 GiB |
| 100,000 | 390.6 MiB | 781.3 MiB | 1.53 GiB |
| 250,000 | 976.6 MiB | 1.91 GiB | 3.81 GiB |

Five thousand resident sessions at 8 KiB represent about 39 MiB. Five thousand **new sessions per minute** at the same size under the sustained scenario above represent about 586 MiB. Both estimates could be wrong for the actual object graph. Measure before sizing a production JVM or selecting Redis.

**Separate GC costs.** Idle sessions retain reachable objects, which can increase old-generation occupancy and the work of some collections. Short-lived allocations can trigger frequent collections even with very few sessions. [PasswordHashes](../../dezhban-authentication/src/main/java/com/khesam/authentication/security/encoding/PasswordHashes.java) currently admits four expensive operations concurrently per instance. Its Argon2id setting requests 19,456 KiB per operation. Four simultaneous Argon2id computations represent about 76 MiB of algorithm memory before object and other overhead. This is a separate, transient cost. The first successful Keycloak upgrade also performs legacy verification. Measure authentication throughput and capacity rejections separately from the idle-session population. Redis still incurs transient allocations for serialization, request handling and context reconstruction.

### Synthetic heap sample

[SessionCapacityLab](../../dezhban-server/src/test/java/com/khesam/server/security/browser/SessionCapacityLab.java) populates the real embedded Tomcat manager. One session in five holds an anonymous form. The other four have a minimal password authentication and a published attempt ID. All have a session CSRF token. The test expires 1,000 warm-up sessions, measures a baseline, populates successively larger sets and requests collection in the test JVM at each plateau. It checks that the manager rejects the next creation at 100,000, then expires the synthetic sessions. This lab runs only when selected explicitly.

```sh
mvn -pl dezhban-server -am -Dtest=SessionCapacityLab -Dsurefire.failIfNoSpecifiedTests=false \
  -DargLine="-Xms1g -Xmx1g -XX:+UseG1GC" test
```

One run with JDK 25.0.5, G1, 1 GiB heap and Tomcat 11.0.27 gave these approximate deltas over the warmed baseline.

| Sessions | Additional used heap | Bytes per session |
|---:|---:|---:|
| 5,000 | 5.1 MiB | 1,077 |
| 25,000 | 26.5 MiB | 1,110 |
| 75,000 | 80.8 MiB | 1,128 |
| 100,000 | 110.6 MiB | 1,159 |

This is a useful first estimate for the small Phase 06 object graph. The test builds state directly and samples total used JVM heap. GC timing, other allocations and map resizing affect the result. It omits live connections, request parsing, password hashing, Oracle work, concurrent churn and future OAuth continuations. Multiple pending forms also cost more. **No login throughput or latency guarantee follows from these numbers.** The lab overrides the normal 10,000-session setting locally. Retest before raising that limit.

## 3. Single-instance design and production gate

| Control | Implementation and release requirements |
|---|---|
| Allocate deliberately | Rate-limit anonymous ingress before rendering forms or allocating sessions. Create sessions only on eligible browser paths. Bound input sizes and throttle counters themselves. Retain only an allowlisted local destination and small per-flow metadata. |
| Bound each session | Keep the five-minute flow deadline, five outstanding flows maximum, ten-minute anonymous idle timeout, fifteen-minute signed-in idle timeout and eight-hour absolute proof lifetime. Set the authenticated idle interval explicitly on transition. Remove completed and expired flows. Store a minimal principal and factor, with no profile, password, exception or tokens. |
| Bound the population | Set a measured limit on the embedded Tomcat manager. [Tomcat 11.0.27 ManagerBase](https://github.com/apache/tomcat/blob/11.0.27/java/org/apache/catalina/session/ManagerBase.java#L716) defaults to an unlimited active-session count and checks its configured maximum at creation. Treat this as a backstop. Reserve headroom for races and expiry lag. Reject excess new work before allocation with a generic 503 and a retry policy. Use 429 for throttled callers. Preserve existing sessions and avoid redirect loops. |
| Separate the memory budgets | Reserve heap for the measured non-session live set, hashing, peak request allocations and GC headroom. Account separately for metaspace, code cache, native buffers and thread stacks under the process memory limit. Divide the remaining session budget by a conservatively measured retained cost per session. Do not set a maximum from the registered-user count. |
| Protect other paths | Keep Oracle as the authority for identity, lockout, cutoffs and audit. Rechecking eligibility on protected browser use requires a database budget. API requests with locally validated JWTs should not invoke that browser guard. |
| Keep single sign-on deliberate | Retain the current fifteen-minute idle window initially. If product owners later require no SSO, evaluate terminating mobile-only browser state after the final authorization interaction. Never invalidate immediately after password verification, while consent, another flow or a validated continuation still needs the session. |

**Capacity rehearsal before production**

1. Run the Java 25 build with production-like heap limits, collector, TLS and representative synthetic identities. Warm up JIT and caches. Track active, created, expired and rejected sessions, new flows, abandonment, login submissions, SSO reuse and token renewals separately. Do not put usernames, subjects, flow references or cookies in metric labels.
2. Hold realistic anonymous and authenticated populations at separate plateaus, starting at 5,000 and increasing to observed or forecast peak plus agreed headroom. Include a no-session baseline with similar request throughput. Estimate retained bytes from changes in comparable post-collection live sets divided by changes in session count. Confirm attribution with JFR and a restricted synthetic heap analysis. Avoid forcing collections or dumping production credentials.
3. Exercise both a steady load and bursts. Include abandoned login forms, many tabs, legacy upgrades, retries, synchronized JWT expiry, a restart with stale cookies, and a separate high-rate JWT-only API workload. Run through several idle expiry cycles. Verify idle sessions drain, heap stabilizes, and JWT traffic alone creates no Dezhban sessions.
4. Compare p95 and p99 login latency, GC pauses, allocation rate, old-generation occupancy, CPU, hash-capacity failures, Oracle pool waits and session creation rejections against the agreed service targets. A high login latency with healthy session memory calls for profiling the actual bottleneck.
5. Keep Tomcat if the agreed peak plus headroom fits the session budget and meets latency and recovery targets. Benchmark Redis under the same workload if session retention is the limiting factor. Move to shared storage when active sessions must work across replicas or survive application replacement. Multiple replicas also require shared admission and concurrency controls. A single JVM remains a single point of service failure with either store.

## 4. Redis design if the gate is crossed

This is an alternative for review. Phase 06 has no new runtime dependency. The Boot 4.2.0 dependency management selects Spring Session 4.2.0. The following integration points were checked against those sources.

- **Integration.** Use Boot's spring-boot-starter-session-data-redis and a managed Redis connection. Spring Session's [SessionRepositoryFilter](https://github.com/spring-projects/spring-session/blob/4.2.0/spring-session-core/src/main/java/org/springframework/session/web/http/SessionRepositoryFilter.java#L217) wraps the servlet request before Spring Security. Keep the servlet HttpSession interface, explicit context saving, CSRF checks, cookie policy and fixation protection. Avoid a second custom session cookie or a parallel Tomcat fallback.
- **Configuration.** Boot 4.2.0's [SessionDataRedisProperties](https://github.com/spring-projects/spring-boot/blob/v4.2.0/module/spring-boot-session-data-redis/src/main/java/org/springframework/boot/session/data/redis/autoconfigure/SessionDataRedisProperties.java) uses the spring.session.data.redis prefix. Use a versioned, environment-specific namespace. Start with the default RedisSessionRepository for ID lookups. It does not publish session events. Adopt the indexed repository only for a concrete principal-lookup or event requirement. Set the default idle interval through spring.session.timeout and override it at authentication. Enforce absolute expiry separately.
- **Serialization.** Explicitly allow only versioned, bounded session attributes and supported security types. Spring Session exposes [springSessionDefaultRedisSerializer](https://github.com/spring-projects/spring-session/blob/4.2.0/spring-session-data-redis/src/main/java/org/springframework/session/data/redis/config/annotation/web/http/AbstractRedisHttpSessionConfiguration.java#L132). Test old and new application versions reading each other's data, secret exclusion, CSRF renewal and ID rotation. The default ON_SET_ATTRIBUTE save mode requires replacing modified values explicitly. In-place mutation of a nested flow map can be lost.
- **Audit boundary.** With default ON_SAVE flushing, saving the Spring Security context can update a request wrapper before Redis has acknowledged the session. The repository filter saves on response commit or completion. Design and test an explicit persistence acknowledgment before treating the login as SAVED and releasing the redirect. Keep the pending state inaccessible through concurrent requests. A successful read from the same wrapper is insufficient evidence. A Redis write and an Oracle commit remain independent.
- **Concurrency.** A local lock cannot protect two nodes. Define an atomic, expiring claim per browser generation and a single-use flow transition across replicas. Verify parallel submissions, logout racing with a save and stale writes after rotation. [RedisSessionRepository in 4.2.0](https://github.com/spring-projects/spring-session/blob/4.2.0/spring-session-data-redis/src/main/java/org/springframework/session/data/redis/RedisSessionRepository.java#L306) uses a key rename for an existing session's ID change. Redis Cluster restricts multi-key operations to compatible slots. Prefer a highly available non-sharded primary and replica deployment initially. Prove rotation compatibility before adopting a sharded topology.
- **Security and availability.** Isolate session capacity from ordinary caches, use private networking, TLS with server verification, least-privilege ACLs, managed credentials, bounded timeouts and a noeviction policy with headroom. Monitor memory, key growth, expirations, rejected writes, evictions, replica lag and tail latency. Plan for replication and failover memory. An unavailable store must fail closed for browser actions, with no fallback login. JWT-only API calls should continue when keys are available and policy requires no online check.
- **Restart and recovery.** External sessions can survive a Dezhban restart. Decide explicitly whether to allow that change. To preserve forced sign-out, use coordinated session-generation invalidation across the deployment. Test failover and restoration against old logout state and current account cutoffs. A restored snapshot must never silently restore revoked access. Keep identity, authorization, token and audit records in their approved durable stores.

The Oracle schema includes one append-only LOGIN_SESSION_RESULT table. A Redis decision would change session completion and recovery semantics, requiring review before implementation.
