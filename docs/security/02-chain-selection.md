# 03.2 · Make two separate matching decisions

[Phase 03](../phases/03-security.md) · [Previous · Filters](01-servlet-filters.md) · [Next · Context](03-security-context.md)

Predict what happens to `GET /lab/api/unknown` with an authenticated admin. It matches two explicit path patterns and the fallback. There is no controller for that path. Why does the [experiment](../../dezhban-server/src/test/java/com/khesam/server/config/SecurityLabTest.java#L70) assert 403 instead of 404?

## Decision one · Which filters run?

Each `HttpSecurity` builder creates one chain. Calling [securityMatcher](https://github.com/spring-projects/spring-security/blob/7.2.0/config/src/main/java/org/springframework/security/config/annotation/web/builders/HttpSecurity.java#L2034) limits its scope. The [proxy's selection loop](https://github.com/spring-projects/spring-security/blob/7.2.0/web/src/main/java/org/springframework/security/web/FilterChainProxy.java#L245) returns the filters of the **first** matching chain. Lower order numbers run first. There is no automatic sort by URL specificity.

| Priority | Candidate | Distinct behavior |
|---|---|---|
| 1 | [API](../../dezhban-server/src/test/java/com/khesam/server/config/SecurityLab.java#L51) · `/lab/api/**` | HTTP Basic, no saved request |
| 2 | [Browser](../../dezhban-server/src/test/java/com/khesam/server/config/SecurityLab.java#L66) · `/lab/**` | Redirect for missing identity, browser request cache |
| Last | [Production fallback](../../dezhban-server/src/main/java/com/khesam/server/config/SecurityConfiguration.java#L21) · any request | Empty 403 for denied GET, no login mechanism |

If every chain has a restrictive matcher, a gap can send the request on to the original servlet chain without Spring Security's authorization rules. A final unscoped chain keeps new controller paths closed by default. Putting it first would shadow the other chains. The framework can detect certain unreachable chains during startup, but ordering remains our responsibility.

## Decision two · Which rule applies?

Inside the selected chain, [AuthorizationFilter](https://github.com/spring-projects/spring-security/blob/7.2.0/web/src/main/java/org/springframework/security/web/access/intercept/AuthorizationFilter.java#L96) gives an authorization manager a deferred authentication lookup and the current request. The [request matcher manager](https://github.com/spring-projects/spring-security/blob/7.2.0/web/src/main/java/org/springframework/security/web/access/intercept/RequestMatcherDelegatingAuthorizationManager.java#L67) walks rules in declaration order. The first matching rule supplies the decision. A denial ends the search. An `anyRequest()` rule covers the remainder **within this chain**.

| Probe | Winning rule | Observation |
|---|---|---|
| Reader with valid Basic credentials, `/lab/api/notes` | API requires `notes.read` | Marker `api`, 200, [read handler](../../dezhban-server/src/test/java/com/khesam/server/config/LabController.java#L33) |
| Admin, `/lab/api/unknown` | API final deny | Marker `api`, 403, no MVC handler |
| Anonymous, `/lab/context` | Browser permit | Context and headers still apply |
| Anonymous, `/outside` | Fallback deny | 403, no marker |

Follow the second probe in the debugger. Inspect the first positive match in `FilterChainProxy.getFilters`, then the mapping that wins inside `RequestMatcherDelegatingAuthorizationManager.authorize`. The browser chain never gets another chance. The controller registry has yet to participate, which explains the missing 404.

## What the marker can prove

[ChainMarker](../../dezhban-server/src/test/java/com/khesam/server/config/SecurityLab.java#L88) writes a request attribute immediately before authorization. It is instantiated inside each lab chain to avoid a second servlet registration. Its presence proves execution reached that position. Its absence is ambiguous. The production chain lacks a marker and [bad Basic credentials](../../dezhban-server/src/test/java/com/khesam/server/config/SecurityLabTest.java#L149) stop the API chain early. Check the proxy breakpoint before diagnosing a matcher bug.

Likewise, `permitAll()` allows an authorization decision while retaining earlier filters. An upstream filter can also complete a request before `denyAll()`. [Disabling logout](../../dezhban-server/src/main/java/com/khesam/server/config/SecurityConfiguration.java#L28) removes that short circuit while no logout contract exists. [The logout regression](../../dezhban-server/src/test/java/com/khesam/SecurityBaselineTest.java#L74) supplies valid CSRF so an earlier CSRF denial cannot conceal a logout redirect.

For Spring Authorization Server, revisit this drawing when introducing the protocol endpoints matcher. An authorization request and the browser login it triggers are separate HTTP requests. Each starts chain selection again. Login must be reachable in its own chain, and the final fallback should still close every gap.

**Framework reading** · [Multiple HttpSecurity instances](https://github.com/spring-projects/spring-security/blob/7.2.0/docs/modules/ROOT/pages/servlet/configuration/java.adoc) · [Authorize HTTP requests](https://github.com/spring-projects/spring-security/blob/7.2.0/docs/modules/ROOT/pages/servlet/authorization/authorize-http-requests.adoc)
