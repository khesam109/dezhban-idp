# 03.1 · Follow a request into Spring

[Phase 03 and run instructions](../phases/03-security.md) · [Next · Matching](02-chain-selection.md)

Start [the embedded container test](../../dezhban-server/src/test/java/com/khesam/SecurityBaselineTest.java#L58) in debug mode. It asks for `/lab/context` on a random loopback port. Later [the lab](../../dezhban-server/src/test/java/com/khesam/server/config/SecurityLabTest.java#L93) issues exactly that GET and sees a 200. Why does only one of these requests reach a controller?

## Follow the call stack

The servlet container knows how to invoke a Jakarta Servlet filter. Boot [registers a delegating filter](https://github.com/spring-projects/spring-boot/blob/v4.2.0/module/spring-boot-security/src/main/java/org/springframework/boot/security/autoconfigure/web/servlet/SecurityFilterAutoConfiguration.java#L47) targeting the bean named `springSecurityFilterChain`. Spring Framework's [DelegatingFilterProxy](https://github.com/spring-projects/spring-framework/blob/v7.1.0/spring-web/src/main/java/org/springframework/web/filter/DelegatingFilterProxy.java#L247) bridges the container lifecycle and Spring dependency injection. Its delegate leads to Spring Security's [FilterChainProxy](https://github.com/spring-projects/spring-security/blob/7.2.0/web/src/main/java/org/springframework/security/web/FilterChainProxy.java#L186). This proxy applies the HTTP firewall and chooses a list of security filters for the request.

```mermaid
sequenceDiagram
    participant C as Container
    participant D as DelegatingFilterProxy
    participant F as FilterChainProxy
    participant S as Selected security filters
    participant M as Remaining servlet chain and MVC
    C->>D: doFilter
    D->>F: Invoke Spring delegate
    F->>F: Firewall and first matching chain
    F->>S: Start virtual chain
    alt Access granted
        S->>M: Continue original chain
        M-->>S: Return
    else Access denied by authorization
        S->>S: Translate exception to response
    end
    S-->>F: Unwind filter calls
    F-->>D: Cleanup
    D-->>C: Return response
```

[Our bean](../../dezhban-server/src/main/java/com/khesam/server/config/SecurityConfiguration.java#L22) supplies one `SecurityFilterChain`, a matcher and an ordered list. Spring collects those beans behind the proxy. The production context contains only `applicationSecurity`. The [lab configuration](../../dezhban-server/src/test/java/com/khesam/server/config/SecurityLab.java#L29) imports it alongside two earlier chains and a controller.

## Read the actual order

Run [inspectTheActualChains](../../dezhban-server/src/test/java/com/khesam/server/config/SecurityLabTest.java#L55). The printed order below is for chain 1. Each row groups adjacent filters in invocation order.

| Filters | Work done for this request |
|---|---|
| DisableEncodeUrlFilter, WebAsyncManagerIntegrationFilter | Prevent session IDs in encoded URLs and integrate the context with MVC callable processing. |
| SecurityContextHolderFilter, HeaderWriterFilter | Install access to the deferred context and arrange security headers on the response. |
| CsrfFilter, BasicAuthenticationFilter | Check unsafe requests for a CSRF token and process HTTP Basic credentials if present. Basic appears only in chain 1. |
| RequestCacheAwareFilter, SecurityContextHolderAwareRequestFilter | Restore a matching saved request if available and adapt servlet methods such as `getUserPrincipal()`. |
| AnonymousAuthenticationFilter | Supply anonymous authentication when the context lacks an identity. |
| ExceptionTranslationFilter, ChainMarker, AuthorizationFilter | Wrap downstream security exceptions, record the lab chain, then evaluate the access rule. Chain 3 has no marker. |

Each filter can call the next filter, return early or throw. The [virtual chain](https://github.com/spring-projects/spring-security/blob/7.2.0/web/src/main/java/org/springframework/security/web/FilterChainProxy.java#L376) advances one position per call. Code **after** a call to `chain.doFilter` runs on the way back. This is how a filter earlier in the list can catch an exception thrown by a later one. Changing the order changes which failures a handler can observe.

## Reproduce the difference

1. Break at `DelegatingFilterProxy.doFilter` in the embedded test. Inspect the delegate and follow it into [FilterChainProxy.doFilterInternal](https://github.com/spring-projects/spring-security/blob/7.2.0/web/src/main/java/org/springframework/security/web/FilterChainProxy.java#L217). Inspect the selected filters. The authorization denial prevents MVC dispatch.
2. Run [the anonymous lab test](../../dezhban-server/src/test/java/com/khesam/server/config/SecurityLabTest.java#L93). [Our setup](../../dezhban-server/src/test/java/com/khesam/server/config/SecurityLabTest.java#L49) installs the security chain through [Spring's MockMvc configurer](https://github.com/spring-projects/spring-security/blob/7.2.0/test/src/main/java/org/springframework/security/test/web/servlet/setup/SecurityMockMvcConfigurer.java#L68). Expect the security proxy breakpoint, without the container registration step. This time execution reaches [context()](../../dezhban-server/src/test/java/com/khesam/server/config/LabController.java#L15).
3. Place a breakpoint on the line after `mvc.perform`. Compare the call stack with the one inside the controller. Filters surround MVC, so a controller advice cannot reliably shape responses for failures that prevented dispatch.

The test asserts relative ordering to preserve the important security dependencies across framework upgrades. Pinning the entire printed list would make unrelated additions break this lesson.

**Framework reading** · [Servlet architecture](https://github.com/spring-projects/spring-security/blob/7.2.0/docs/modules/ROOT/pages/servlet/architecture.adoc) · [MockMvc setup](https://github.com/spring-projects/spring-security/blob/7.2.0/docs/modules/ROOT/pages/servlet/test/mockmvc/setup.adoc)
