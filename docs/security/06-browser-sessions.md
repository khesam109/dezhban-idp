# How a browser stays signed in to Dezhban

[Phase 06 database proposal](../phases/06-browser-sessions.md) · [Phase 03 context lab](03-security-context.md) · [Phase 05 password decision](../phases/05-walkthrough.md)

**Reading guide.** The URLs and Dezhban components described for Phase 06 are proposals. Existing code and executable tests are linked explicitly. The current [production security tests](../../dezhban-server/src/test/java/com/khesam/SecurityBaselineTest.java) still require a closed login and logout boundary. Framework behavior below was checked against Spring Security 7.2.0, Boot 4.2.0 and embedded Tomcat 11.0.27.

## 1. Follow one sign-in across four requests

Imagine visiting a protected Dezhban page. The first request asks for the page. The second retrieves a login form. The third submits the password. A redirect then causes a fourth, independent request for the original page. **How does that fourth request acquire an authenticated principal when it contains no password?**

Tomcat gives the browser a random session identifier in a cookie. On a subsequent request the browser sends the cookie back to the same host. Tomcat resolves the identifier to an in-memory HttpSession. Spring Security retrieves the previously saved SecurityContext from an attribute of that session. Dezhban checks whether the evidence is still acceptable. Only then can authorization grant access.

A session can exist before a user proves anything. The login form can use it to remember a CSRF token and a safe continuation. If the user closes the tab before signing in, the server may still have an anonymous session until timeout.

| Object | Where it lives | What it answers |
|---|---|---|
| Session cookie | Browser cookie jar, typically shared across tabs for the same host | Which server session should Tomcat look up? Possession of an authenticated cookie is sensitive. |
| HttpSession | Tomcat's memory in this deployment | Which attributes belong to this browser across requests? |
| Authentication | Spring Security object | Before verification, what proof is offered? After verification, who was authenticated and by which factor? |
| SecurityContext | Object containing Authentication | Which authentication belongs to this execution? |
| SecurityContextHolder | Normally a thread-local strategy | How can downstream code obtain that context while this request is running? |
| SecurityContextRepository | Component connecting the request to stored state | How should the context be loaded and explicitly saved? |
| LOGIN_ATTEMPT and proposed LOGIN_SESSION_RESULT | Oracle history | What happened during authentication and session establishment? These records cannot restore a login. |

A useful distinction for a JPA developer is the word *session*. A Hibernate Session or persistence context tracks entities for a unit of work. An HttpSession spans many requests, transactions, database connections and worker threads. Never keep an EntityManager, managed entity, transaction, open connection or lazy collection in it.

### Why the holder is cleared after every request

A servlet worker can handle Alice's request, return to its pool and immediately serve another person. [SecurityContextHolderFilter](https://github.com/spring-projects/spring-security/blob/7.2.0/web/src/main/java/org/springframework/security/web/context/SecurityContextHolderFilter.java#L79) installs a deferred context, invokes the rest of the chain, and clears the holder in a finally block. The saved session attribute survives that cleanup. On the next request, possibly on a different worker, the repository can resolve it again. A debugger expression that reads the holder can trigger the deferred lookup.

**Observe this today.** In [SecurityLabTest](../../dezhban-server/src/test/java/com/khesam/server/config/SecurityLabTest.java#L83), compare the following experiments. They run in a test-only chain and need no Oracle service.

| Test method | What to predict before stepping through it |
|---|---|
| basicAuthenticationIsScopedToThisRequest | Reusing the same MockHttpSession without another Basic header still yields 401. No authenticated context was saved to that session. |
| holderIsClearedBetweenRequestsOnTheSameThread | The first request sees the test user. After it returns, the holder is empty. The next request sees the anonymous principal. |
| onlyTheSessionWithTheSavedContextRestoresThePrincipal | Explicit saving lets one session access the protected page. A different session receives the sign-in redirect. |
| anonymousTokenDoesNotSatisfyAuthenticated | An AnonymousAuthenticationToken can report isAuthenticated as true. Spring's authorization rule also recognizes anonymous status. |

The third test constructs trusted authentication to isolate persistence. Real browser input always goes through an AuthenticationManager and the approved provider. Never accept a browser-supplied principal, account type or success flag.

## 2. Follow the proposed browser exchange

A and B below are illustrative identifiers. No cookie value should appear in application logs, history, URLs or tracing tags.

```mermaid
sequenceDiagram
    participant Browser
    participant Tomcat
    participant Security as Spring Security
    participant App as Dezhban services
    participant DB as Oracle
    Browser->>Tomcat: GET /account
    Tomcat->>Security: No authenticated session
    Security->>App: Start a flow for the allowed local destination
    App-->>Browser: Redirect to login, cookie A
    Browser->>Tomcat: GET /login with A and flow reference
    Tomcat->>Security: Resolve anonymous session A
    Security-->>Browser: Form with CSRF token and flow reference
    Browser->>Tomcat: POST /login with A, CSRF, flow and credentials
    Tomcat->>Security: Check CSRF, flow binding and admission
    Security->>App: Authenticate the password
    App->>DB: Commit password decision and login history
    App-->>Security: Successful principal and password factor
    Security->>Tomcat: Rotate A to B and save minimal context
    Security->>App: Confirm completion
    App->>DB: Insert SAVED result for that attempt
    Security-->>Browser: Set cookie B and redirect to /account
    Browser->>Tomcat: GET /account with B, no password
    Tomcat->>Security: Resolve the session and its context
    Security->>App: Check evidence, account and registration
    App-->>Browser: Authorized page
```

**GET /account.** The protected route is a proposed small signed-in page. An anonymous denial reaches [ExceptionTranslationFilter](https://github.com/spring-projects/spring-security/blob/7.2.0/web/src/main/java/org/springframework/security/web/access/ExceptionTranslationFilter.java#L214), which calls the request cache and AuthenticationEntryPoint. The browser entry point starts a short-lived sign-in flow. Preserve an allowlisted local destination key. An API caller should receive the response appropriate to its protocol. It should never receive the mobile HTML login page by accident.

**GET /login.** Render a server-side form. A direct visit with no pending authorization request gets its own fresh flow and fixed destination. An invalid existing reference is rejected. Reading the deferred CSRF token for the form causes the [session CSRF repository](https://github.com/spring-projects/spring-security/blob/7.2.0/web/src/main/java/org/springframework/security/web/csrf/HttpSessionCsrfTokenRepository.java#L49) to store the underlying token if needed. The value in the form may be masked. Two rendered values need not look identical. Send no-store and a restrictive referrer policy. Avoid third-party resources and redact sensitive URL parameters at ingress.

**POST /login.** Check body size and source admission at trusted ingress. Spring's [CsrfFilter](https://github.com/spring-projects/spring-security/blob/7.2.0/web/src/main/java/org/springframework/security/web/csrf/CsrfFilter.java#L108) must reject missing or invalid proof before password verification. Require the existing session, a valid flow belonging to it and a single claimed submission. Apply source and normalized-identifier throttles before expensive hashing. Use bounded, expiring counters and keyed pseudonyms. Trust forwarding headers only from configured proxies. A CSRF or flow rejection does not decrement anyone's password allowance.

**After the redirect.** The browser sends the new cookie automatically. No form credentials go with the GET. [HttpSessionSecurityContextRepository](https://github.com/spring-projects/spring-security/blob/7.2.0/web/src/main/java/org/springframework/security/web/context/HttpSessionSecurityContextRepository.java#L145) uses an existing session for deferred lookup. The default attribute is SPRING_SECURITY_CONTEXT. A valid cookie plus a valid context is still subject to the checks in section 7. A normal page view neither rehashes the password nor appends a successful LOGIN_ATTEMPT.

## 3. Where each Spring component takes over

These are the relevant stages of the [7.2.0 filter order](https://github.com/spring-projects/spring-security/blob/7.2.0/config/src/main/java/org/springframework/security/config/annotation/web/builders/FilterOrderRegistration.java#L83). Additional framework filters are omitted. Each request uses the first matching SecurityFilterChain. A filter may finish a response before reaching MVC.

| Stage | Responsibility and Dezhban integration |
|---|---|
| SecurityContextHolderFilter | Install the deferred context. For a protected request, enforce the session completion and evidence checks before consuming restored authentication. |
| CsrfFilter and LogoutFilter | Verify unsafe requests. A valid logout POST can finish here, before URL authorization. Enforce the method at the logout matcher itself. |
| Browser admission before password filter | Claim an unexpired flow and construct trusted request metadata. Reject simultaneous account switching and exhausted budgets. |
| [UsernamePasswordAuthenticationFilter](https://github.com/spring-projects/spring-security/blob/7.2.0/web/src/main/java/org/springframework/security/web/authentication/UsernamePasswordAuthenticationFilter.java#L72) | Match POST /login, construct an unauthenticated username/password token and populate its details. Configure an AuthenticationDetailsSource that supplies the validated [LoginContext](../../dezhban-authentication/src/main/java/com/khesam/authentication/api/LoginContext.java). No password POST controller is required. |
| [ProviderManager](https://github.com/spring-projects/spring-security/blob/7.2.0/core/src/main/java/org/springframework/security/authentication/ProviderManager.java#L166) | Dispatch to [PasswordAuthenticationProvider](../../dezhban-authentication/src/main/java/com/khesam/authentication/security/PasswordAuthenticationProvider.java), which delegates to [PasswordLogin](../../dezhban-authentication/src/main/java/com/khesam/authentication/application/PasswordLogin.java). The provider produces an authenticated principal and password factor. It does not choose a redirect, issue an OAuth code or create a session. |
| SessionAuthenticationStrategy | After successful proof, coordinate fixation protection and CSRF renewal. [AbstractAuthenticationProcessingFilter](https://github.com/spring-projects/spring-security/blob/7.2.0/web/src/main/java/org/springframework/security/web/authentication/AbstractAuthenticationProcessingFilter.java#L250) invokes the strategy before saving the authenticated context. |
| Context save and completion | The same filter [creates a fresh context and saves it](https://github.com/spring-projects/spring-security/blob/7.2.0/web/src/main/java/org/springframework/security/web/authentication/AbstractAuthenticationProcessingFilter.java#L393) before its success handler. Complete the local audit before sending the proposed 303 redirect. |
| AnonymousAuthenticationFilter, ExceptionTranslationFilter and AuthorizationFilter | On a normal protected GET, apply the route's account and method requirements. A successful form POST usually finishes via its handler without continuing to the protected controller. The redirect starts a fresh chain. |

### Why explicit save matters in Spring Security 7.2

The [explicit-save default](https://github.com/spring-projects/spring-security/blob/7.2.0/config/src/main/java/org/springframework/security/config/annotation/web/configurers/SecurityContextConfigurer.java#L70) means placing an Authentication in the holder is sufficient only for the current execution. The standard [form login configurer](https://github.com/spring-projects/spring-security/blob/7.2.0/config/src/main/java/org/springframework/security/config/annotation/web/configurers/AbstractAuthenticationFilterConfigurer.java#L282) wires the shared strategy and repository into the authentication filter. That filter already performs the explicit save. Repeating it in the success handler risks two writes and two different policies.

Keep the standard password filter. Configure the chain to use the same context persistence policy for login and subsequent reads. A delegating repository can use request attributes for redispatch within one request and the session for future requests. A future WebAuthn or hardware filter must participate in this same lifecycle. Merely invoking AuthenticationManager from a controller bypasses the rest of it.

### What should actually be saved?

[PasswordPrincipal](../../dezhban-authentication/src/main/java/com/khesam/authentication/api/PasswordPrincipal.java) contains the UUID subject, internal account and authenticator IDs, original proof time, attempt ID and correlation ID. Keep this immutable evidence and the approved factor authority. Avoid keeping profile fields, national ID, credentials, source tags, the full request, raw OAuth parameters or exception objects.

There is a subtle integration issue in the current provider. It attaches LoginContext to the result's details. Removing that assignment alone is insufficient because [ProviderManager.copyDetails](https://github.com/spring-projects/spring-security/blob/7.2.0/core/src/main/java/org/springframework/security/authentication/ProviderManager.java#L280) can copy request details back when the result has none. Credential erasure also does not remove arbitrary metadata. At the persistence boundary save a fresh, minimal context from the trusted result, with null credentials and no request details. Leave the original request evidence available only to the current completion logic. Verify the saved object graph in tests. LoginContext is also not serializable, which would matter if we later externalize sessions.

A raw session context may be visible to concurrent requests. Avoid mutating an existing shared Authentication in place to add authorities or switch users. Keep account identity and factor checks explicit. A password factor alone cannot grant administrative permission.

## 4. Session creation, cookies and fixation

Tomcat owns lookup, ID generation, timeout and invalidation. The servlet API's [getSession(false)](https://github.com/apache/tomcat/blob/11.0.27/java/jakarta/servlet/http/HttpServletRequest.java#L379) looks for an existing session without creating one. The no-argument form can create a session. Use the former to inspect a pending submission. Creating a replacement for an expired POST would discard the original browser binding.

| Spring [SessionCreationPolicy](https://github.com/spring-projects/spring-security/blob/7.2.0/config/src/main/java/org/springframework/security/config/http/SessionCreationPolicy.java#L29) | Security behavior | Fit here |
|---|---|---|
| ALWAYS | Eagerly create a session | Unnecessary for unrelated requests |
| IF_REQUIRED | Allow creation when needed | Recommended for the interactive browser chain |
| NEVER | Reuse an existing session without having Spring Security create one for context persistence | Fragile when login depends on some other component creating one first |
| STATELESS | Do not use the HttpSession to obtain the security context | Appropriate for selected bearer-authenticated API chains later |

These policies concern Spring Security. Other servlet components can call getSession independently. A public page can still cause session creation by rendering a CSRF token. Keep the existing catch-all deny chain and scope browser behavior to specific paths. Confirm that unmatched requests still receive no session cookie or login redirect.

### What changes from A to B?

If the identifier stayed the same across login, somebody who already knew the anonymous identifier could potentially reuse it after login. [ChangeSessionIdAuthenticationStrategy](https://github.com/spring-projects/spring-security/blob/7.2.0/web/src/main/java/org/springframework/security/web/authentication/session/ChangeSessionIdAuthenticationStrategy.java) invokes the servlet operation that [rotates the ID in Tomcat](https://github.com/apache/tomcat/blob/11.0.27/java/org/apache/catalina/connector/Request.java#L2477). The logical HttpSession and its attributes survive. Previously submitted A must no longer resolve to authenticated state. Rotation does not remove arbitrary pre-login attributes. Explicitly discard completed forms and retain only approved continuation state.

The base [fixation strategy](https://github.com/spring-projects/spring-security/blob/7.2.0/web/src/main/java/org/springframework/security/web/authentication/session/AbstractSessionFixationProtectionStrategy.java#L73) handles an existing valid requested session. It can skip rotation if there is none. For our form, admission requires a valid original session. Verify that it still exists and the ID actually changed before accepting the save. Do not silently mint a fresh authenticated session for a request whose pending flow disappeared.

| Control | Purpose and limit |
|---|---|
| Secure and correctly configured TLS termination | Send the cookie only over HTTPS. Accept proxy scheme and client information only from explicitly trusted ingress. |
| HttpOnly | Keeps ordinary script access to the cookie blocked. Malicious script on the page can still issue same-origin requests. Prevent XSS too. |
| Host-only __Host-DEZHBAN, Path=/, no Domain | Restrict the cookie to Dezhban's HTTPS host. Reserve that host for trusted applications. |
| SameSite=Lax | Allows ordinary top-level GET navigation from a client while limiting some cross-site requests. Keep CSRF enabled for login and logout. |
| No persistent cookie lifetime | Let the browser manage a session cookie. Closing a tab is unreliable as a sign-out operation. Browser restore can preserve cookies. |
| Cookie-only tracking | Never rewrite URLs with session IDs. Redact cookies, form bodies and flow references from logs, including proxy and framework debug logs. |

The browser sends a session cookie automatically. A hostile page may try to cause the browser to submit a request that the user never intended, even to log the victim into someone else's account. The separate CSRF token must be present in the submitted form. Spring's [CsrfAuthenticationStrategy](https://github.com/spring-projects/spring-security/blob/7.2.0/web/src/main/java/org/springframework/security/web/csrf/CsrfAuthenticationStrategy.java#L67) clears an existing pre-login token and arranges deferred access to a new one. Render fresh forms after login. An old tab may need to reload. [Observe token masking and cross-session rejection](05-csrf.md).

## 5. Flow, submission and session have different identities

Consider two tabs in the same browser profile. Both send cookie A. The first is signing in for a personal page, the second has a different pending destination. The standard [HttpSessionRequestCache](https://github.com/spring-projects/spring-security/blob/7.2.0/web/src/main/java/org/springframework/security/web/savedrequest/HttpSessionRequestCache.java#L60) uses one configured attribute name. A later saved request can replace an earlier one. [SavedRequestAwareAuthenticationSuccessHandler](https://github.com/spring-projects/spring-security/blob/7.2.0/web/src/main/java/org/springframework/security/web/authentication/SavedRequestAwareAuthenticationSuccessHandler.java#L67) can then redirect to the wrong tab's destination.

For Phase 06, leave general request caching off. A browser entry point records a small allowlisted destination in a bounded map inside the session. A direct login has a fixed home destination. Generate an unpredictable reference per flow and bind it to that session, the trusted destination, the original start time and a separate server-generated correlation UUID. Require the reference on POST alongside CSRF. Do not take a redirect URL, client ID or account type from a hidden field. Never replay a form POST or save a raw password request.

| Value | Example | Lifetime |
|---|---|---|
| Session identifier | A becomes B | Changes on authentication. Shared by tabs. Never written to audit. |
| Flow reference | F1 or F2 | One pending form, secret, short-lived, invalid outside its browser session. |
| Correlation ID | C1 | Safe internal join across submissions of F1. Never authorizes anything. |
| Login attempt ID | P1 then P2 | New for each admitted password submission, even after a retry in F1. |
| Mofatesh correlation ID | Separate identification attempt | Used by the later enrollment flow. It cannot grant a browser login. |

Example history following a wrong password, a correct retry and one page view:

| Browser operation | LOGIN_ATTEMPT | LOGIN_SESSION_RESULT |
|---|---|---|
| Open login form F1 | No row | No row |
| Submit wrong password | P1, C1, FAILURE | No row |
| Retry successfully within F1 | P2, C1, SUCCESS | P2, SAVED |
| Visit protected page with B | No new row | No new row |

On an ordinary credential failure, release the claim and show the same generic response for unknown, blocked and invalid credentials. Keep the flow only until its original deadline. Do not keep the password or an authentication exception in the session. System failures use a generic retryable response, with no silent fallback to a different flow.

## 6. Two tabs and concurrent requests

The servlet container protects its internal attribute collection. A multi-step operation on a mutable object stored in an attribute still needs application-level coordination. Two requests can use the same session at once. See [Tomcat’s session implementation](https://github.com/apache/tomcat/blob/11.0.27/java/org/apache/catalina/session/StandardSession.java) and the Jakarta Servlet 6.1 specification’s discussion of session threading issues.

1. Tab A and tab B receive independent flows. Atomically claim one submission for this browser. A second simultaneous POST gets a retry or restart response before invoking the provider. Do not hold a session monitor during password hashing or Oracle I/O.
2. Keep the claim tied to the same session generation. If the flow expires, is cancelled or the session is invalidated during verification, the result must not resurrect it. Only the owner of the valid claim may complete the transition.
3. During completion, mark the browser state pending. Check the original binding, rotate the ID and save the minimal context. A request that arrived under the old identifier, or while completion was pending, must not inherit the new authentication through deferred loading. Check the incoming session generation and completion state before exposing a restored identity. Checking only at the end of MVC is too late.
4. Commit the [session result](../phases/06-browser-sessions.md#3-what-is-atomic-and-what-cannot-be-atomic), then mark the new generation usable. Consume the winning flow once. In Phase 06, invalidate other stale sign-in forms and require a fresh navigation. Never let a delayed POST replace the current principal. Later validated OAuth continuations must retain their own destination and undergo a new eligibility check before resumption.
5. On a failure after proof, invalidate incomplete session state and clear both request and holder context. Cover failures in the strategy and repository too. A success handler alone cannot observe failures that occur before it runs. The filter catches AuthenticationException, while an unexpected runtime exception from storage needs independent cleanup.

Two tabs generally share one signed-in identity. Two separate browsers or devices can have separate sessions for the same account. There is no single-session limit in this proposal. A logout on device one should leave device two usable. Suspension or an account-wide cutoff should affect both.

## 7. Timeouts, fresh evidence and logout

**Use separate clocks for separate requirements.** Boot 4.2.0's servlet session metadata defaults to a 30-minute idle timeout and disabled persistence. Our proposed values are explicit overrides. Tomcat tracks session inactivity, while the application must enforce the absolute deadline. An idle timer can be extended by background requests that touch the session. It does not measure human activity.

| Event | Decision under proposed policy |
|---|---|
| 09:00 form opened, 09:05 first submission | The five-minute flow has expired even if the anonymous session is still present. Start again. |
| 09:02 password proof, 09:10 latest access, then silence until 09:25 | The 15-minute idle limit has been reached. Require a new login. |
| 09:02 password proof and regular activity through 17:02 | Eight hours since proof. Reject reuse even if the last page view was one minute ago. |
| Account suspended at 09:07, protected request at 09:08 | Reject and invalidate before serving the page, regardless of timeout. |
| Another device enters five wrong passwords | Temporary password lockout protects future attempts. Existing valid sessions remain usable under the Phase 05 policy. |
| Process restarts with a cookie still present | The new process cannot resolve that cookie. A protected GET starts a new flow. A stale credential POST must start over. |

The [Phase 05 principal](../../dezhban-authentication/src/main/java/com/khesam/authentication/api/PasswordPrincipal.java) uses the **attempt start** as authenticatedAt. Reuse that timestamp. Do not reset it on every GET, use the anonymous session's creation time, or substitute the password hash upgrade date.

For each protected use, verify that the context represents the expected account population and method. Re-read the current account and check the stable subject, enabled state and [NOT_BEFORE rule](../../dezhban-identity/src/main/java/com/khesam/identity/api/AccountView.java). Proof earlier than the cutoff is stale. Confirm the original registration still belongs to this user and is active. Reject missing or revoked evidence. A valid mobile password session can never authorize a Sokan hardware-only route. If Oracle is unavailable, deny protected work with a service error. A session cache cannot prove freshness during an outage.

This adds reads to protected requests. Start with correctness and measure latency. An account can change after a request-level check, so a later high-risk operation such as issuing a grant needs its own final check within the relevant transaction. Request filtering cannot cancel work already committed.

**Logout.** Render a POST form with a fresh CSRF token. [LogoutFilter](https://github.com/spring-projects/spring-security/blob/7.2.0/web/src/main/java/org/springframework/security/web/authentication/logout/LogoutFilter.java) handles a matching request before the authorization filter. [SecurityContextLogoutHandler](https://github.com/spring-projects/spring-security/blob/7.2.0/web/src/main/java/org/springframework/security/web/authentication/logout/SecurityContextLogoutHandler.java#L71) invalidates the HttpSession and clears security state. Also expire the named cookie using matching path, host and Secure policy. A GET must never perform logout. Make the landing page public and local. Replaying a captured, now-invalid cookie must not restore access.

## 8. Where OAuth and the native mobile app fit

Phase 06 proves browser login locally. In the later authorization phase, the first-party mobile app will open the system browser to Dezhban's authorization endpoint using Authorization Code with PKCE. The browser may already have a Dezhban cookie from another sign-in. Dezhban evaluates its freshness, account type and authentication method against the validated client's requirements. This is how browser single sign-on becomes possible.

If login is necessary, save only the validated authorization continuation per flow. After login return to Dezhban's authorization processing, where client eligibility, redirect URI, scope, consent and PKCE requirements are enforced. The password success handler never generates an authorization code or redirects directly to an arbitrary app URL. See the [client attribution proposal](../phases/05-login-protection.md#which-client-initiated-this-login) and [Spring's 7.2.0 authorization endpoint filter](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/web/OAuth2AuthorizationEndpointFilter.java#L490).

| Artifact | Holder and purpose |
|---|---|
| Dezhban session cookie | Browser presents it only to Dezhban. The native app does not extract it or send it to APIs. |
| OAuth state | The client correlates the callback to its authorization request. This is separate from the login form's CSRF token. |
| Authorization code and PKCE verifier | The app receives the short-lived code through its registered redirect and supplies the original verifier at the token endpoint. |
| Access token | The app presents it to the intended resource server. Browser session invalidation alone does not revoke it. |
| Refresh token, if issued | A separate grant policy governs renewal, expiry and revocation. Signing out of the app and ending the browser's SSO session need explicit coordination. |

Do not couple access token lifetime to HttpSession timeout. A server restart can end browser SSO while a previously issued token remains usable. Future logout requirements must specify which sessions, grants and tokens are affected. Read [RFC 8252, external user agents](https://www.rfc-editor.org/rfc/rfc8252#section-4.1) and [RFC 9700, authorization code protection](https://www.rfc-editor.org/rfc/rfc9700#section-2.1.1).

### What three million mobile accounts mean for sessions

A signed-in mobile app can continue to use a valid access token after the system browser's session expires. A token renewal can prompt a new browser visit. In particular, the [Spring Security 7.2.0 refresh-token generator](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/token/OAuth2RefreshTokenGenerator.java#L55) skips refresh-token issuance for public Authorization Code clients using client authentication method NONE. Measure how often apps actually return to the authorization endpoint. A session reused for SSO can extend the idle clock even if no new password is submitted.

The [session capacity assessment](../phases/06-session-capacity.md) works through the difference between 5,000 people using the app, 5,000 resident sessions and 5,000 new sessions per minute. It also explains why moving to Redis would change the point at which the application can reliably record a SAVED session result.

## 9. Implementation map and tests

These are proposed responsibilities for review. Existing Spring components should perform standard work. The Dezhban-specific parts are flow ownership, current evidence checks, minimal saved state and the audit boundary.

| Proposed location under com.khesam | Responsibility |
|---|---|
| server.config.BrowserSecurityConfiguration | Higher-priority, narrowly scoped browser chain. Register the existing provider, form filter, session policy, CSRF, handlers and POST-only logout. Preserve the [fallback](../../dezhban-server/src/main/java/com/khesam/server/config/SecurityConfiguration.java). |
| server.web.LoginController | Render local login and signed-in pages. No credential processing in MVC. |
| server.security.browser.LoginFlowStore and LoginAdmissionFilter | Session-owned flow state, deadlines, claim and generation checks, bounded throttling before verification and trusted LoginContext construction. |
| server.security.browser.BrowserSecurityContextRepository | Delegate standard storage. Save minimal authentication, check actual persistence and gate pending or stale loads. |
| server.security.browser.SessionEvidenceGuard | Check current account, subject, method, registration and absolute lifetime before protected use through feature APIs. |
| server.security.browser.BrowserLoginCompletion | Coordinate success, failure and exceptional cleanup, session-result audit and safe local redirect. Cover strategy and save failures outside the success handler. |
| authentication.api.SessionResults, authentication.application.SessionResultService | Record the narrow audit outcome from a trusted proof. Keep servlet types out of the feature module. |
| authentication.data.entity.LoginSessionResultEntity and authentication.data.repository.SessionResultStore | Append a single immutable child row in its own transaction. No runtime read permission on credential history. |

**Debugger path after approval.** Stop at the form filter, then ProviderManager, PasswordAuthenticationProvider, PasswordLogin.record, the session strategy, the context repository and the success handler. Follow the subsequent GET through SecurityContextHolderFilter and the evidence guard. Inspect object types and boolean conditions using synthetic accounts. Avoid displaying secrets in recorded debugger output.

**Acceptance tests to add after approval**

- Measure retained anonymous and authenticated sessions under synthetic sustained and burst traffic. Exercise new-session rejection at the configured limit, expiry and recovery. In the OAuth phases confirm that JWT-only API traffic does not create or refresh browser sessions.

- MockMvc tests for the first matching chain, missing and cross-session CSRF tokens, invalid flow references, generic credential errors and safe redirect selection. Retain the unrelated-route checks from [SecurityBaselineTest](../../dezhban-server/src/test/java/com/khesam/SecurityBaselineTest.java).
- Real embedded Tomcat over HTTPS with a cookie jar. Prove the cookie attributes, rotation, rejection of A, reuse of B without credentials, invalidation on logout and loss after restart. MockHttpSession alone cannot prove these transport behaviors.
- Controlled clock and concurrency tests for both timeout boundaries, two tabs, simultaneous submissions, expiry during password verification, an old in-flight request after rotation and logout racing with reuse.
- Oracle tests for exact parent and child outcomes, one insert per successful browser proof, denied runtime mutation, audit failure after a silent rehash, cutoff changes, revocation and no login history on page reuse. Start from [OraclePasswordIT](../../dezhban-server/src/test/java/com/khesam/authentication/application/OraclePasswordIT.java).
- Failure injection before context save, after save but before audit commit, and after commit but before the redirect reaches the browser. Confirm that ambiguous delivery cannot grant access through a pending session or rewrite credential history.

**Further reading** · [Spring Security 7.2.0 session management](https://github.com/spring-projects/spring-security/blob/7.2.0/docs/modules/ROOT/pages/servlet/authentication/session-management.adoc) · [Servlet HttpSession](https://github.com/apache/tomcat/blob/11.0.27/java/jakarta/servlet/http/HttpSession.java) · [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
