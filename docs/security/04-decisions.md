# 03.4 · Who chose 302, 401 or 403?

[Phase 03](../phases/03-security.md) · [Previous · Context](03-security-context.md) · [Next · CSRF](05-csrf.md)

Start with [sameMissingIdentityDifferentEntryPoints](../../dezhban-server/src/test/java/com/khesam/server/config/SecurityLabTest.java#L125). Both GETs lack credentials. Both reach the authorization rule. The API asks for credentials with a 401 while the browser is sent to a sign-in destination with a 302. The difference is a policy choice made by the selected chain.

## Separate the access decision from the HTTP response

[AuthorizationFilter](https://github.com/spring-projects/spring-security/blob/7.2.0/web/src/main/java/org/springframework/security/web/access/intercept/AuthorizationFilter.java#L96) asks the authorization manager for a decision. A negative decision raises an authorization exception. Earlier in the stack [ExceptionTranslationFilter](https://github.com/spring-projects/spring-security/blob/7.2.0/web/src/main/java/org/springframework/security/web/access/ExceptionTranslationFilter.java#L123) wrapped the downstream call in a try block. It inspects security exceptions as control returns.

```mermaid
flowchart TD
    A[Downstream exception] --> B{Exception type}
    B -->|AuthenticationException| E[Start authentication]
    B -->|AccessDeniedException| C{Anonymous or remember-me?}
    C -->|Yes| E
    C -->|No| D[AccessDeniedHandler]
    E --> F[Empty context and ask request cache to save]
    F --> G[AuthenticationEntryPoint]
    G --> H[API challenge or browser redirect or fallback status]
```

Break at [handleAccessDeniedException](https://github.com/spring-projects/spring-security/blob/7.2.0/web/src/main/java/org/springframework/security/web/access/ExceptionTranslationFilter.java#L188). Inspect `authentication` before [sendStartAuthentication](https://github.com/spring-projects/spring-security/blob/7.2.0/web/src/main/java/org/springframework/security/web/access/ExceptionTranslationFilter.java#L214) replaces the context. Step into the configured entry point and compare the resulting headers.

| Experiment | Last useful evidence | Response |
|---|---|---|
| [No Basic header](../../dezhban-server/src/test/java/com/khesam/server/config/SecurityLabTest.java#L126) | API marker, anonymous denial, [Basic entry point](https://github.com/spring-projects/spring-security/blob/7.2.0/web/src/main/java/org/springframework/security/web/authentication/www/BasicAuthenticationEntryPoint.java#L62) | 401 and `WWW-Authenticate: Basic realm="lab", charset="UTF-8"` |
| [Browser without a principal](../../dezhban-server/src/test/java/com/khesam/server/config/SecurityLabTest.java#L130) | Browser marker, [login entry point](https://github.com/spring-projects/spring-security/blob/7.2.0/web/src/main/java/org/springframework/security/web/authentication/LoginUrlAuthenticationEntryPoint.java#L188) | 302 and relative `Location: /lab/sign-in` |
| [Incorrect password](../../dezhban-server/src/test/java/com/khesam/server/config/SecurityLabTest.java#L149) | No marker, failure during Basic authentication | 401 |
| [Admin without notes.read](../../dezhban-server/src/test/java/com/khesam/server/config/SecurityLabTest.java#L156) | API marker, authenticated denial | 403 |
| [Production anonymous GET](../../dezhban-server/src/test/java/com/khesam/SecurityBaselineTest.java#L58) | [Explicit status entry point](../../dezhban-server/src/main/java/com/khesam/server/config/SecurityConfiguration.java#L32) | 403 with no challenge or redirect |

The incorrect password takes a different path from the absent header. With no credentials the Basic filter continues. With rejected credentials it [invokes an entry point itself](https://github.com/spring-projects/spring-security/blob/7.2.0/web/src/main/java/org/springframework/security/web/authentication/www/BasicAuthenticationFilter.java#L242) before exception translation has entered the stack. A breakpoint only in the translation filter will miss this 401.

The simulated administrator has `ROLE_ADMIN`. The [API rule](../../dezhban-server/src/test/java/com/khesam/server/config/SecurityLab.java#L58) looks for the exact authority `notes.read`. No role hierarchy or permission mapping confers it here. Using [a simulated principal](../../dezhban-server/src/test/java/com/khesam/server/config/SecurityLabTest.java#L157) isolates authorization from password verification. Later, the permission model must explicitly map entitlements to allowable scopes.

## A saved destination is separate from a saved identity

Debug [the request cache test](../../dezhban-server/src/test/java/com/khesam/server/config/SecurityLabTest.java#L138). The API's [NullRequestCache](../../dezhban-server/src/test/java/com/khesam/server/config/SecurityLab.java#L55) discards the save operation. That GET finishes with no session. The browser chain keeps the default session request cache. Retrieve the saved GET with `getRequest` and inspect its redirect URL. A session can now exist while the user is still anonymous. The [sign-in destination](../../dezhban-server/src/test/java/com/khesam/server/config/LabController.java#L27) is a public stub so following the redirect succeeds without a loop.

Three pieces of state will meet in the authorization code flow. The request cache can resume a browser request after login. The context repository can restore the authenticated user. Spring Authorization Server separately validates the OAuth client, redirect URI and protocol parameters before granting access. A saved destination supplies no grant or proof of client ownership. Never use a caller-supplied return URL as an unrestricted post-login redirect.

**Framework reading** · [Exception handling in the servlet architecture](https://github.com/spring-projects/spring-security/blob/7.2.0/docs/modules/ROOT/pages/servlet/architecture.adoc) · [HTTP Basic](https://github.com/spring-projects/spring-security/blob/7.2.0/docs/modules/ROOT/pages/servlet/authentication/passwords/basic.adoc) · [Authorization rules](https://github.com/spring-projects/spring-security/blob/7.2.0/docs/modules/ROOT/pages/servlet/authorization/authorize-http-requests.adoc)
