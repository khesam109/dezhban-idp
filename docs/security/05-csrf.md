# 03.5 · Diagnose two different 403 responses

[Phase 03 and focused run command](../phases/03-security.md) · [Previous · Decisions](04-decisions.md)

Suppose a browser already holds a login cookie for Dezhban. Another site can submit an HTML form to a Dezhban URL. Depending on cookie rules, the browser may attach the session cookie automatically. Being unable to read the response does little good if the write has already happened. This is the problem cross-site request forgery protection addresses.

## Run the experiment

Place breakpoints in [CsrfFilter](https://github.com/spring-projects/spring-security/blob/7.2.0/web/src/main/java/org/springframework/security/web/csrf/CsrfFilter.java#L109), [the lab marker](../../dezhban-server/src/test/java/com/khesam/server/config/SecurityLab.java#L92), [AuthorizationFilter](https://github.com/spring-projects/spring-security/blob/7.2.0/web/src/main/java/org/springframework/security/web/access/intercept/AuthorizationFilter.java#L96), [the browser denial handler](../../dezhban-server/src/test/java/com/khesam/server/config/SecurityLab.java#L72) and [the write handler](../../dezhban-server/src/test/java/com/khesam/server/config/LabController.java#L38). Restrict breakpoints to POST requests where possible. The setup GETs visit the filters too.

| POST to `/lab/write` | Marker | Evidence at the denial handler | MVC result |
|---|---|---|---|
| [Writer, fresh request without a token](../../dezhban-server/src/test/java/com/khesam/server/config/SecurityLabTest.java#L164) | Absent | `MissingCsrfTokenException` | No dispatch, 403 |
| [Caller lacking write authority, correct token](../../dezhban-server/src/test/java/com/khesam/server/config/SecurityLabTest.java#L178) | browser | `AuthorizationDeniedException` | No dispatch, 403 |
| [Writer, same session and correct token](../../dezhban-server/src/test/java/com/khesam/server/config/SecurityLabTest.java#L182) | browser | No denial | `Write reached MVC`, 200 |
| [Writer, token copied from another session](../../dezhban-server/src/test/java/com/khesam/server/config/SecurityLabTest.java#L188) | Absent | `InvalidCsrfTokenException` | No dispatch, 403 |

**Answer to the opening puzzle** · Only the second of the two denied requests reached authorization. Neither reached MVC. The CSRF filter can [use the configured handler](https://github.com/spring-projects/spring-security/blob/7.2.0/config/src/main/java/org/springframework/security/config/annotation/web/configurers/CsrfConfigurer.java#L255) directly and return. The authorization denial instead unwinds through exception translation. Compare the call stacks at the shared handler. The lab records only the exception class in a request attribute, keeping the response free of internal details.

## Follow one token through the round trip

1. [GET /lab/token](../../dezhban-server/src/test/java/com/khesam/server/config/LabController.java#L22) reads the deferred token. Default protection skips validation for GET, HEAD, OPTIONS and TRACE, so application operations on those methods must be safe. Accessing the token materializes it and creates session state when necessary.
2. Spring stores the expected token in the session. The [XOR handler](https://github.com/spring-projects/spring-security/blob/7.2.0/web/src/main/java/org/springframework/security/web/csrf/XorCsrfTokenRequestAttributeHandler.java#L59) exposes a randomized, masked representation to mitigate compression side channels. Different masked strings can represent the same underlying secret.
3. [The test](../../dezhban-server/src/test/java/com/khesam/server/config/SecurityLabTest.java#L174) carries the same mock session and sends the exposed value in the form parameter `_csrf`. The filter resolves the submitted value and checks it against the repository value with a constant-time comparison. The simulated user provides independent authentication evidence for the authorization step.
4. The second POST succeeds with the same token once the writer has `notes.write`. This demonstrates why a CSRF token cannot provide single-use challenge semantics for enrollment, WebAuthn or a signed hardware challenge.

The exception names deserve care. On a mismatch, inspect `deferredCsrfToken.isGenerated()` **after** Spring resolves the expected token. A freshly generated expectation produces the missing-token branch. With an existing expectation, even an omitted form field can produce the invalid-token branch. Look at session continuity before blaming the form.

## Apply the right control

- **CSRF** protects unsafe requests when the browser supplies credentials automatically. Keep it enabled for browser login, enrollment and logout. The [production logout regression](../../dezhban-server/src/test/java/com/khesam/SecurityBaselineTest.java#L74) uses Spring's test helper to get past this check. The lab exercises the actual round trip because token persistence is the subject of the experiment.
- **CORS** controls cross-origin script access and can require a preflight. A simple form submission can reach the server without a preflight. For an allowed cross-origin API, process CORS before authentication because preflight requests generally lack cookies.
- **Cookie policy** limits where browsers send cookies. Secure restricts transport, HttpOnly limits script access and SameSite reduces cross-site attachment. Two origins on the same site can still be distinct trust boundaries. Test real browser behavior and OAuth navigation in the session phase. MockMvc does not implement a browser cookie engine.

When protocol endpoints arrive, review each endpoint's credentials and Spring Authorization Server's matcher configuration. PKCE binds a code exchange to the verifier. That protection does not secure an unrelated password-setting form. Keep any necessary exemptions narrowly scoped.

**Framework reading** · [CSRF and deferred tokens](https://github.com/spring-projects/spring-security/blob/7.2.0/docs/modules/ROOT/pages/servlet/exploits/csrf.adoc) · [MockMvc CSRF helper](https://github.com/spring-projects/spring-security/blob/7.2.0/docs/modules/ROOT/pages/servlet/test/mockmvc/csrf.adoc) · [CORS integration](https://github.com/spring-projects/spring-security/blob/7.2.0/docs/modules/ROOT/pages/servlet/integrations/cors.adoc)
