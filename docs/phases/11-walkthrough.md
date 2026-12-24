# Phase 11 · Follow one authorization request through Spring Security

Imagine a mobile client asking for permission to read an account. Dezhban can recognize the application registration, successfully sign in the customer, and still deny that request. Each decision answers a different question. In this lab you can observe all three before introducing a code, token or consent record.

The [approved design](11-authorization-server.md) keeps the Oracle schema unchanged. Only the opt-in lab exposes HTTPS GET /oauth2/authorize. Every redirect stays on Dezhban. The last page reports a local decision. The app receives nothing. Keep this profile out of production.

## 1. Run the journey

Use Java 25 with the versions managed by [the parent POM](../../pom.xml). Start with [AuthorizationLabTest](../../dezhban-server/src/test/java/com/khesam/AuthorizationLabTest.java). It exercises the real Spring Security 7.2 filter chain using a synthetic registration and observes the grant and token boundaries. No Oracle service or signing key is needed.

```sh
mvn -pl dezhban-server -am -Dtest=AuthorizationLabTest,BrowserFlowTest,SecurityBaselineTest -Dsurefire.failIfNoSpecifiedTests=false test
```

For the complete exercise use a [disposable Oracle PDB](../../README.md#3-run-the-oracle-integration-test) with the existing Phase 10A privileges. The tests commit synthetic identities, assignments and clients. [OracleAuthorizationIT](../../dezhban-server/src/test/java/com/khesam/server/security/browser/OracleAuthorizationIT.java) starts a TLS server, verifies the test certificate and uses independent cookie jars with redirects disabled. The [fixture](../../dezhban-server/src/test/java/com/khesam/server/security/browser/AuthorizationFixture.java) uses an owner connection for setup only. Login, authorization and access reads use the normal restricted account.

```sh
mvn -pl dezhban-server -am -Poracle-it -Dit.test=OracleAuthorizationIT,OracleWebAuthnIT,OracleHardwareIT verify
```

For manual testing, follow [the existing TLS setup](06-walkthrough.md) and [client publishing guide](10-walkthrough.md). Supply the runtime database connection, audit directory and trusted development keystore. Start the server at the root context. The issuer is an explicit HTTPS origin with no trailing slash, path, credentials, query or fragment. Use the same hostname and port in the browser. The lab expects direct TLS and keeps forwarded headers untrusted.

```sh
export DEZHBAN_AUTHORIZATION_ISSUER=https://localhost:8443
java -jar dezhban-server/target/dezhban-server-0.1.0-SNAPSHOT.jar --spring.profiles.active=authorization-lab
```

For an active FIRST_PARTY_MOBILE client, substitute its exact ID, registered callback and a delegated scope in this sample. The fixed state and RFC 7636 example challenge are for the isolated lab only. Real clients generate fresh, unpredictable state and a fresh verifier per transaction. Keep the verifier on the client until the later exchange.

```text
https://localhost:8443/oauth2/authorize?response_type=code&client_id=mobile-lab&redirect_uri=https%3A%2F%2Fapp.example.org%2Fcallback&scope=accounts.read&state=lab-only&code_challenge_method=S256&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM
```

Use a synthetic mobile account. Confirm that the page shows the registered ID. Try a wrong password once and then a correct one. If the role satisfies every scope requirement, expect **Delegation checks passed**. Reload the result and expect HTTP 409. With a still-valid session, begin another authorization request to observe reuse. To end the session, use the logout form at /account or /sokan/account.

## 2. Trace the filters

Spring Security's [FilterChainProxy](https://docs.spring.io/spring-security/reference/7.2/servlet/architecture.html) picks the first matching chain for each request. The number in @Order determines chain priority. It does not determine the position of individual filters inside the chain.

| HTTP request | Chain | Debugger stop |
|---|---|---|
| GET /oauth2/authorize | Lab, order 5 | [AuthorizationServerConfiguration](../../dezhban-server/src/main/java/com/khesam/server/config/AuthorizationServerConfiguration.java) and [AuthorizationRequestPolicy](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/AuthorizationRequestPolicy.java) |
| GET /authorization/login?flow=… | Browser, order 10 | [AuthorizationLabController.login](../../dezhban-server/src/main/java/com/khesam/server/web/AuthorizationLabController.java) |
| POST /login, /webauthn/login or /sokan/login | Browser, order 10 | [LoginAdmissionFilter](../../dezhban-server/src/main/java/com/khesam/server/security/browser/LoginAdmissionFilter.java) then [BrowserLoginCompletion](../../dezhban-server/src/main/java/com/khesam/server/security/browser/BrowserLoginCompletion.java) |
| GET /authorization/result?flow=… | Browser, order 10 | [LoginFlowStore.consume](../../dezhban-server/src/main/java/com/khesam/server/security/browser/LoginFlowStore.java) and [DelegationDecision.permits](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/DelegationDecision.java) |
| POST /oauth2/token and other unexposed endpoints | [Fallback](../../dezhban-server/src/main/java/com/khesam/server/config/SecurityConfiguration.java) | Stateless denial, even with a valid browser session |

The outer matcher is deliberately narrower than SAS's aggregate endpoints matcher. The lab enables exactly one protocol GET. Login POSTs retain CSRF protection. No Spring request cache saves URLs for replay. A generic saved request can contain sensitive query parameters and a single last-request slot is ambiguous across tabs.

### A. What is validated before login?

The admission filter bounds the raw query to 8 KiB, checks the seven explicit parameter names and rejects duplicates and unsupported fields. The container's own header limit can be smaller. The lab accepts one to 32 distinct scopes, state up to 512 characters, an explicit callback and a canonical S256 challenge. A 43-character base64url challenge encodes the 32-byte digest. Checking this shape cannot establish who holds the verifier.

In [Spring's 7.2 configurer](https://github.com/spring-projects/spring-security/blob/7.2.0/config/src/main/java/org/springframework/security/config/annotation/web/configurers/oauth2/server/authorization/OAuth2AuthorizationEndpointConfigurer.java#L316), find the pre-validation filter installed before AbstractPreAuthenticatedProcessingFilter. Follow [Spring's request conversion](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/web/authentication/OAuth2AuthorizationCodeRequestAuthenticationConverter.java) into [the authorization endpoint](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/web/OAuth2AuthorizationEndpointFilter.java#L483). The ordinary code path resolves the registration and checks the grant. Supplying a custom validator replaces the default redirect and scope validator, so Dezhban explicitly calls it first. Spring also checks PKCE and prompt. The lab excludes request_uri because it takes a different path.

[DezhbanRegisteredClients](../../dezhban-clients/src/main/java/com/khesam/clients/security/DezhbanRegisteredClients.java) adds two typed values to the in-memory Spring client settings, the registration version and category. They come from the same [Oracle statement](../../dezhban-clients/src/main/resources/clients/registration.sql) as the redirects and scopes. There is no new JSON column, second registration lookup during initial validation or session copy of the complete registered client. This matters for confidential clients because the protocol object can carry a secret verifier.

### B. Where does the redirect get its client ID?

At [AuthorizationInteractionFilter](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/AuthorizationInteractionFilter.java), inspect the request attribute named by OAuth2AuthorizationCodeRequestAuthenticationToken. Spring sets isValidated after its pre-validation checks and removes the attribute when the chain unwinds. The token details hold a small [AuthorizationFlow](../../dezhban-server/src/main/java/com/khesam/server/security/browser/AuthorizationFlow.java) prepared by our validator. Missing validation or missing details stops the flow. Verify this integration on every framework upgrade.

The browser receives only a local path with a random form reference. The server associates each form with the public client ID, registration UUID, category, revision, exact callback, requested scopes, timestamps and a separate correlation ID. It discards state and PKCE challenge after validation because this phase never redirects to a client. Phase 12 must protect both across the browser return and bind the challenge to a single-use code.

The handler deliberately ends the request before AuthorizationFilter. The chain denies fallthrough before Spring's code-issuing endpoint filter. A success handler would run after the provider's work. The lab additionally refuses grant writes and token generation. These barriers apply to existing sessions too.

### C. How does login survive a session ID change?

Open two authorization requests in one browser. Each form has its own reference. The context lives on the server in a bounded map. By default five forms can coexist for five minutes. POST /authorization/cancel requires CSRF and removes only the chosen unclaimed form. A retry preserves the client and correlation ID, while the authentication service assigns a new attempt ID. An extra client_id in the POST has no authority. The [Oracle test](../../dezhban-server/src/test/java/com/khesam/server/security/browser/OracleAuthorizationIT.java) deliberately submits a conflicting value.

[The browser chain](../../dezhban-server/src/main/java/com/khesam/server/config/BrowserSecurityConfiguration.java) claims the form, rechecks the registration and passes LoginContext to the selected provider. For password login, follow [PasswordAuthenticationProvider](../../dezhban-authentication/src/main/java/com/khesam/authentication/security/PasswordAuthenticationProvider.java) into [PasswordLogin](../../dezhban-authentication/src/main/java/com/khesam/authentication/application/PasswordLogin.java). LOGIN_ATTEMPT records that decision. LOGIN_SESSION_RESULT separately records context persistence. A successful password check can survive a failed session save.

Spring rotates the session ID while keeping the session's attributes. After CSRF renewal, explicit context saving, evidence validation and successful audit publication, the winner moves to one result slot bound to its attempt ID and original expiry. Sibling forms are discarded. No database or certificate lookup runs inside that transition's monitor. The result is spent before live policy checks, so denial and timeout cannot make it reusable. A second request while a result is pending must finish that result or wait for expiry.

The [WebAuthn page](../../dezhban-server/src/main/resources/browser/device.html) and [Sokan page](../../dezhban-server/src/main/resources/browser/sokan.html) use a normal final form submission in this lab. A fetch following the 303 would consume the result before the next browser navigation. The WebAuthn submission creates a separate form containing only the assertion, flow and CSRF fields. Device-bound native signing remains separate and cannot authorize a browser session here.

### D. Why can a signed-in user be denied?

A compatible existing session skips form creation. Its published attempt still has to match. The local result rechecks the [factor and account evidence](../../dezhban-server/src/main/java/com/khesam/server/security/browser/SessionEvidenceGuard.java) through [BrowserAccess](../../dezhban-server/src/main/java/com/khesam/server/security/browser/BrowserAccess.java). The request and proof must satisfy the current client cutoff. Client revision, category, callback and scope checks are repeated. [ClientPolicy](../../dezhban-clients/src/main/java/com/khesam/clients/api/ClientPolicy.java) requires every requested scope to be permitted by the client and eligible for the user. Nothing silently enlarges or trims the requested set.

A mobile session cannot authorize Sokan. Enable the separate hardware profile only with the [required trust configuration](08-walkthrough.md). Application providers use client_credentials in a later token flow. Partner clients and consent-required registrations remain closed. Reusing an eligible session creates no extra login audit row and cannot count as a fresh password for enrolling another phone.

## 3. Verification and limits

The Phase 11 reference run of `mvn -Poracle-it clean verify` passed 123 ordinary tests and 63 Oracle integration tests, with no skips. It used JDK 25.0.5, Spring Boot 4.2.0, Spring Security 7.2.0 and Oracle Free 23.26.4. Liquibase reported all 106 changesets previously applied and zero pending. Repeat the run against a disposable Oracle 19c PDB before deployment. The TLS tests drive HTTP directly. The browser scripts passed syntax checks. Interactive browser and physical authenticator testing remain separate acceptance work.

- [Default deployment tests](../../dezhban-server/src/test/java/com/khesam/SecurityBaselineTest.java) check the two ordinary chains. [Lab tests](../../dezhban-server/src/test/java/com/khesam/AuthorizationLabTest.java) inspect the third chain, local errors, prohibited inputs and untouched grant and token collaborators.
- [BrowserFlowTest](../../dezhban-server/src/test/java/com/khesam/server/security/browser/BrowserFlowTest.java) exercises expiry, failed saves, competing claims and concurrent result consumption. [OracleBrowserIT](../../dezhban-server/src/test/java/com/khesam/server/security/browser/OracleBrowserIT.java) checks actual rotation, restart and audit failures.
- [OracleWebAuthnIT](../../dezhban-server/src/test/java/com/khesam/server/security/browser/OracleWebAuthnIT.java) and [OracleHardwareIT](../../dezhban-server/src/test/java/com/khesam/server/security/browser/OracleHardwareIT.java) exercise real filter submissions with synthetic devices. They do not certify a vendor bridge or physical authenticator.

Keep access logs, proxies and tracing tools from recording query strings, cookies or submitted credentials. Preserve direct TLS, no-store, no-referrer and the explicit issuer. Disable the lab profile to remove the lab routes. No schema reversal is required. Review the [security context lifecycle](https://docs.spring.io/spring-security/reference/7.2/servlet/authentication/persistence.html), [PKCE](https://www.rfc-editor.org/rfc/rfc7636), [native browser use](https://www.rfc-editor.org/rfc/rfc8252) and [OAuth security best practice](https://www.rfc-editor.org/rfc/rfc9700) before the next phase.
