# Phase 14 · Resource server lab

**Database and architecture proposal for review.** This branch contains documentation only. Phase 13 already implements [online introspection and revocation](13-walkthrough.md). Phase 14 would introduce the **API that asks Dezhban about a bearer token**.

## 1. Database decision

**Keep the Oracle 19c schema unchanged. Give the lab no database account or access to DEZHBAN.** The lab will run without a JDBC driver, JPA, Liquibase, Redis or a session store. There are no new tables, indexes, constraints, sequences, grants, DDL scripts or XML changesets to approve.

| Fact | Owner and proposed treatment |
|---|---|
| API identity | Use one new, expiring lab credential in the existing [OAUTH_INTROSPECTOR](../../dezhban-clients/src/main/resources/db/changelog/clients/013-introspectors/sql/01-table.sql) registry, bound to the exact lab audience. The lab receives the ID and secret through protected configuration. |
| Who may request the lab scopes | Dezhban owns the existing OAuth client, allowed scopes, roles, permissions and assignments. Use a dedicated test mobile registration, synthetic user and a separate test audience. |
| Current token status | Dezhban owns grants, token metadata, original authentication evidence and revocation. The lab receives only the HTTPS introspection response. |
| Bank accounts and transfers | Fixed fictional examples and a transfer preview. No persisted balances, financial identifiers, ledger, funds movement or external bank calls. |
| API decisions | Aggregate operational counts only. Keep bearer tokens, service secrets, customer details, authentication objects and response bodies out of logs and storage. A durable financial audit would require its own design. |

### Existing data needed for a real integration exercise

No schema migration is needed. **Seeding a disposable Dezhban environment is a separate data operation.** The standalone protocol tests can use a local HTTPS test double with no Oracle service. A real two-application test needs the following existing records on the Dezhban side.

1. A synthetic enabled mobile account with an active password and a test role. Define three delegated scopes and link each to an appropriate active permission. [Effective access](../../dezhban-access/src/main/resources/access/effective-access.sql) requires every linked permission. A scope with zero requirements is ineligible.
2. A first-party mobile OAuth registration with Authorization Code, S256 PKCE, an approved test redirect and audience `urn:dezhban:lab:banking`. Permit the three scopes below. Request different subsets during login to test authorization.
3. A separate resource-server credential such as `rs-banking-lab-v1` for that exact audience, provisioned offline through [IntrospectorPublisher](../../dezhban-clients/src/main/java/com/khesam/clients/provisioning/IntrospectorPublisher.java). The API uses its own secret for Basic authentication. The public mobile app never receives it. No client_credentials grant is involved.

Keep fixtures separate from production data and migrations. Any new Oracle fixture DML belongs in dedicated test SQL files. An external test harness or authorized operator owns provisioning and retirement. The API process cannot run those jobs. To retire the lab, disable the API identity, withdraw the test client, retire the test assignments and remove the secret from the lab. Retain Dezhban's history under its existing policy. No schema rollback is needed.

## 2. Application boundary

Add one independently runnable Maven module, **dezhban-resource-server-lab**, under the existing parent. Use Java 25, Boot 4.2.0 and Spring Security 7.2.0. Use a separate process, HTTPS origin, port and configuration. Keep it out of the authorization server's runtime classpath. There is no dependency in either direction between application modules. The lab consumes the existing HTTP contract. No additional Dezhban endpoint is proposed.

```text
Test mobile client ── browser login + code exchange with S256 ──► Dezhban
         │                                                         │
         │ Authorization header with access JWT                     │
         ▼                                                         ▼
Banking API lab ─── HTTPS POST /oauth2/introspect ─────────────► Dezhban ──► Oracle
         │          Basic API credential + token form field
         ▼
Scope checks and synthetic banking operation
```

The mobile customer is the subject, the mobile registration is the issuing client and the banking API is the introspection caller. This distinction explains why a public client can obtain a token while the API keeps its own secret. [Phase 13](13-grant-lifecycle.md#3-who-may-ask-dezhban-about-a-token) already enforces audience isolation.

### Proposed package responsibilities

All names below are proposals within `com.khesam.resourceserverlab`.

| Package and class | Responsibility and dependencies |
|---|---|
| Root · ResourceServerLabApplication | Boot entry point scoped to the lab package. |
| config · BankingApiProperties | Validated configuration for the expected issuer, exact audience, fixed HTTPS introspection endpoint, credential and timeouts. Redact secrets. |
| config · ResourceServerSecurityConfiguration | Spring Security filter chain, method security and a dedicated bounded HTTP client. Wires the introspector and failure handling. |
| security · DezhbanOpaqueTokenIntrospector | Spring OpaqueTokenIntrospector adapter. Enforce the Phase 13 response contract, validate claims against configuration and a clock, and derive authorities from scopes. |
| security · BearerFailureHandler | Spring authentication failure integration. Keep missing or rejected bearer credentials distinct from API credential failures and dependency outages. |
| api · BankingController | Spring MVC routes and small response models. Obtain the authenticated subject from security context and call the service. |
| application · BankingService | Synthetic account and transaction results and transfer previews. Demonstrate method security on a separate proxied bean. No repository or external payment adapter. |

The controller depends on the service. Security and configuration own the protocol integration. A service method receives the validated subject when needed. No request parameter may select another customer's identity. A real banking service would additionally verify account ownership, transaction limits and any required step-up authorization. Scope possession alone cannot authorize a payment.

## 3. Authentication and authorization

| Route | Required OAuth scope | Result |
|---|---|---|
| GET /api/accounts | accounts.read | Fictional accounts for the authenticated subject |
| GET /api/transactions | transactions.read | Fictional transaction list |
| POST /api/transfers | transfers.write | Simulation only, explicitly marked as a preview |

Only the listed path and method combinations are allowed. Use request authorization for the read routes. Require authentication at the transfer route and enforce its scope with method security on the service. This makes the difference between filter-chain and method authorization observable. Deny unlisted routes. Keep the lab bearer-only and stateless, without browser login, session cookies or saved requests. The separate Dezhban browser chain retains its CSRF requirements.

1. Accept one bearer credential in the Authorization header. Reject ambiguous inputs and block token transport in URLs and form fields. Never send the caller's cookies or authorization header upstream.
2. Spring's BearerTokenAuthenticationFilter extracts the bearer and delegates through the authentication manager to OpaqueTokenAuthenticationProvider. The name “opaque” describes how the API treats the token. The JWT stays intact and Dezhban verifies it.
3. Perform one online check for each admitted bearer request. Use a fixed HTTPS destination with certificate and hostname verification, bounded connect and response times, bounded response size, no redirects and no automatic retries. Follow the [Phase 13 admission rules](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/LifecycleAdmissionFilter.java), including a known form body length and no chunked transfer. No local JWT fallback or positive-result cache.
4. Require a well-formed JSON response and a Boolean active flag. For an active result, validate the issuer, single expected audience, Bearer type, subject, issuing client identifier, JTI, issue time, expiry and scope syntax against the [response contract](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/IntrospectionProvider.java). Map only recognized, case-sensitive scope values to SCOPE_ authorities. Use the opaque subject as the principal name. Never trust claims parsed from the submitted JWT by the lab.
5. Apply the route and service rules. A successful check establishes eligibility for this request only. A revocation committed before the next check must prevent the next request. A withdrawal cannot undo an operation already in progress.

### Failure semantics

| Observation | API response |
|---|---|
| Missing bearer or a definitive inactive response, including expiration and revocation | 401 with a Bearer challenge |
| Ambiguous bearer transport | 400 invalid_request |
| Active token lacking the operation's scope | 403 insufficient_scope |
| Dezhban rejects the API's Basic credential, throttles it, times out or returns a service error | 503 with a generic response. Alert the operator. Do not prompt the mobile customer to log in again. |
| Malformed or contradictory active response, including unexpected issuer or audience | Fail closed with 503 and investigate the integration. The normal Phase 13 response to a token for another audience is active false, which maps to 401. |

**Key exercise.** Obtain a token with only accounts.read. The account request succeeds and the transaction request returns 403. Revoke the grant through the existing offline operator. Repeat the same account request with the same unexpired token. Expect 401. With a separate live token, make the introspection service unavailable. Expect 503 and no service invocation. This distinguishes scope denial, token withdrawal and dependency failure.

## 4. Spring Security 7.2 review

The locally resolved 7.2.0 resource-server JAR and Boot 4.2.0 dependency management were inspected for this proposal.

- [BearerTokenAuthenticationFilter](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-resource-server/src/main/java/org/springframework/security/oauth2/server/resource/web/authentication/BearerTokenAuthenticationFilter.java) handles bearer authentication. Keep Spring's filter and provider.
- [OpaqueTokenAuthenticationProvider](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-resource-server/src/main/java/org/springframework/security/oauth2/server/resource/authentication/OpaqueTokenAuthenticationProvider.java) distinguishes BadOpaqueTokenException from OAuth2IntrospectionException. The former becomes InvalidBearerTokenException and the latter becomes AuthenticationServiceException. Verify the external 401 and 503 responses at the HTTP boundary.
- [RestClientOpaqueTokenIntrospector](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-resource-server/src/main/java/org/springframework/security/oauth2/server/resource/introspection/RestClientOpaqueTokenIntrospector.java) is the standard synchronous option. It normalizes some input values, including string active values. The proposed stricter adapter uses Spring RestClient behind the [OpaqueTokenIntrospector interface](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-resource-server/src/main/java/org/springframework/security/oauth2/server/resource/introspection/OpaqueTokenIntrospector.java) so malformed responses stay distinguishable from an explicit inactive result. This adds a small amount of parsing code and contract tests.
- Protocol references include [RFC 7662](https://www.rfc-editor.org/rfc/rfc7662#section-2) and [RFC 6750](https://www.rfc-editor.org/rfc/rfc6750#section-3). The 503 mapping is an application availability policy.

## 5. Acceptance criteria after approval

- Independent startup without a database or Dezhban implementation dependency. Refuse unsafe or incomplete configuration. Verify the lab remains outside the authorization server artifact.
- HTTPS contract tests with a controlled upstream for malformed data, wrong audience, redirects, timeouts, failed API authentication, throttling and token expiry. Verify exact outbound authentication, bounded form transport, no cookie propagation and no sensitive logging.
- Real Dezhban over HTTPS with a disposable test identity and audience. Verify the existing [Phase 13 journey](../../dezhban-server/src/test/java/com/khesam/server/security/browser/NativeLab.java) and the new API agree on token status. Exercise 200, 401, 403 and 503, and verify a repeated request makes a fresh check.
- Verify denial at the service boundary when the transfer scope is missing. Confirm no operation moves money and no protected service runs after an authentication failure.
- Document debugger stops, credential rotation, TLS trust setup and separate startup commands. Measure the online dependency before recommending production limits.

**Approval requested** for zero schema changes, reuse of existing test data structures, one independent stateless lab module and the proposed enforcement and failure behavior. No implementation or data provisioning has started.
