# Phase 11 · Spring Authorization Server foundations

**Proposal for review.** This phase takes an OAuth authorization request through a real Dezhban browser login and evaluates whether that user could delegate the requested scopes to that client. The exercise ends on a local result page. Code issuance and redemption belong to Phase 12.

## 1. Database decision

**Keep the Phase 10A Oracle schema unchanged.** No new tables, columns, sequences, indexes, grants, SQL scripts or Liquibase changesets. Keep the [master changelog](../../dezhban-server/src/main/resources/db/changelog/db.changelog-master.xml) unchanged, including its final 010a-device include. A schema rollback is unnecessary.

| Existing data | Phase 11 use |
|---|---|
| OAUTH_CLIENT, redirects, grant type, client scopes and current scope requirements | Read the [Phase 10 registration](10-walkthrough.md) and its current revision. Never write configuration from a login request. |
| END_USER, AUTHENTICATOR and method-specific evidence | Reuse the [browser evidence guard](../../dezhban-server/src/main/java/com/khesam/server/security/browser/SessionEvidenceGuard.java) to check account, subject, cutoff, factor, status and freshness. |
| Role, permission and scope assignments | Ask [BrowserAccess.current](../../dezhban-server/src/main/java/com/khesam/server/security/browser/BrowserAccess.java) for live eligible scopes. Never copy assignments into the session. |
| LOGIN_ATTEMPT | Populate the existing nullable [OAUTH_CLIENT_ID](../../dezhban-authentication/src/main/resources/db/changelog/authentication/005-passwords/sql/06-attempt.sql) with the exact validated public client ID for each admitted OAuth login attempt, including failures. Preserve the historical string after retirement. Direct logins keep null. |
| LOGIN_SESSION_RESULT | Preserve the separate outcome of saving the browser context. A successful login and a denied delegation can both be correct. Reusing an eligible session creates no fictitious login attempt. |
| DEVICE_PASSWORD_PROOF | No new consumer. Even an attributed, saved password login cannot by itself authorize native enrollment. |

A pending login can be abandoned, expires quickly and belongs to one browser. The current single-instance deployment already accepts losing sessions on restart. A separate Oracle request table would add writes, cleanup and another source of truth for the same lifetime. Keep this small, bounded state in Tomcat. Revisit shared storage with measured traffic, failover or multi-instance requirements.

An authorization code has a different lifetime and security boundary. Its exchange comes from a client that may have no browser cookie and requires atomic one-time consumption. Do not store codes in the session. Phase 12 must review the code store and exchange guarantees before enabling issuance. Any interim in-memory grants must stay isolated to tests. Durable authorization and token lifecycle work remains on the later roadmap.

## 2. Observable behavior and scope

Propose an **opt-in HTTPS lab** using the Spring profile `authorization-lab` and an explicitly configured canonical HTTPS issuer. Leave ordinary deployments unchanged. A missing or malformed issuer fails lab startup. Never infer the public issuer from Host or forwarding headers. Keep the existing browser lab, Mofatesh enrollment and direct sign-in paths working.

| Client category | Allowed interaction |
|---|---|
| FIRST_PARTY_MOBILE | System browser. Password or a separately trusted WebAuthn credential. Public client, no embedded secret. |
| SOKAN | Hardware-token login only. Deny when the hardware profile is unavailable. A confidential panel's client secret belongs at the later token endpoint. |
| APPLICATION_PROVIDER | Reject at the authorization endpoint. Keep its approved client_credentials registration and machine scopes. Machine authentication has no user login. The token endpoint stays closed. |
| THIRD_PARTY_MOBILE | Keep unavailable until partner onboarding, consent and security requirements are approved. |

The only OAuth entry in this phase is HTTPS **GET /oauth2/authorize** in the lab. Accept the supported subset of Authorization Code requests. An eligible request ends with a local, non-cacheable explanation that checks passed and no grant was issued. A denial gives a local error. No client callback, authorization code, JWT, refresh token, JWK publication, OAuth metadata, OIDC, consent, native proof exchange, introspection or revocation route. External clients cannot use this as a completed OAuth flow.

## 3. What Spring Security does

Spring Security 7.2.0 contains the authorization server implementation. Use the existing [managed dependency](../../dezhban-clients/pom.xml) and [RegisteredClientRepository](../../dezhban-clients/src/main/java/com/khesam/clients/security/DezhbanRegisteredClients.java). Keep Spring Boot 4.2.0 and Java 25. No older standalone SAS version or generated development clients.

| Order | SecurityFilterChain | Responsibility |
|---|---|---|
| 5 · lab only | Exact authorization GET | Apply request bounds, Spring authorization request conversion and pre-validation. Stop at a Dezhban interaction handler before issuance. |
| 10 | [Browser chain](../../dezhban-server/src/main/java/com/khesam/server/config/BrowserSecurityConfiguration.java) | Own the local interaction pages and existing CSRF-protected login forms, providers, session rotation and context persistence. New local pages exist only in the lab. |
| Last | [Stateless fallback](../../dezhban-server/src/main/java/com/khesam/server/config/SecurityConfiguration.java) | Deny unmatched requests, including all other OAuth paths and methods. |

The first matching chain owns a request. Filters do not run through all three chains in sequence. A local redirect creates a new request and can therefore enter the browser chain. Keep the protocol and browser chains on the same explicit-save browser context repository. Keep the request cache disabled. Do not disable CSRF on the browser chain or route OAuth POSTs to the username/password provider.

### Version-specific design

Checked the 7.2.0 authorization-server and config JARs used by this build. The pinned source explains three integration details.

1. [OAuth2AuthorizationEndpointConfigurer](https://github.com/spring-projects/spring-security/blob/7.2.0/config/src/main/java/org/springframework/security/config/annotation/web/configurers/oauth2/server/authorization/OAuth2AuthorizationEndpointConfigurer.java#L316) installs a pre-validation filter before AbstractPreAuthenticatedProcessingFilter and the authorization endpoint filter after AuthorizationFilter. Use the 7.2 HttpSecurity.oauth2AuthorizationServer DSL with an exact outer chain matcher. A broad endpoints matcher could expose protocol endpoints ahead of schedule.
2. [The pre-validation filter](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/web/OAuth2AuthorizationEndpointFilter.java#L483) resolves a registration, validates the ordinary code request and temporarily stores an OAuth2AuthorizationCodeRequestAuthenticationToken on the request. Its isValidated flag says the request passed validation. It says nothing about a user's identity or possession of the PKCE verifier. The attribute is removed as the chain unwinds. Requests using request_uri take another path and are excluded here.
3. [The default validator](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/authentication/OAuth2AuthorizationCodeRequestAuthenticationValidator.java) composes redirect and scope checks. Keep those checks when adding stricter rules. Spring also checks the grant, challenge and prompt in pre-validation. Configure a local failure handler so a framework error cannot accidentally redirect to a client in this lab.

Place the interaction handler after Spring pre-validation and before AuthorizationFilter. Require the validated request on this exact dispatch. It must terminate the request for anonymous **and already signed-in** visitors. Deny any fallthrough before the SAS authorization endpoint filter. Installing a success handler alone would be too late because the provider can create an authorization before invoking it. Test the actual filter order and assert zero grant saves or token generation. Do not rely on an unadvertised endpoint being unreachable.

## 4. Following one request

1. **Admission.** Enforce HTTPS, the configured origin, a bounded request size and request throttling before allocating an anonymous session. Accept one each of client_id, response_type=code, explicit redirect_uri, scope, state, code_challenge and code_challenge_method=S256. Require a canonical 43-character base64url challenge decoding to 32 bytes. Reject missing, duplicated, malformed or unsupported fields, including request, request_uri and code_verifier. Require nonempty state for this lab. State belongs to the client and conveys no authority to Dezhban. The app keeps the verifier until Phase 12 exchange.
2. **Registration.** Resolve one usable revision. Require exact registered HTTPS callback equality and explicit, nonempty scopes within the client ceiling. Do not lowercase, normalize or broaden callbacks. Ensure the Spring registration and policy refer to the same Oracle snapshot. Adapt the existing [registration projection](../../dezhban-clients/src/main/java/com/khesam/clients/data/OracleClientRegistry.java) to supply both views from one read for this request. Keep secrets out of the policy and session.
3. **Anonymous browser.** Extend [LoginFlowStore](../../dezhban-server/src/main/java/com/khesam/server/security/browser/LoginFlowStore.java) with an optional immutable authorization context per form. After validation, allocate one random flow reference and correlation ID. Redirect locally to a lab-only interaction page. Render the correct existing form using that reference. A direct visit to /login or /sokan/login still starts an independent direct flow. Never accept a client ID, callback or return URL from the form.
4. **Submission.** Resolve the same unexpired flow within the same session and factor family. Recheck client eligibility and revision. Populate LoginContext from the server record. A failed password and its retry have different attempt IDs with the same correlation and client. A bad or cross-session reference cannot fall back to direct login. Preserve existing source throttling, CSRF, challenge checks and lockout.
5. **Session transition.** [BrowserLoginCompletion](../../dezhban-server/src/main/java/com/khesam/server/security/browser/BrowserLoginCompletion.java) rotates the session ID, renews CSRF, saves minimal proof and records the save outcome. On successful publication transfer only the winning continuation to a one-use slot bound to the saved attempt before clearing sibling forms. Redirect to a fixed local result route. On failure publish nothing. Never use an arbitrary saved destination.
6. **Decision.** Consume the continuation atomically and release the session monitor before database or certificate checks. Require the current published attempt, original deadline, active client, identical revision and acceptable cutoff. Derive the proof from the guarded browser principal. Call [ClientPolicy.permitsDelegation](../../dezhban-clients/src/main/java/com/khesam/clients/api/ClientPolicy.java) with the exact callback, requested scopes and current effective access. Every requested scope must be allowed by both client and user. Deny the whole request on mismatch. Preserve roles and permissions as separate concepts.
7. **Existing session.** A compatible, current session can take the same decision path without a form. Recheck eligibility on this chain too. A mobile session cannot authorize Sokan. Reject a population mismatch locally and offer deliberate logout or restart. Never silently replace the signed-in user. Reused sessions cannot satisfy the separate fresh-password rule for enrolling another phone.

Example. A client permits both account reading and transfers. A customer only has the permissions for reading. A request for both can pass Spring's client checks and the customer can sign in successfully. Dezhban then denies delegation. The password success remains true in the audit history. The client must start a new request with an eligible scope set.

### State and retention

| Store | Contents and limits |
|---|---|
| Per-form session state | Registration UUID, public ID, revision, category, exact callback, scope set, issue time, expiry and correlation. Reuse [BrowserPolicy](../../dezhban-server/src/main/java/com/khesam/server/security/browser/BrowserPolicy.java) defaults of five forms per session and five minutes. Bound query size to 8 KiB, state to 512 characters and scopes to 32 for the lab. Apply tighter container limits when applicable. |
| After a successful login | One claimable local continuation tied to the published attempt and the original expiry. Clear on use, cancellation, expiry, logout or session invalidation. Restart requires a new request. |
| Never retained in the session | Raw URL, request object, client verifier, password, OAuth state, PKCE verifier, access policy, tokens or attestation. This lab has no callback or exchange, so it can also discard the challenge after validation. Phase 12 will need protected continuity for state and challenge. |

Use no-store and no-referrer on local pages and redirects. Keep query strings and credentials out of logs. Return local errors for unsupported requests, expired flows and capacity exhaustion. Fail closed on missing policy or unavailable Oracle. No redirect to a user-supplied address.

## 5. Proposed code ownership after approval

| Package or existing component | Change |
|---|---|
| server.config · AuthorizationServerConfiguration | Opt-in protocol chain, issuer validation, exact matchers, local error handling and an issuance barrier. |
| server.security.authorization · AuthorizationRequestPolicy and AuthorizationInteractionFilter | Bound the request, compose validation, resolve a trusted client snapshot and start a local interaction. Keep the Spring request attribute dependency here. |
| server.security.authorization · DelegationDecision | Combine live browser evidence, client revision, cutoff and effective scopes. Return a local result with no token authority. |
| server.security.browser · LoginFlowStore, BrowserEntryFilter, LoginAdmissionFilter and BrowserLoginCompletion | Reuse the existing session state machine, introduce the optional context and one-use continuation, and keep direct flows separate. |
| server.web · AuthorizationLabController | Reuse the mobile and Sokan forms and rendering protections. Show a minimal local result. No client-provided return destination. |
| clients.api and clients.security | Provide a coherent registration and policy read for the SAS integration. Keep the repository read-only and persistence details inside clients. |
| authentication, access and grants | Reuse existing login audit and effective access APIs. No new credential type or grant store. No new Maven module or dependency cycle. |

## 6. Acceptance criteria

- Verify exactly two chains by default. In the lab inspect the third chain and actual ordering on 7.2.0. Exercise valid anonymous and authenticated requests with a grant-service spy. Assert zero code creation, token generation, external redirects and writable grant calls.
- Exercise all four client categories, disabled and retired registrations, wrong callbacks, omitted scopes, duplicate parameters, unsupported requests, malformed PKCE, missing state and untrusted forwarding headers. Reject before login where possible.
- Follow two tabs using different clients. Verify retry attribution, direct-login nulls, failed context saves, session rotation, winner-only continuation, replay, timeout, cancellation, logout and session-cap exhaustion.
- Test client withdrawal, revision changes, password replacement, hardware revocation and lost permissions between validation and decision. An inactive registration or changed policy cannot expand the result.
- Run the default build and isolated Oracle tests. Inspect actual attempt rows and session outcomes under existing runtime grants. Confirm the Liquibase ledger is unchanged. Document debugger stops and the transition from browser authentication to delegation.

Further reading includes [Spring Security filter architecture](https://docs.spring.io/spring-security/reference/7.2/servlet/architecture.html), [RFC 6749 §4.1](https://www.rfc-editor.org/rfc/rfc6749#section-4.1), [PKCE](https://www.rfc-editor.org/rfc/rfc7636), [native app redirects](https://www.rfc-editor.org/rfc/rfc8252) and the [OAuth security best current practice](https://www.rfc-editor.org/rfc/rfc9700).

**Review requested.** Approve zero schema changes, the opt-in lab and its input limits, per-flow attribution, compatible session reuse and the local stopping point before issuance. Phase 12 requires its own database review before implementation.
