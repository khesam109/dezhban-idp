# Phase 14 · Follow one bearer token from the mobile client to the API

Begin with the [database and architecture decision](14-resource-server-lab.md). This exercise answers a practical question. The bank has withdrawn a customer's grant, but the customer still holds an unexpired JWT. **What prevents the next API request from succeeding?**

Dezhban records the withdrawal. The banking API learns about it by asking Dezhban for a fresh decision on each request. The API then checks the scope for the operation. Each application has its own Spring Security filter chain, credentials and HTTPS connection.

## 1. Run both applications locally

From the repository root, use JDK 25 with keytool and Maven 3.9.x.

```sh
mvn -pl dezhban-resource-server-lab -am package
mvn -pl dezhban-server -am test -Dtest=BankingJourney -Dsurefire.failIfNoSpecifiedTests=false \
  -Dbanking.lab.jar="$PWD/dezhban-resource-server-lab/target/dezhban-resource-server-lab-0.1.0-SNAPSHOT.jar"
```

The first command runs the API tests and produces an executable JAR. The second selects the [BankingJourney](../../dezhban-server/src/test/java/com/khesam/server/security/browser/BankingJourney.java) test explicitly. Build the jar again after API changes. The server POM never depends on the lab, so Maven cannot rebuild the other process for this test automatically.

The test starts a real Dezhban HTTPS server and launches the banking JAR as a separate JVM on another loopback port. It uses disposable TLS and JWT keys. The customer, permissions and client are synthetic. H2 runs selected SQL in Oracle compatibility mode on the Dezhban side. Local client and access policy beans replace Oracle-specific collation queries. The [audience fixture](../../dezhban-server/src/test/resources/native/banking.sql) only affects the in-memory test client. The banking JVM receives its own credential and TLS settings with the parent's environment cleared. It has no database. The test shuts both applications down.

Open the method `authorizeRevokeAndWithdrawApiCredential`. Each row below corresponds to an assertion in that test.

| Step | Credential or event | API operation | Expected outcome |
|---|---|---|---|
| 1 | Login and exchange the code for a JWT with accounts.read | GET /api/accounts | 200 and the subject's synthetic accounts |
| 2 | Same JWT | GET /api/transactions | 403 because transactions.read is absent |
| 3 | Same JWT | POST /api/transfers | 403 at the service method |
| 4 | Operator withdraws the grant | GET /api/accounts with the original JWT | 401 because the grant is inactive |
| 5 | Fresh login with transfers.write | POST /api/transfers | 200 with preview true and executed false |
| 6 | Operator disables the API credential | Repeat step 5 | 503 because the API cannot obtain a trusted decision |

Steps 4 and 6 are intentionally different. A fresh customer login can obtain a new grant after withdrawal. It cannot repair the API's disabled credential. Repeatedly prompting for a password during an outage would obscure the operational problem.

## 2. What each connection carries

```text
Browser / test client       Dezhban                       Banking API
   |                            |                              |
   | authorize + S256, login    |                              |
   |--------------------------->|                              |
   |<-------- redirect + code --|                              |
   | code + verifier            |                              |
   |--------------------------->|                              |
   |<------------- access JWT --|                              |
   |                                                           |
   | GET /api/accounts   Authorization header with Bearer JWT   |
   |---------------------------------------------------------->|
   |                            |<-- POST /oauth2/introspect --|
   |                            |    Basic API identity        |
   |                            |    token form field = JWT    |
   |                            |--- active + claims --------->|
   |                            |                  scope check |
   |<------------------------------------------ 200 accounts --|
```

**The browser session ends at Dezhban's boundary.** Its session cookie supports interactive login and continuation of the authorization request. The [Phase 12 code exchange](12-walkthrough.md) proves the client knows the PKCE verifier. The banking API needs neither the browser session nor the verifier. It never receives the customer's password. Each API call brings its own bearer token. Spring holds the authenticated identity in the SecurityContext for that request and clears it afterwards. A second call on the same TCP connection must authenticate again.

The inbound Authorization header at the API carries the customer's bearer. The outbound Authorization header from the API carries a different credential, the API's HTTP Basic ID and secret. The bearer travels in the form body. Only TLS protects Basic credentials in transit. Neither the app's public client_id nor an API credential grants access to a customer's account on its own.

The [Phase 13 provider](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/IntrospectionProvider.java) authenticates the API and looks up its allowed audience. [AccessTokenVerifier](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/AccessTokenVerifier.java) verifies the signed access token and matches it to issuance. [TokenActivity](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/TokenActivity.java) checks current policy and revocation. An API requesting information about another audience receives only active false.

## 3. Debug the resource server

For breakpoints in the API, debug [BankingHttpsTest](../../dezhban-resource-server-lab/src/test/java/com/khesam/resourceserverlab/BankingHttpsTest.java) in the IDE. Here the lab runs in the test JVM and a controlled HTTPS peer supplies introspection responses. For breakpoints in the authorization server, debug BankingJourney with the `banking.lab.jar` system property. Its child JVM runs separately. Use synthetic credentials only. Avoid inspecting or recording raw token values.

| Stop | What to inspect |
|---|---|
| [ResourceServerSecurityConfiguration.api](../../dezhban-resource-server-lab/src/main/java/com/khesam/resourceserverlab/config/ResourceServerSecurityConfiguration.java) | At startup, find the single chain, stateless policy, explicit request rules and final deny rule. There is no browser login, saved request or default generated account. |
| [BearerTokenAuthenticationFilter.doFilterInternal](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-resource-server/src/main/java/org/springframework/security/oauth2/server/resource/web/authentication/BearerTokenAuthenticationFilter.java) | The converter admits one header. Missing credentials leave the request anonymous. The authorization rule then triggers the Bearer challenge. Multiple headers or query/form transport are rejected before introspection. |
| [OpaqueTokenAuthenticationProvider.authenticate](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-resource-server/src/main/java/org/springframework/security/oauth2/server/resource/authentication/OpaqueTokenAuthenticationProvider.java) | Spring delegates to the introspector. The word opaque describes the API's treatment of the token. The wire value is still the JWT that Dezhban issued. |
| [DezhbanOpaqueTokenIntrospector.introspect and principal](../../dezhban-resource-server-lab/src/main/java/com/khesam/resourceserverlab/security/DezhbanOpaqueTokenIntrospector.java) | Inspect the status, validated issuer, audience and scope set. Time claims become Instant values as required by Spring's provider. The opaque subject becomes the principal name. |
| [BankingController](../../dezhban-resource-server-lab/src/main/java/com/khesam/resourceserverlab/api/BankingController.java) | Inspect Principal.getName(). It comes from the authenticated subject. Request parameters cannot select a different customer. |
| [BankingService.preview](../../dezhban-resource-server-lab/src/main/java/com/khesam/resourceserverlab/application/BankingService.java) | A read-only bearer reaches the transfer controller, then the method-security proxy denies entry to the service method. With transfers.write the method runs. Calling a protected method through self-invocation would bypass this proxy. |

### Why the adapter is small but strict

Spring Security 7.2.0 offers [RestClientOpaqueTokenIntrospector](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-resource-server/src/main/java/org/springframework/security/oauth2/server/resource/introspection/RestClientOpaqueTokenIntrospector.java) for a general RFC 7662 integration. It normalizes some claim types. Here a string value for active, a duplicate key or a contradictory response must signal an integration problem. We therefore validate the raw response through Spring's [OpaqueTokenIntrospector contract](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-resource-server/src/main/java/org/springframework/security/oauth2/server/resource/introspection/OpaqueTokenIntrospector.java) and retain Spring's filter, provider and method security.

- The destination is derived from the configured HTTPS issuer. A JWT or incoming URL cannot select a host. The client uses a separate trust bundle, verifies the hostname, follows no redirects and has no browser cookie handler.
- A pre-encoded form gives a known Content-Length. The [admission filter](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/LifecycleAdmissionFilter.java) rejects chunked requests and limits form size. The lab reads at most 16 KiB plus one overflow byte from the response, including chunked responses. It rejects oversized bodies before parsing.
- An active decision requires a single matching audience, exact issuer, Bearer type, canonical subject and JTI, valid client ID, a sane lifetime within five minutes and well-formed scopes. Synchronize clocks. Expiry is exclusive. The API cannot extend token lifetime or infer eligibility from an offline signature.
- Only the three recognized scopes become case-sensitive SCOPE_ authorities. Spring's provider adds FACTOR_BEARER. This indicates the authentication mechanism. It grants none of the banking scopes. Roles supplied in extra fields cannot confer access.
- The first two operations use request-level checks. The transfer route requires authentication and the service enforces the transfer scope through [method security](https://docs.spring.io/spring-security/reference/servlet/authorization/method-security.html). This lab models no actual money movement. Production code must separately authorize the account, transaction, amount and any required step-up.

## 4. Trace a denial or outage

Open [BearerFailureHandler](../../dezhban-resource-server-lab/src/main/java/com/khesam/resourceserverlab/security/BearerFailureHandler.java) beside the [security configuration](../../dezhban-resource-server-lab/src/main/java/com/khesam/resourceserverlab/config/ResourceServerSecurityConfiguration.java).

| Observation | Spring path | API response |
|---|---|---|
| Missing bearer | Anonymous request denied, Bearer entry point | 401 with WWW-Authenticate |
| Ambiguous header, query or submitted form | Converter raises invalid_request before the remote call | 400 |
| Explicit inactive result or expiry in transit | BadOpaqueTokenException becomes InvalidBearerTokenException | 401 with Bearer challenge |
| Valid bearer missing a scope | Request authorization or the service proxy denies access | 403 with insufficient_scope |
| API credentials rejected, throttling, TLS failure, redirect, timeout, oversized or invalid response | OAuth2IntrospectionException becomes AuthenticationServiceException | 503 without a Bearer challenge |

Spring's [AuthenticationEntryPointFailureHandler](https://github.com/spring-projects/spring-security/blob/7.2.0/web/src/main/java/org/springframework/security/web/authentication/AuthenticationEntryPointFailureHandler.java) rethrows service exceptions by default. The filter post-processor changes this setting for BearerTokenAuthenticationFilter only. The entry point can then translate a dependency failure into 503. The API returns no upstream body or exception text. Supplying an entry point alone would leave the default rethrow behavior intact.

The [HTTPS contract test](../../dezhban-resource-server-lab/src/test/java/com/khesam/resourceserverlab/BankingHttpsTest.java) checks the exact outbound form and authentication header, absence of forwarded cookies, repeated online decisions, deadline during a stalled response body, redirects, error handling and denied controller entry. Its direct invocation of the Spring-managed BankingService proves the method check works without routing through MVC. The [configuration test](../../dezhban-resource-server-lab/src/test/java/com/khesam/resourceserverlab/BankingApiPropertiesTest.java) checks credential format, issuer restrictions, timeout bounds and redaction.

For a focused run, use the following command.

```sh
mvn -pl dezhban-resource-server-lab test
```

## 5. Run the applications separately with a test PDB

Use this section only for a manual integration exercise. The automated journey in section 1 needs no external service. All paths and hostnames below are examples. Keep private keys, secret files and credentials outside the repository.

### Prepare Dezhban

1. Build both applications with `mvn clean verify`. Follow the [Oracle migration and runtime separation](../../README.md#connect-to-oracle-19c) and [Phase 12 signing configuration](12-walkthrough.md#manual-https-exercise). Apply through Phase 13. Phase 14 adds no schema changes.
2. Use the [approved test data requirements](14-resource-server-lab.md#existing-data-needed-for-a-real-integration-exercise). Configure a test role and permissions, an approved first-party mobile callback and the exact audience `urn:dezhban:lab:banking`. Permit accounts.read, transactions.read and transfers.write. Use synthetic users.
3. Follow the [Phase 13 provisioning procedure](13-walkthrough.md#4-configure-and-operate-the-server) to issue a dedicated expiring API credential bound to that audience. Put the returned secret in the API's secret manager. The resource server never runs the publisher.
4. In the server's own environment provide its runtime DB password, TLS keystore password and signing password. Keep the separate authorization signing key out of the banking application. Run the authorization server from the repository root.

```sh
java -jar dezhban-server/target/dezhban-server-0.1.0-SNAPSHOT.jar \
  --server.address=127.0.0.1 --server.port=8443 --server.ssl.enabled=true \
  --server.ssl.key-store=file:/secure/dev/dezhban-https.p12 \
  --spring.profiles.active=authorization-code,token-lifecycle \
  --dezhban.authorization.issuer=https://localhost:8443 \
  --dezhban.authorization.signing-store=/secure/dev/dezhban-signing.p12 \
  --dezhban.authorization.key-id=lab-2026
```

### Prepare the banking API

Use a separate environment. The API has two TLS responsibilities. It presents its own server certificate to the caller. As an HTTPS client it trusts the CA that issued Dezhban's TLS certificate. Keep only public trust certificates in the outbound truststore. Each certificate must cover the hostname used by its caller. Do not disable hostname validation. The automated test reuses a disposable loopback certificate solely inside its fixture.

| Setting | Source |
|---|---|
| SERVER_SSL_KEYSTOREPASSWORD | Password for the banking API's HTTPS keystore |
| SPRING_SSL_BUNDLE_JKS_DEZHBAN_TRUSTSTORE_PASSWORD | Password for the dedicated truststore containing the approved Dezhban TLS CA |
| BANKING_SECRET | Secret issued for the API ID below, supplied through protected injection |
| banking.issuer | Exact HTTPS issuer origin with no trailing slash. The lab appends /oauth2/introspect. |
| banking.audience | Exact case-sensitive grant audience assigned to this API |
| banking.id | The expiring API identity with the reserved rs- prefix |
| banking.connect-timeout and banking.response-timeout | Defaults of 2s and 3s. Allowed range 1 ms to 30 s. Reassess against measured latency. |

Review [application.properties](../../dezhban-resource-server-lab/src/main/resources/application.properties) and [BankingApiProperties](../../dezhban-resource-server-lab/src/main/java/com/khesam/resourceserverlab/config/BankingApiProperties.java). From the same repository root, launch the independent JAR in a separate terminal.

```sh
java -jar dezhban-resource-server-lab/target/dezhban-resource-server-lab-0.1.0-SNAPSHOT.jar \
  --server.ssl.key-store=file:/secure/dev/banking-https.p12 \
  --spring.ssl.bundle.jks.dezhban.truststore.location=file:/secure/dev/dezhban-trust.p12 \
  --spring.ssl.bundle.jks.dezhban.truststore.type=PKCS12 \
  --banking.issuer=https://localhost:8443 \
  --banking.audience=urn:dezhban:lab:banking \
  --banking.id=rs-banking-lab-v1
```

Check the listener and anonymous challenge first. This call should return 401 without contacting Dezhban. A successful anonymous check cannot establish that the API's outbound credential works.

```sh
curl --cacert /secure/dev/banking-ca.pem -i https://localhost:9443/api/accounts
```

Complete a real browser login and S256 code exchange through your test mobile client. Have that client send the issued access JWT as a Bearer header to the banking API. Repeat the six checks in section 1 with empty request bodies and no query parameters. The test harness demonstrates the complete sequence without placing bearer tokens in shell history. Use the offline grant operator for withdrawal. The banking API has no access to administrative operations.

## 6. Before using this pattern in a real service

- Rotate the API credential by publishing a second ID for the same audience, injecting the new pair, restarting the lab, verifying a real protected request and disabling the old ID. Monitor expiries. Removing an old credential too soon causes 503 until the caller is updated.
- Size by protected API requests per second. At 5,000 active users making one request every ten seconds, one API sends about 30,000 checks per minute. This exceeds the Phase 13 default per-source and per-credential budgets. Review both limits, connection pools, Oracle and certificate-status capacity before load testing. A browser session count alone cannot size this path.
- Track aggregate 401, 403, 503 and latency separately. Disable header, body and wire logging in every component, including proxies and APM tools. Never log a Spring Authentication object or expose tokens as metric labels. A failed introspection must leave protected operations untouched.
- There is no positive cache or fallback to offline signature validation. Network and authorization-server availability affect API availability. A request already authorized can finish after revocation. High-value operations need their own business controls at execution time.
- Review [RFC 7662](https://www.rfc-editor.org/rfc/rfc7662#section-2) for introspection and [RFC 6750](https://www.rfc-editor.org/rfc/rfc6750#section-3) for bearer challenges. The strict claim profile and 503 mapping are Dezhban integration choices.
