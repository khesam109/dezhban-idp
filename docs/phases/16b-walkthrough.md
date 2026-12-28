# Phase 16B · Renewing a Sokan grant after the browser closes

**Start with a question.** A panel administrator authenticated with a USB token at 09:00. They approved access to balances and closed the browser. At 09:10 the Sokan backend wants to call the banking API again. What authenticates that backend, and what still authorizes it to act for the administrator?

Basic authenticates the confidential backend. The opaque refresh credential identifies the existing delegation. Dezhban rechecks the original user, hardware evidence, live certificate status, consent, client and permissions. A successful response proves continued eligibility to exercise that grant. It says nothing about whether the administrator is sitting at the PC now. An operation requiring fresh user presence needs its own interactive approval.

The [approved database review](16b-refresh-http.md) builds on the [Oracle family model](16a-walkthrough.md). All times in this example are UTC. A0 and A1 are access JWTs. R0 and R1 are confidential opaque refresh credentials.

| Time | What happens | What survives |
|---|---|---|
| 09:00 | Browser login with hardware proof, followed by explicit consent | The proof time fixes the 10:00 ceiling. |
| 09:01 | Backend exchanges the authorization code with Basic, callback and S256 verifier | A0 expires at 09:06. R0 expires at 09:16. |
| 09:02 | Browser closes | The backend can still renew. The user's browser session is unnecessary for that exchange. |
| 09:10 | Backend spends R0 | A1 expires at 09:15. R1 expires at 09:25. Both still belong to the same grant. |
| 09:17 | Someone authenticates as that backend and presents spent R0 | R0's individual idle deadline passed. Its digest still proves reuse. The live family closes and R1 fails. |

In a separate uninterrupted run, renewal at 09:58 can buy at most two minutes. Both the signed JWT expiry and the stored refresh deadline are capped at 10:00. Successful renewal moves the idle deadline only. A scheduled backend job can keep the grant alive while the user is away. Enforce panel inactivity independently.

## 1. Run it locally

Use an isolated Oracle test PDB with the [accounts and environment variables](../../README.md#connect-to-oracle-19c), Java 25 and Maven 3.9.x. Tests insert durable synthetic users, permissions and grants. They must never target a production schema. The hardware and banking journeys need loopback HTTPS and the JDK keytool.

From the repository root, run the three commands below. The last one starts a second Java process for the resource server.

```sh
mvn -pl dezhban-server -am test -Dtest=TokenAdmissionTest,ConsentPolicyTest,OracleRefreshIT,OracleRenewalIT \
  -Dsurefire.failIfNoSpecifiedTests=false
mvn -Poracle-it clean verify
mvn -pl dezhban-server -am test -Dtest=OracleRenewalIT,BankingJourney -Dsurefire.failIfNoSpecifiedTests=false \
  -Dbanking.lab.jar="$PWD/dezhban-resource-server-lab/target/dezhban-resource-server-lab-0.1.0-SNAPSHOT.jar"
```

[OracleRenewalIT](../../dezhban-server/src/test/java/com/khesam/server/security/browser/OracleRenewalIT.java) uses [the shared hardware fixture](../../dezhban-server/src/test/java/com/khesam/server/security/browser/HttpsHardwareLab.java). The fixture creates a synthetic CA and RSA token, serves certificate status over local TLS and binds the test certificate through the provisioner. The browser requests two scopes and approves only accounts.read. The backend exchanges its code on a new HTTPS connection after the test browser closes.

Without the jar property, the Oracle test exercises Dezhban's HTTPS endpoints directly. With it, each activity assertion also calls the independent banking API. [BankingJourney](../../dezhban-server/src/test/java/com/khesam/server/security/browser/BankingJourney.java) is the existing standalone mobile regression. Neither journey requires a company key or production password.

## 2. Why it stays off by default

[IssuingConfiguration](../../dezhban-server/src/main/java/com/khesam/server/config/IssuingConfiguration.java) admits exactly one configured client. All of these conditions must hold for issuance.

| Condition | Reason |
|---|---|
| Active profiles include `hardware,authorization-code,token-lifecycle,authorization-consent` | Require an actual hardware trust path, signed issuance, online checks and an explicit consent prompt. Keep provisioning and migration separate. |
| `dezhban.lifecycle.client-revocation=true` | A backend holding a refresh credential must be able to withdraw it. Pilot configuration without revocation fails startup when the required profiles are present. |
| `dezhban.refresh.client-id` matches one lab registration | This is the external client ID. The authenticated client also supplies its internal registration UUID and revision. A submitted form field cannot choose the owner. |
| `dezhban.refresh.issuing=true` | Allows initial issuance and rotation. False is the default and supports draining outstanding families. |
| [ClientPublisher.publishRefresh](../../dezhban-clients/src/main/java/com/khesam/clients/provisioning/ClientPublisher.java) published the full policy | Confidential Sokan, Basic, authorization code plus refresh, PKCE, reviewed redirect, JWT at most 300 seconds, required consent, 900 seconds idle and 3,600 seconds absolute. |

[RenewalPilot](../../dezhban-clients/src/main/java/com/khesam/clients/security/RenewalPilot.java) fixes both limits to the meaning of the notice. [DezhbanRegisteredClients](../../dezhban-clients/src/main/java/com/khesam/clients/security/DezhbanRegisteredClients.java) checks both Spring lookup paths. A mismatched renewable registration is hidden. Existing standalone clients keep their normal behavior. Publishing replaces the grant set and advances the revision. Use a disposable client in the lab.

[ConsentPolicy](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/ConsentPolicy.java) chooses `renewal-v1`. [ConsentController](../../dezhban-server/src/main/java/com/khesam/server/web/ConsentController.java) displays the deadline from the hardware proof and tells the user how to disconnect. The review screen offers no remember option for Sokan. Keep this notice and its duration values immutable. A future change in terms requires a fresh review. Earlier approvals never become renewable by changing a client setting.

## 3. Follow Spring Security 7.2.0

Start at the security filter chains. The browser chain carries the authenticated principal, login continuation and CSRF protection. The token chain uses STATELESS and a null request cache. No servlet session must be created or consulted to authenticate the backend. A client secret belongs in a protected backend process. Never put it in a panel bundle or mobile application.

1. [TokenAdmissionFilter](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/TokenAdmissionFilter.java) limits request size, origin and rate before the grant provider. Renewal requires one Basic header, form-encoded POST, one grant type, one 43-character opaque value and at most one optional scope value. It rejects cookies, query parameters, duplicate fields, duplicate scopes and unsupported DPoP headers on this path. This check precedes conversion because a Set would erase duplicate scope evidence.
2. Spring's [client secret provider](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/authentication/ClientSecretAuthenticationProvider.java) authenticates the backend. At initial code exchange Spring checks the verifier against the challenge reconstructed by [CodeLookup](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/CodeLookup.java). [CodeExchangeProvider](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/CodeExchangeProvider.java) checks callback, owner and revision. A verified code replay still reaches the locked withdrawal path.
3. At renewal, Spring's [refresh converter](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/web/authentication/OAuth2RefreshTokenAuthenticationConverter.java) produces the authentication request. [RefreshExchangeProvider](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/RefreshExchangeProvider.java) looks up the digest within the authenticated owner. A spent row goes directly to locked replay handling. For an unspent row, rebuild a request-local authorization with the original principal, audience, scopes and that generation's actual timestamps.
4. [HardwareLogin.trustedUntil](../../dezhban-authentication/src/main/java/com/khesam/authentication/application/HardwareLogin.java) checks the registered certificate and the external status service before Oracle locks. A definitive denial and an unavailable service have different consequences. The earlier of certificate expiry and the status deadline bounds how long the result can support this write. [RefreshEligibility](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/RefreshEligibility.java) also rechecks local authority under lock.
5. The [authorization code provider](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/authentication/OAuth2AuthorizationCodeAuthenticationProvider.java) or [refresh provider](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/authentication/OAuth2RefreshTokenAuthenticationProvider.java) handles protocol validation and generation. A fresh [ProtocolAuthorization](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/ProtocolAuthorization.java) stages each invocation. Spring's save call records a candidate in memory. The adapter checks the response and staged tokens before committing them.
6. [OracleRefreshStore](../../dezhban-grants/src/main/java/com/khesam/grants/data/OracleRefreshStore.java) serializes the write. Only a committed response returns through the Spring token endpoint. The adapter restores no browser session, sends no hardware challenge and creates no fresh authentication event during renewal.

## 4. One response, one digest

Spring requests a refresh value when the registration permits renewal and reuse is disabled. [RefreshStore.Successor](../../dezhban-grants/src/main/java/com/khesam/grants/api/RefreshStore.java) produces one random value per attempted exchange. The request-local generator gives that value to Spring. Oracle stores SHA-256 of exactly that string. A second independent generator would issue a credential that immediately fails lookup.

The stored idle expiry comes from Oracle after lock waits. The client receives the opaque refresh value and the access JWT's lifetime. The JWT customizer caps the signed exp itself to the original ceiling in whole seconds. A shorter database deadline alone could leave offline consumers accepting a longer-lived JWT.

[resolve.sql](../../dezhban-grants/src/main/resources/grants/refresh/resolve.sql) reads the submitted generation's CREATED_AT and EXPIRES_AT separately from the family ceiling. [policy.sql](../../dezhban-grants/src/main/resources/grants/refresh/policy.sql) checks the certificate-status deadline against database time after revalidation. Both queries reuse the Phase 16A schema. There is no new Liquibase changeset or privilege grant.

A commit can succeed while the network loses the response. The backend must serialize refresh calls across instances, replace its credential securely and avoid automatic retries. If delivery is uncertain, obtain a fresh authorization. Retaining only a digest means Dezhban cannot resend the successor. With two simultaneous legitimate callers, one may receive a successful response whose credentials are already inactive after the other request detects replay.

## 5. What the backend should expect

Use the configured HTTPS issuer. Send credentials only in the confidential backend's Basic header and the prescribed request bodies. Keep headers, request bodies, returned tokens, JDBC binds and debugger captures out of logs.

| Request or event | Expected behavior |
|---|---|
| POST `/oauth2/token` with `grant_type=authorization_code`, code, callback and verifier | The eligible consented client receives a bearer JWT and one opaque refresh value. Standalone clients continue to receive no refresh value. |
| POST `/oauth2/token` with `grant_type=refresh_token`, refresh_token and optional scope | A successful call returns a new JWT and replaces the refresh credential. Omit scope or repeat the exact approved set. A changed set returns invalid_scope. Request a fresh authorization to change scope. |
| Malformed form or incorrect Basic secret | A malformed form is rejected before granting access. Invalid Basic credentials receive 401 invalid_client. |
| Expired, unknown, withdrawn or replayed credential | Return invalid_grant. Only verified reuse of a spent predecessor on a live family warrants replay closure. |
| Certificate status service unavailable | HTTP 503 with temporarily_unavailable. No rotation on that path. An ambiguous transport failure still requires fresh authorization. |
| POST `/oauth2/revoke` with a refresh value | Close the owner's entire family. Repeated withdrawal of the same opaque value returns empty success. The type hint cannot change what is revoked. |
| POST `/oauth2/revoke` with a JWT | Target one JTI. During panel sign-out revoke the refresh credential before discarding it or clearing the panel session. |
| POST `/oauth2/introspect` by the separate API principal | The registered API can inspect a JWT for its own audience. A refresh value cannot authorize API access. Disconnecting consent invalidates all linked grants online. |

The revocation policy follows the separation of access and refresh credentials in [RFC 7009](https://www.rfc-editor.org/rfc/rfc7009). See [RFC 6749 §6](https://www.rfc-editor.org/rfc/rfc6749#section-6) for the protocol and [RFC 9700 §4.14](https://www.rfc-editor.org/rfc/rfc9700#section-4.14) for rotation and reuse detection. The exact-scope rule is a stricter local policy. The schema stores scopes per grant. Supporting per-token subsets would require unambiguous per-token evidence.

## 6. Debugger exercises

| Test | Pause here | Observation |
|---|---|---|
| [TokenAdmissionTest](../../dezhban-server/src/test/java/com/khesam/server/security/authorization/TokenAdmissionTest.java) | TokenAdmissionFilter.supported | Duplicate values are still visible. No session is created. |
| [ConsentPolicyTest](../../dezhban-server/src/test/java/com/khesam/server/security/authorization/ConsentPolicyTest.java) | ConsentPolicy.terms | Either lifetime changing invalidates the reviewed notice. |
| [OracleRenewalIT](../../dezhban-server/src/test/java/com/khesam/server/security/browser/OracleRenewalIT.java) · open | RefreshExchangeProvider.issue and OracleRefreshStore.issue | Follow the same request-local candidate into the response and digest insert. The test hashes the actual response and compares it with generation zero. |
| OracleRenewalIT · ceilingAndDisconnect | IssuingConfiguration's JWT customizer | The disposable fixture ages the proof. Both A0 and A1 end at the same ceiling. Disconnect makes the renewed token inactive and denies another renewal. |
| OracleRenewalIT · exercise | OracleRefreshStore.rotate, then [TokenActivity.inspect](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/TokenActivity.java) | Two callers present the same token. One receives 200 and one 400. The banking API denies even the winner after both finish. Another grant remains independent. |
| [OracleRefreshIT](../../dezhban-server/src/test/java/com/khesam/server/security/browser/OracleRefreshIT.java) | OracleRefreshStore.window and spend | Compare stale certificate status, an idle timeout during a lock wait and a duplicate-JTI rollback. Each protects the unspent predecessor. |

Avoid suspending a thread while holding an Oracle lock in the concurrency tests. Bounded waits can expire while the debugger is paused. Inspect the results after both futures finish.

## 7. Draining and production limits

Set `dezhban.refresh.issuing=false` and restart with the same client ID, signing material, lifecycle settings and profiles. The [registration](../../dezhban-clients/src/main/java/com/khesam/clients/security/DezhbanRegisteredClients.java) stays available for authenticated [revocation](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/ClientRevocationProvider.java). Existing JWTs remain subject to online policy. The restart test checks that revocation still succeeds. Turning issuance off by itself does not terminate an outstanding grant.

For rollback, revoke or drain outstanding families before removing the pilot registration or reverting the binary. Retain the 16A schema, the historical digests and the [maintenance rules](16a-walkthrough.md#oracle-rollout). No reverse DDL is needed for Phase 16B.

The pilot assumes a confidential server-side Sokan backend. Real middleware compatibility, CA status service behavior, key custody, network controls, production limits, operational logging and Oracle 19c verification remain deployment responsibilities. The synthetic lab cannot establish those properties. Android proof of possession and mobile renewal remain a separate Phase 16C review.
