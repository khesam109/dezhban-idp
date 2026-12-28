# Phase 16C · Android access and renewal with DPoP

[Approved database and protocol design](16c-android-dpop.md) · [Run the lab](../../README.md#phase-16c--follow-an-android-proof-from-the-phone-to-the-banking-api) · [Full HTTPS exercise](../../dezhban-server/src/test/java/com/khesam/server/security/browser/OracleDpopIT.java)

## What changes for a customer

Imagine Alice signs in on a new phone. She sets her password on Dezhban after Mofatesh verification, then enters it in a fresh system-browser login to enroll the phone. The APK never receives her password. Her browser session still works as in [Phase 06](../../README.md). Dezhban exchanges the linked code for a short JWT. To renew in the background Alice must first complete a separate device sign-in.

The app should explain the effect before opt-in. Suggested copy is “After you sign in on this phone, the app can renew access for up to one hour. Inactive access expires after 15 minutes. Sign out to stop renewal.” The pilot assumes an explicit native consent exemption. It includes a test handset in Java, with no Android screen or new durable consent receipt. A regulated requirement to prove acceptance of this notice would need a separate design.

| Key | What the server learns | When the phone uses it |
|---|---|---|
| Installation | A reviewed installation took part in this transaction, subject to the trust adapter | Attestation, reservation and the device ceremony |
| Device credential | The enrolled holder completed this sign-in | The biometric-protected enrollment and login operations from [10A](10a-device-bound.md) |
| Grant key | The requester possesses the key bound to this grant | Code exchange or native issue, API requests, refresh and sign-out, without another biometric prompt |

A second phone needs its own enrollment. A new sign-in on either phone needs a new grant key. An Android Keystore key with use allowed in the background gives malware on an unlocked, compromised phone an opportunity to ask the device to sign. DPoP does not attest user intent, sign a transfer body or protect a beneficiary field. High-value transactions need their own approval.

## Trace one trip through the system

```text
Handset                 System browser           Dezhban                         Banking API
  | prepare + attest enrollment ------------------> |
  | open App Link flow ------> authorize + S256 --> | check dpop_jkt
  |                          password + session --> | link enrollment to code
  | <------------------------ callback with code -- |
  | code + verifier + proof ----------------------> | standalone JWT
  | confirm device enrollment --------------------> |
  |                                                 |
  | prepare + attest sign-in with fresh grant key -> |
  | installation + login signatures + proof ------> | A0 + R0
  | A0 + proof with ath -----------------------------------------------------------> |
  |                                                 | <---- authenticated status + verified tuple
  |                                                 | ----> active + cnf.jkt         |
  | <--------------------------------------------------------------------- accounts |
  | R0 + fresh proof -----------------------------> | A1 + R1
  | R1 + revocation proof ------------------------> | close this family
```

An App Link is the reviewed HTTPS return URI. The authorization request opens the external browser on the issuer. The browser cookie has no role in API access or renewal. A0 and A1 are short signed access JWTs. R0 and R1 are independent high-entropy opaque renewal credentials. Neither the cookie nor R0 is an API credential.

### 1. Publish one reviewed registration

Follow [ClientPublisher.publishAndroid](../../dezhban-clients/src/main/java/com/khesam/clients/provisioning/ClientPublisher.java), [Registration.usableAt](../../dezhban-clients/src/main/java/com/khesam/clients/domain/Registration.java), [AndroidPilot](../../dezhban-clients/src/main/java/com/khesam/clients/security/AndroidPilot.java) and [the SAS adapter](../../dezhban-clients/src/main/java/com/khesam/clients/security/DezhbanRegisteredClients.java). The publisher updates the parent revision and replaces child rows in one transaction. A later ordinary publication cannot strip renewal and turn this ID into a bearer registration. Retire the ID instead. The metadata must describe a public first-party client with authorization code, the native extension and refresh, no client secret, explicit consent exemption, S256, HTTPS return URIs, a single audience, reviewed scopes, JWT lifetime at most 300 seconds and 900/3600 second refresh limits.

The SAS repository exposes this combination only for the configured client ID and revision. The offline operator must verify App Links and scope ownership before publication. The device service independently rechecks registration and policy. DPoP adds proof to existing grants. The public identifier, grant selection and P-256 signature alone say nothing about the release signer.

### 2. Bind a new key before the user signs

Set breakpoints in [NativeRequest.commitment](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/NativeRequest.java), [NativeFlowService.attest, browser and handoffDigest](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/NativeFlowService.java) and [DeviceClients.current](../../dezhban-server/src/main/java/com/khesam/server/security/DeviceClients.java). Compare the bytes with [OracleDpopIT.begin and intent](../../dezhban-server/src/test/java/com/khesam/server/security/browser/OracleDpopIT.java). The fixture uses generated test keys. It supplies **no Android trust evidence usable in production**.

1. The server selects `3-dpop` for the initial commitment. The transaction ID, random challenge, purpose, issuer, token endpoint, registration, revision, audience, scopes and login handle or callback details are already known. The original digest stays immutable.
2. The installation key gets the existing `attest` challenge. The proof key gets a distinct `attest-dpop` challenge including the installation SPKI. Both are derived from that flow. The form adds `dpop_key` (canonical P-256 SPKI) and `dpop_evidence`. Its installation signature covers `possession-v3`, the original possession intent, installation evidence digest, new SPKI, thumbprint and proof evidence digest. [DeviceProof.fields](../../dezhban-authentication/src/main/java/com/khesam/authentication/security/devicebound/DeviceProof.java) defines byte lengths and domain separation.
3. [InstallationVerifier.attestProof](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/InstallationVerifier.java) defaults to denial. The trusted adapter must verify the Android chain and revocation, hardware key authorizations, package and signer sets, approved build, boot and patch policy, challenge freshness, separation from the login key and association with the same installation. Two valid chains by themselves cannot exclude relay. Only a reviewed adapter can establish that property. See [Android attestation](https://developer.android.com/privacy-and-security/security-key-attestation).
4. [One locked update](../../dezhban-grants/src/main/resources/grants/native/verify.sql) publishes the verified key thumbprint and evidence digest. It also checks the proof key’s SPKI fingerprint against the enrolled device keys, independently of the adapter. The reserve signature uses `native-v3`. Both the device service and its locked client check recompute `handoff-v3`. Retaining a v2 check in just one place would reject a legitimate request after reservation.
5. [AuthorizationRequestPolicy](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/AuthorizationRequestPolicy.java) requires `dezhban_enrollment` and an exact `dpop_jkt` match. [CodeIssuer](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/CodeIssuer.java) requires fresh password enrollment. [Link SQL](../../dezhban-grants/src/main/resources/grants/native/link.sql) checks the stored proof binding before the code transaction commits. The grant remains independently verifiable after flow cleanup.

### 3. Read a proof before trusting it

[ProofVerifier](../../dezhban-dpop/src/main/java/com/khesam/dpop/ProofVerifier.java) is the small shared library used by the issuer and the banking lab. It has no application services, database credentials, repositories or Spring beans. Sharing this code keeps canonical encodings, claim types, clock rules and signature checks aligned across processes. Nimbus verifies ES256 and computes the [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638) thumbprint. An SPKI hash is a different value.

The pilot allows one compact `DPoP` header up to 4096 characters. The JOSE header contains `typ=dpop+jwt`, `alg=ES256` and exactly the public EC JWK members `kty, crv, x, y`. Duplicate JSON members, private parameters, indirect key references and noncanonical base64url fail. Each proof has a canonical random UUIDv4 `jti`, integer `iat`, HTTP method `htm`, configured target `htu` and a service nonce. The API also requires `ath`, SHA-256 of the exact compact access token encoded as unpadded base64url. The lab rejects query strings and uses the configured HTTPS origin. Forwarded metadata from the handset never becomes evidence.

Each process remembers at most 16,384 random nonces for 120 seconds. On a missing or expired nonce, read `DPoP-Nonce` and `use_dpop_nonce` from the 400 issuer response or 401 API challenge. Make a **new proof**. A verifier restart can require this round trip again. Cache the two nonces independently. A nonce can cover several requests with different proof IDs. It cannot replace shared replay storage. A timeout after sending a refresh must lead to reauthorization because a successor may already have committed.

Read [RFC 9449 ``4–8](https://www.rfc-editor.org/rfc/rfc9449#section-4) alongside [ProofVerifierTest](../../dezhban-server/src/test/java/com/khesam/server/security/authorization/ProofVerifierTest.java).


### 4. Step through Spring Security 7.2

Start at [IssuingConfiguration.tokenExchange](../../dezhban-server/src/main/java/com/khesam/server/config/IssuingConfiguration.java). Spring Authorization Server (SAS) has **two authentication stages** on this filter chain. One identifies the caller and verifies the appropriate client evidence. The next processes the requested grant. Each stage has its own converters and providers. The custom provider stays local to these stages, preserving Spring’s discovery of the application password provider.

[TokenAdmissionFilter](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/TokenAdmissionFilter.java) limits requests before any grant mutation. It verifies the signature and context, then binds the verified proof to the synchronous call through Java 25 [ScopedValue](https://docs.oracle.com/en/java/javase/25/docs/api/java.base/java/lang/ScopedValue.html). This lets the converters and providers see one immutable value. The binding ends when the chain returns, including on failure. Never copy it into a session or assume it survives asynchronous dispatch. Only the server’s verified flow or stored grant can supply the expected key.

| Request | Client stage | Grant stage and commit |
|---|---|---|
| Code with `code_verifier` | [Spring public-client provider](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/authentication/PublicClientAuthenticationProvider.java) and [CodeLookup](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/CodeLookup.java) recover and verify S256 | [CodeExchangeProvider](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/CodeExchangeProvider.java) checks owner, callback, revision and proof before reporting code reuse. The [Spring code provider](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/authentication/OAuth2AuthorizationCodeAuthenticationProvider.java) stages the response. [Consumption](../../dezhban-grants/src/main/resources/grants/consume.sql) leaves this enrollment grant standalone. |
| Native device sign-in | [NativeClientAuthenticationProvider](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/NativeClientAuthenticationProvider.java) verifies the installation | [NativeGrantAuthenticationProvider](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/NativeGrantAuthenticationProvider.java) claims the proof before one-time device verification, then stages a JWT and random successor. [OracleNativeFlowStore.issue](../../dezhban-grants/src/main/java/com/khesam/grants/data/OracleNativeFlowStore.java) writes the [device grant](../../dezhban-grants/src/main/resources/grants/native/issue.sql), scopes, family, R0 digest and A0 metadata atomically. |
| Public renewal | [AndroidExchange](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/AndroidExchange.java) converts only an admitted public refresh into a pending request, resolves the digest under the reviewed owner, verifies the expected key and creates a bound client | The [Spring refresh converter](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/web/authentication/OAuth2RefreshTokenAuthenticationConverter.java) supplies the grant request. The Android provider handles its bound principal. Basic requests continue to [Sokan](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/RefreshExchangeProvider.java). |

Spring’s [JwtGenerator](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/token/JwtGenerator.java) uses the verified person as subject. The issuer customizer sets the audience, approved scopes and `cnf.jkt` from server-side authorization attributes. It caps the signed expiry at the original authentication deadline for renewable grants. A SQL-only cap would leave the JWT itself valid longer. Watch the staged `OAuth2AccessTokenAuthenticationToken` remain inside the provider until the write succeeds.

### 5. Separate request replay from refresh reuse

Consider a live family with R0 current. Alice sends a valid request with proof P1. Oracle reserves P1, consumes R0 and commits A1 and R1.

| What arrives next | Result |
|---|---|
| Same R0, same P1 | The replay PK rejects P1. R1 stays usable. |
| Same R0, a new proof signed with someone else’s key | The stored thumbprint check fails. R1 stays usable. |
| Same R0, a fresh proof from Alice’s grant key | Oracle sees spent generation zero and a live successor. It commits `REFRESH_REUSE`, then the provider reports failure. A1 and R1 lose online access. |
| R1 with fresh proof and another scope set | Reject. Renewal can omit scope or request exactly the original set. |

When two requests race with different valid proofs, even a successful response can be unusable by the time it reaches the phone. Serialize renewal across all app workers per grant. A lost response cannot be reconstructed from a digest. Never retry a potentially spent credential automatically.

The [claim insert](../../dezhban-grants/src/main/resources/grants/dpop/claim.sql) uses Oracle time, a 60-second past window and five seconds of future skew. The key is the thumbprint plus the SHA-256 digest of the proof ID. The access JWT ID indexes token history and can legitimately appear on thousands of different API requests. [OracleDpopStore.claim](../../dezhban-grants/src/main/java/com/khesam/grants/data/OracleDpopStore.java) uses [REQUIRES_NEW](https://docs.spring.io/spring-framework/reference/data-access/transaction/declarative/tx-propagation.html) so a failed grant commit cannot revive a signed request. The claim runs before the business lock transaction. Never hold a connection and lock while waiting for an external attestation service.

Follow [mobile.sql](../../dezhban-grants/src/main/resources/grants/dpop/mobile.sql) through `OAUTH_NATIVE_EVIDENCE`. There is no browser code for this grant. Lock account, client, then family. Re-read the digest and generation after waiting, including spent predecessors. Validate current permissions and [local time and eligibility](../../dezhban-grants/src/main/resources/grants/dpop/window.sql). The shared [rotation writer](../../dezhban-grants/src/main/java/com/khesam/grants/data/OracleRefreshStore.java) stores the next digest, JWT metadata and family head in the same transaction as the spend. A unique JWT ID failure rolls back all those writes. No response escapes. The idle renewal window is 15 minutes capped at one hour from the original device challenge evidence. An access JWT lasts at most five minutes.

### 6. Follow the JWT to the banking API

Use `Authorization: DPoP <access-token>` with a separate signed `DPoP` header. [DpopFilter](../../dezhban-resource-server-lab/src/main/java/com/khesam/resourceserverlab/security/DpopFilter.java) verifies the proof for this API request before online lookup. [DezhbanOpaqueTokenIntrospector](../../dezhban-resource-server-lab/src/main/java/com/khesam/resourceserverlab/security/DezhbanOpaqueTokenIntrospector.java) builds a private form extension from verified claims. It supplies `dpop_jkt`, `dpop_jti_digest` and `dpop_iat` under the API’s own Basic identity. The phone cannot submit its own tuple on that back channel.

[LifecycleAdmissionFilter](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/LifecycleAdmissionFilter.java) bounds the request. [IntrospectionProvider](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/IntrospectionProvider.java) requires the configured API identity even if a second API has the same audience. [AccessTokenVerifier](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/AccessTokenVerifier.java) compares the signed JWT including `cnf` with Oracle. [TokenActivity](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/TokenActivity.java) checks the family, device, user, client, current permissions and policy against [the online query](../../dezhban-grants/src/main/resources/grants/lifecycle/status.sql). A matching proof is reserved before an active decision. An ordinary Bearer call cannot satisfy a bound grant. An outage fails closed.

The API requires `token_type=DPoP` and matching `cnf.jkt` before placing a principal with scope authorities into the request’s security context. [The same authorization rules](../../dezhban-resource-server-lab/src/main/java/com/khesam/resourceserverlab/config/ResourceServerSecurityConfiguration.java) apply to the existing bearer path. Only the legacy bearer path uses Spring’s ordinary opaque-token filter end to end. The custom DPoP path needs the actual HTTP request before authenticated introspection, which is why the simple token-string introspector contract alone is insufficient. Compare Spring’s [DPoPAuthenticationProvider](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-resource-server/src/main/java/org/springframework/security/oauth2/server/resource/authentication/DPoPAuthenticationProvider.java) with this ordering.

This extends [RFC 7662](https://www.rfc-editor.org/rfc/rfc7662). Dezhban trusts the approved API to have verified the signature, target, nonce and access-token hash. Protect the API credential and TLS trust store accordingly. Do not cache a positive result, forward raw proofs to Dezhban, log token bodies or give the API Oracle access.

## Debugger exercises

Open [OracleDpopIT](../../dezhban-server/src/test/java/com/khesam/server/security/browser/OracleDpopIT.java) and step into the issuer in the test JVM. The banking API runs in a child JVM when its JAR is supplied. Suspend a single thread when tracing the race tests. A long breakpoint can expire a challenge or proof. Inspect booleans, generations and transaction outcomes instead of copying credentials into console output.

| Stop in the test | What to observe |
|---|---|
| `begin` | The test adapter accepts synthetic evidence for an existing login key. The conditional flow update still refuses to bind it. Test with a new key and the same open flow. |
| `postToken` | The first response supplies an issuer nonce. A wrong key and a bad verifier leave the valid ceremony available. |
| `online` | A different API with the same audience cannot submit the proof tuple. A repeated tuple is inactive. The independent API rejects the bearer scheme and a proof with a different token hash. |
| `failedWrite` | The test deliberately reuses a JWT ID. The unique constraint rolls back successor insertion and the spend. The independently committed proof claim survives. |
| `race` | Observe the unique insert for identical proofs and the family lock for distinct proofs. Only the latter race closes the winner’s family. |
| `retention` | A rollback-only owner transaction ages A0, runs the actual cleanup block, then ages the remaining children and ceiling. The first run keeps the grant. The second can safely delete it. |
| `journey` | Retire the synthetic policy, restore it, sign out, then revoke a device. Compare the next online response with the still-valid JWT signature. |

After a simulated lost response, use a fresh sign-in. The distinct-proof race demonstrates why resending the previous secret is unsafe. The verifier restart test uses a newly constructed nonce store. Separate process-kill, failover and realistic load tests remain operational exercises.

## Operations and verification

1. Apply [the XML master](../../dezhban-server/src/main/resources/db/changelog/db.changelog-master.xml) as DEZHBAN before deploying new readers. After 16A, [016c-dpop](../../dezhban-grants/src/main/resources/db/changelog/grants/016c-dpop/changelog.xml) adds nullable flow and grant columns, consistency checks, replay table, indexes and runtime grants, then a rollback checkpoint. Existing rows remain unbound. The application receives INSERT on replay and two additional updatable flow columns. Keep grant evidence immutable.
2. Run [the HTTPS lab](../../README.md#phase-16c--follow-an-android-proof-from-the-phone-to-the-banking-api) in a disposable database. [OracleDpopIT](../../dezhban-server/src/test/java/com/khesam/server/security/browser/OracleDpopIT.java) supplies temporary TLS and signing material and a test-only [Android adapter](../../dezhban-server/src/test/java/com/khesam/server/security/browser/NativeLab.java). The packaged API runs when `banking.lab.jar` is supplied. The ordinary Oracle suite exercises issuer endpoints without that extra JVM. [AccessTokenVerifierTest](../../dezhban-server/src/test/java/com/khesam/server/security/authorization/AccessTokenVerifierTest.java) exercises claim consistency. Run `mvn -Poracle-it clean verify` for the repository suite.
3. For an isolated deployment, enable `authorization-code,native-oauth,token-lifecycle` and `dezhban.lifecycle.client-revocation=true`. Configure `dezhban.android.client-id`, `dezhban.android.revision` and `dezhban.android.api-id`. The last value names the independently provisioned `rs-` identity. Supply `banking.dpop-origin` as the API’s bare HTTPS origin. Use the existing issuer and banking trust settings. Without a trusted verifier and Android device profile the pilot refuses startup. Keep `dezhban.android.issuing` false until all readers and withdrawal paths are ready. Never mix older bearer-only nodes into a pilot deployment.
4. Sign out via POST `/oauth2/revoke` with `client_id`, the opaque `token` and a fresh proof targeting that endpoint. A wrong key cannot withdraw another family. Unknown and already withdrawn credentials receive empty success. Closing the family leaves the browser session and other phones alone. A lost phone needs [operator withdrawal](../../dezhban-grants/src/main/java/com/khesam/grants/operations/GrantRevoker.java) or device revocation. Test both the next online access decision and renewal.
5. Schedule [expired proof deletion](../../db/oracle/phase-16c-expired-proofs.sql) under maintenance privileges. The 120-second replay window implies about 600,000 live rows at a hypothetical 5,000 proofs per second. A 5,000-row cleanup batch once per second would barely match that arrival rate. Measure actual throughput, burst headroom, redo, commit latency, cleanup lag and API tail latency. The [grant purge](../../db/oracle/phase-12-expired-grants.sql) locks a native family before deleting its children and retains every JWT through the latest applicable expiry plus a day. Observe audit holds.
6. To drain, turn issuance off while retaining the allowlist, verification, proof storage and withdrawal. After draining, quiesce writes. The [first rollback check](../../dezhban-grants/src/main/resources/db/changelog/grants/016c-dpop/rollback/06-guard.sql) refuses rollback with a mobile refresh registration, bound evidence or live replay rows. A retired registration can still retain grant rows. Prefer rolling forward to deleting retained records. Rehearse on the target Oracle 19c patch level.

The lab demonstrates protocol behavior and transaction ordering. Release-signed APK attestation, physical handset association and anti-relay review, live Oracle 19c behavior and capacity testing remain rollout requirements. The single-instance nonce stores and source throttles need a deployment plan before horizontal scaling.
