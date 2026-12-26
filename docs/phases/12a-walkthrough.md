# Phase 12A · One browser login, then device sign-in

Start with the [approved design](12a-native-oauth.md) and [the executable mobile client simulation](../../dezhban-server/src/test/java/com/khesam/server/security/browser/NativeLab.java). The simulation makes actual HTTPS requests, generates disposable EC keys and verifies the returned JWTs. Its synthetic trust providers have **no hardware assurance**. They live under test sources only.

## 1. Which principal is being authenticated?

| Question | Evidence | Enforcement |
|---|---|---|
| Which registration is being requested? | Public client ID and current Oracle revision | [ClientPolicy](../../dezhban-clients/src/main/java/com/khesam/clients/api/ClientPolicy.java) |
| Is the caller an eligible installation? | Server-selected Android policy, attestation and proof of possession of a fresh transaction key | [InstallationVerifier](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/InstallationVerifier.java) and [NativeFlowService](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/NativeFlowService.java) |
| Who can activate a phone? | Fresh saved password attempt, exact browser grant and redeemed code, installation signature | [CodeIssuer](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/CodeIssuer.java) and [password evidence query](../../dezhban-grants/src/main/resources/grants/native/password.sql) |
| Who signed in subsequently? | User credential signature over a fresh, one-use device challenge | [DeviceService](../../dezhban-authentication/src/main/java/com/khesam/authentication/application/DeviceService.java) |
| What can that user receive? | All requested scopes must be active, permitted to this client and currently earned by the user | [Effective access query](../../dezhban-access/src/main/resources/access/effective-access.sql) and NativeFlowService.permitted |

The first-party APK is a public client under [RFC 8252](https://www.rfc-editor.org/rfc/rfc8252). A client secret packaged inside the APK would be shared by every installation. Register authentication method `none`. Android App Links protect delivery of the browser return and PKCE binds code redemption to the verifier. Neither authenticates an arbitrary caller of a native endpoint.

A device key is an **authentication method**. The private [OAuth extension grant](https://www.rfc-editor.org/rfc/rfc6749#section-4.5) describes how the app exchanges that method's result for a token without reopening the browser. Restrict it to first-party software. A machine using client credentials has no human subject. No mobile app receives the user's password.

## 2. First phone or additional phone

Follow [NativeFlowController](../../dezhban-server/src/main/java/com/khesam/server/web/NativeFlowController.java), then step into [NativeFlowService](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/NativeFlowService.java).

1. The phone generates state and an S256 verifier. Preparation commits the exact request, registration, audience, issuer and server nonce to a short-lived row. The server selects the trust profile. The client must compare every returned field to its own intended context and recompute the commitment before signing.
2. The app creates a temporary P-256 installation key with the fresh attestation challenge. Dezhban verifies the possession signature and asks the configured verifier for a trusted, pseudonymous installation tag. The flow stores the accepted public key and evidence digest. Neither the tag nor a device serial is an input field.
3. Open the system browser with the [Phase 12 authorization request](12-walkthrough.md) plus `dezhban_enrollment` containing the verified flow UUID. [Admission](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/AuthorizationRequestPolicy.java) reconstructs the digest using the actual state and callback. An invalid marker fails locally. No redirect to a submitted URI is allowed on failure.
4. The browser has its own Tomcat session. [AuthorizationFlow](../../dezhban-server/src/main/java/com/khesam/server/security/browser/AuthorizationFlow.java) carries the marker through a password retry, session ID rotation and the one-use result continuation. An existing session leads to a page offering an explicit CSRF-protected sign-out. Restart activation from the app. A reused session or WebAuthn login cannot authorize this operation. Unmarked browser requests keep normal SSO behavior.
5. The code and the link to the exact native flow commit together. The callback still carries only code and state. The app compares state, retains the SHA-256 digest of the code transiently, redeems the code with S256 and erases the code. A bearer token by itself conveys no enrollment authority.
6. Only after the user opts in does the app request an enrollment challenge. The transaction key signs the reservation including the code digest. The server checks actual redemption, saved password freshness and browser token revocation. A second phone follows the same procedure with its own keys.
7. Generate the permanent credential after receiving the challenge. The credential signs enrollment, and the temporary key signs the entire response. [DeviceClients](../../dezhban-server/src/main/java/com/khesam/server/security/DeviceClients.java) checks the client and locks the linked browser token again after attestation. This closes the window during which a code replay could revoke the token. On success retain the opaque device handle and permanent key. Discard the temporary key.

The browser cookie belongs to the system browser. Native requests use no cookies. Explicit logout invalidates that browser session. Removing a registered device blocks subsequent use of its credential. Already issued bearer JWTs can still work offline for the remainder of their five-minute maximum lifetime. See [Phase 10A](10a-walkthrough.md) for removal and reset semantics.

## 3. Returning customer and the Spring Security filter chain

Inspect [IssuingConfiguration](../../dezhban-server/src/main/java/com/khesam/server/config/IssuingConfiguration.java). The servlet chain for POST `/oauth2/token` is stateless. The security context used during this request is discarded afterwards. The token response does not create a browser session.

| Breakpoint | Why it exists |
|---|---|
| [TokenAdmissionFilter](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/TokenAdmissionFilter.java) | Select one exact request shape. Reject Basic plus native proof, cookies, mixed grants, duplicate fields and unexpected parameters before authentication. |
| [NativeClientAuthenticationConverter](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/NativeClientAuthenticationConverter.java) | Convert HTTP into a distinct pending token. The standard [7.2 public client converter](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/web/authentication/PublicClientAuthenticationConverter.java) expects a PKCE code exchange. |
| [NativeClientAuthenticationProvider](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/NativeClientAuthenticationProvider.java) | Reconstruct the verified flow, check installation control over the exact response and require key association. A bad installation signature cannot consume the user's challenge. Spring places the verified client in the request security context. |
| [NativeGrantConverter](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/NativeGrantConverter.java) | Require that specific verified client. Reuse its immutable request instead of accepting another set of parameters or an app-supplied decision. |
| [NativeGrantAuthenticationProvider](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/NativeGrantAuthenticationProvider.java) | Invoke DeviceService once for the human decision. Run scope checks. Supply the user's opaque subject to Spring's [JwtGenerator](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/token/JwtGenerator.java). Keep the verified client as the response principal. |
| [OracleNativeFlowStore](../../dezhban-grants/src/main/java/com/khesam/grants/data/OracleNativeFlowStore.java) | Commit the grant, exact scopes, verified login evidence and JWT metadata together. Only then return Spring's access token response. No authorization code, refresh token, ID token or session result is created on this path. |

Compare the [Spring Security authorization server extension guide](https://docs.spring.io/spring-security/reference/servlet/oauth2/authorization-server/how-to-ext-grant-type.html) with the two provider lists above. A grant provider alone would leave the native request without its verified client. The private identifier is `urn:uuid:6acd1aa6-bdf2-4777-af31-26e7ac79cdf4`.

### Transaction boundaries

The commitment is immutable. Verification, reservation, grant linkage and challenge attachment each require the expected previous state. A separate update checks database time after waiting on a locked flow. The initial proof has 60 seconds. Enrollment lasts at most ten minutes, sign-in two minutes. The device challenge expires at the earliest applicable deadline, including the five-minute password freshness limit.

Never keep a row lock while waiting for the phone, performing remote verification or signing a JWT. A failed operation after reservation can strand a row. Start again with a fresh transaction. Once the device service claims a signed response, the claim survives a later verification failure. A successful login attempt can legitimately exist without a grant if permissions changed or signing failed.

The final transaction locks the account before the client, checks the credential revision, trust and live access, then verifies [consumed challenge provenance](../../dezhban-grants/src/main/resources/grants/native/issue.sql). The unique device attempt constraint is a second defense against duplicate issuance. A lost token response requires a fresh transaction. There is no replay cache containing bearer tokens.

## 4. Wire contract for the test client

Send direct HTTPS POST requests as `application/x-www-form-urlencoded`. Reject repeated names, query parameters, authorization headers and cookies on native requests. Use UTF-8 percent encoding. The controller accepts a declared length of 1–98,304 bytes. The token endpoint accepts 1–8,192 bytes. [NativeForm](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/NativeForm.java) lists the exact shapes. Browser routes retain their own cookie and CSRF rules.

Repeat one base set on all four native routes. The server infers the purpose from the shape.

| Purpose | Base fields |
|---|---|
| ENROLL | `client_id`, space-separated `scope`, `redirect_uri`, `state_digest`, `code_challenge` |
| SIGN_IN | `client_id`, space-separated `scope`, `device_handle` |

| POST path | Additional fields | Result |
|---|---|---|
| `/native/prepare` | None | JSON with flow, issuer, registration, revision, audience, nonce, profile, policy, expires and commitment |
| `/native/attest` | `flow_id`, `installation_key`, `evidence`, `installation_signature` | HTTP 204 |
| `/native/challenge` | `flow_id`, `installation_signature` and only for enrollment `code_digest` | JSON with id, expiresAt and transcript |
| `/native/confirm` | Enrollment only. Add `flow_id`, `code_digest`, `challenge_id`, `credential_key`, `label`, `evidence`, `credential_signature`, `installation_signature` | JSON with device_handle |
| `/oauth2/token` | Sign-in only. Add `grant_type`, `flow_id`, `challenge_id`, `credential_signature`, `installation_signature` | Standard bearer access token response |

### Reproducing the signatures

Use canonical unpadded base64url for binary HTTP fields. Use SHA-256 over the UTF-8 bytes of the actual decoded state or code for their digests. P-256 keys use uncompressed 91-byte DER SubjectPublicKeyInfo. Sign byte arrays with SHA256withECDSA and encode signatures as canonical DER. The evidence encoding belongs to each approved platform verifier. The lab uses a deterministic fixture instead of a certificate chain.

[DeviceProof.fields](../../dezhban-authentication/src/main/java/com/khesam/authentication/security/devicebound/DeviceProof.java) hashes UTF-8 `dezhban.device.v1/`, the domain name and a zero octet, followed by each field's four-byte big-endian byte length and bytes. Use UTF-8 text except where raw bytes are specified. UUIDs are lowercase, numbers decimal and deadlines UTC in Java Instant.toString form. Pass the resulting 32 bytes into the signing algorithm. The outer SHA-256 inside SHA256withECDSA is intentional.

1. Recompute [NativeRequest.commitment](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/NativeRequest.java) using domain `request`. Fields in order are `2`, purpose, issuer, absolute token endpoint, flow UUID, raw nonce, registration UUID, client ID, revision, grant identifier, audience, scope count and each scope in ASCII order. Enrollment uses `authorization_code` and appends callback, state digest text, `S256` and PKCE challenge. Sign-in uses the extension identifier and appends the handle. Reject context mismatches. [NativeRequestTest](../../dezhban-server/src/test/java/com/khesam/server/security/authorization/NativeRequestTest.java) contains an independent known-answer vector.
2. Use domain `native-v2` with stage, flow UUID, nonce text, commitment text, profile, policy version, expiry and final value. The attestation challenge uses stage `attest` with an empty final value. The installation possession signature uses `possession` with the installation public key text. The reservation signature uses `reserve` with code digest text for enrollment or an empty value for sign-in.
3. [DeviceChallenge](../../dezhban-authentication/src/main/java/com/khesam/authentication/data/entity/DeviceChallenge.java) includes a server-side `flow-v2` binding to the same commitment, protected installation key, policy and any password proof. The app treats the returned transcript as a challenge associated with that exact local transaction. Use domain `attest` with the transcript text for permanent credential attestation. The permanent key signs `enroll` with transcript text and raw credential SPKI, or `authenticate` with just transcript text.
4. Sign `installation` with the temporary key over transcript text, credential signature text, credential SPKI text, credential evidence text and label. Keep the final three fields as three empty strings for sign-in. Never replace them with a missing field.

## 5. Migration and operating limits

Run the [master XML](../../dezhban-server/src/main/resources/db/changelog/db.changelog-master.xml) through the existing offline migration profile. The [six XML changesets](../../dezhban-grants/src/main/resources/db/changelog/grants/012a-native/changelog.xml) reference separate [forward SQL](../../dezhban-grants/src/main/resources/db/changelog/grants/012a-native/sql) and [rollback SQL](../../dezhban-grants/src/main/resources/db/changelog/grants/012a-native/rollback).

1. Install typed registration constraints and mutually exclusive browser or device evidence checks before relaxing the browser FK column.
2. Create NATIVE_OAUTH_FLOW in DEZHBAN with common columns first. It holds a bounded transaction, never the password, plaintext verifier, code, JWT or raw app evidence.
3. Add keys, checks and one-use associations to existing tables.
4. Add expiry and registration indexes. Measure cleanup load before partitioning.
5. Create OAUTH_NATIVE_EVIDENCE as a read-only projection of successful verified device attempts. The original browser evidence view stays browser-only.
6. Grant the runtime account restricted read, insert and transition privileges. The application cannot purge rows or enumerate the login audit through this change.

Quiesce writers before DDL. Keep the existing browser profile working while deploying new readers. Only [the offline publisher](../../dezhban-clients/src/main/java/com/khesam/clients/provisioning/ClientPublisher.java) with explicit `publish(change, true)` requests a dual-grant registration. The one-argument method replaces the full set and removes native opt-in. The [registry](../../dezhban-clients/src/main/java/com/khesam/clients/domain/Registration.java) permits the extension only alongside Authorization Code on a public first-party client with a self-contained access token lifetime of at most 300 seconds.

Use [grant maintenance](../../db/oracle/phase-12-expired-grants.sql) before [challenge cleanup](../../db/oracle/phase-10a-expired-challenges.sql). Respect audit holds, drain batches and retain login evidence while referenced. The rollback guard rejects persisted flows, opted-in registrations or historical native grants. Roll forward once used. Oracle DDL commits implicitly. Rehearse migration and rollback against an isolated Oracle 19c service.

## 6. Reproduce and qualify

```sh
mvn clean verify
mvn -pl dezhban-server -am -Poracle-it -Dit.test=OracleNativeIT,OracleDeviceIT,OracleCodeIT,OracleClientsIT verify
```

The second command requires the [disposable Oracle test setup](../../README.md#3-run-the-oracle-integration-test). It writes synthetic accounts, permissions, credentials, login history and grants.

- [NativeHttpsTest](../../dezhban-server/src/test/java/com/khesam/server/security/browser/NativeHttpsTest.java) starts embedded Tomcat with temporary TLS and signing certificates. It runs the shared client simulation against H2 in Oracle compatibility mode, using selected SQL resources, a local schema fixture and test client and entitlement policies. It checks the number of grants, browser codes, saved sessions, tokens and client-attributed successful and failed device attempts.
- [OracleNativeIT](../../dezhban-server/src/test/java/com/khesam/server/security/browser/OracleNativeIT.java) exercises the same HTTPS path with the actual migration, publisher, registry and relational permissions. H2 cannot certify Oracle constraints, runtime privileges, lock behavior or rollback.
- [OracleDeviceIT](../../dezhban-server/src/test/java/com/khesam/authentication/application/OracleDeviceIT.java) isolates credential verification, multiple phones and revocation. [TokenAdmissionTest](../../dezhban-server/src/test/java/com/khesam/server/security/authorization/TokenAdmissionTest.java) checks the closed default. The HTTPS simulation races two completions, rejects mixed grant fields and tests failures before and after the one-use claim.

**Production remains disabled.** The server needs both `authorization-code` and `native-oauth`, the [issuer and signing configuration](12-walkthrough.md), explicit client opt-in, an approved InstallationVerifier and a matching Android [DeviceProfile](../../dezhban-authentication/src/main/java/com/khesam/authentication/security/devicebound/DeviceProfile.java). No production provider ships here. Do not copy the synthetic fixtures to application sources.

For self-distributed APKs follow the [approved Android release policy](12a-native-oauth.md#d-android-apks-distributed-outside-google-play). Qualify the package, version, release signing certificate, attestation roots, revocation, hardware-backed biometric-only controls, locked verified boot and patch policy on real handsets. Test unsupported devices and verifier outages. Require evidence that binds both keys to the same installation, including resistance to cross-device relay. Two valid attestations alone cannot prove this. A persistent installation key would require a separately reviewed storage and revocation design. Ensure notifications, independent device removal, source throttling at the edge and operational monitoring before rollout. If native evidence is unavailable, start a separate browser login. Never exchange a failed native proof for a token.
