# Phase 12A · Native device enrollment and browserless OAuth

**Approved database and protocol design** · [Implementation walkthrough](12a-walkthrough.md) · Oracle 19c, DEZHBAN, Spring Security 7.2.0

## 1. Database decision

I recommend **one short-lived transaction table, one restricted evidence view and targeted amendments to client and grant constraints**. Reuse the [Phase 10A credential and challenge tables](../../dezhban-authentication/src/main/resources/db/changelog/authentication/010a-device/sql/01-tables.sql) and [Phase 12 grants, scopes and JWT metadata](../../dezhban-grants/src/main/resources/db/changelog/grants/012-authorization-code/sql/01-tables.sql). No second schema, Redis store, native session, new password store or additional token table.

The distinction that drives the schema is **how the user authenticated versus how the client receives authority**.

- The first login and enrollment on each phone use the existing system-browser Authorization Code flow with S256. Only a fresh password entered on Dezhban can establish the account evidence for enrollment. The native app never handles it.
- On a return visit, the device-bound key is an authentication method. To exchange that proof without opening a browser, I recommend an explicitly enabled private OAuth extension grant for the first-party mobile client. The signature proves possession. A separate authorization decision still determines scopes.
- A native login produces a successful LOGIN_ATTEMPT. It has no LOGIN_SESSION_RESULT or authorization code. Phase 12 currently requires a saved browser session for every grant. Inventing a session would make the security audit misleading.

```text
OAUTH_CLIENT ──< OAUTH_CLIENT_GRANT_TYPE      explicit per-registration opt-in
      │
      └──< NATIVE_OAUTH_FLOW ── 0..1 DEVICE_BOUND_CHALLENGE
                  └──────────── 0..1 OAUTH_GRANT   enrollment's browser grant only

LOGIN_ATTEMPT ── 0..1 LOGIN_SESSION_RESULT ──< OAUTH_GRANT   interactive or reused
LOGIN_ATTEMPT ──────────────────── 0..1 OAUTH_GRANT   verified native attempt
                                             ├── 1..32 OAUTH_GRANT_SCOPE
                                             ├── 0..1  OAUTH_AUTHORIZATION_CODE   browser only
                                             └── 0..1  OAUTH_ACCESS_TOKEN
```

Each login attempt has at most one session result. A saved session may support multiple browser grants. A native attempt can yield at most one grant. Native flows never create an enrollment grant of their own.

### A. NATIVE_OAUTH_FLOW

The grants module owns this cross-request state. A phone can leave the app, complete a web login, return through a claimed HTTPS link and present a proof without a Tomcat cookie. Oracle must relate these events to the same initiating installation. The existing challenge starts later, after application verification. It cannot safely carry the earlier browser transaction.

Columns below follow SQL declaration order. Shared properties come last in any mapped entity. UUID means canonical lowercase VARCHAR2(36 CHAR). Instant means TIMESTAMP(6) WITH TIME ZONE normalized to UTC microseconds. Digest means RAW(32) with an exact 32-byte check. All columns are mandatory except those marked conditional.

| Column | Type | Meaning and integrity |
|---|---|---|
| ID | UUID | Server-generated transaction ID and primary key. A lookup reference with no independent authority. |
| CREATED_AT, EXPIRES_AT | instant each | Immutable. Strictly positive duration, at most ten minutes for ENROLL and two minutes for SIGN_IN. |
| VERIFIED_AT | instant, conditional | First successful application and temporary-key verification. Set once within the first 60 seconds. |
| RESERVED_AT | instant, conditional | One-use reservation immediately before starting the existing device challenge. |
| PURPOSE | VARCHAR2(12 CHAR) | ENROLL or SIGN_IN. Cannot change. |
| CLIENT_REGISTRATION_ID | UUID | FK to OAUTH_CLIENT.ID. Verify first-party eligibility on each transition. |
| CLIENT_VERSION | NUMBER(19,0) | Registration revision, zero through Long.MAX_VALUE. |
| NONCE | RAW(32) | Exactly 32 fresh random bytes for the initial application proof. |
| REQUEST_DIGEST | digest | Commitment to the exact approved request described below. Immutable from creation. |
| PROFILE_ID, POLICY_VERSION | VARCHAR2(64 CHAR) each | Server-selected, nonblank trust profile and revision. Reject withdrawal or change mid-flow. |
| INSTALLATION_TAG | UUID, conditional | Opaque server-derived installation rate-limit tag. No hardware serial or advertising identifier. |
| INSTALLATION_SPKI | RAW(91), conditional | Exact canonical 91-byte temporary P-256 public key, distinct from the biometric credential. |
| EVIDENCE_DIGEST | digest, conditional | Fingerprint of the accepted application evidence for investigation. |
| BROWSER_GRANT_ID | UUID, conditional | Unique FK to OAUTH_GRANT.ID. ENROLL only. Associate during interactive password code issuance. |
| CHALLENGE_ID | UUID, conditional | Unique FK to DEVICE_BOUND_CHALLENGE.ID. Set once after reservation. |

**Checks and transitions**

- VERIFIED_AT, tag, temporary key and evidence digest are either all absent or all present. Enforce explicit null checks. Require creation ≤ verification ≤ reservation < expiry when those milestones exist. A browser grant needs verified ENROLL. An enrollment reservation additionally needs that browser grant. SIGN_IN always has a null browser grant. A challenge requires a reservation.
- Set each transition field only once with a conditional update from its expected prior state. Check affected rows and database time after lock waits. Enforce purpose, registration, revision, owner and exact transcript across tables in the service. An FK alone cannot check those facts.
- Index (EXPIRES_AT, ID) and (CLIENT_REGISTRATION_ID, CREATED_AT). The two unique keys cover their FK lookups. Keep the existing challenge's unique password-attempt reservation. No sequence, new partition key or background status updater. Measure abandoned starts, cleanup cost and redo before considering UTC range partitions.
- Store no raw state, verifier, code, JWT, secret, biometric, PIN or full attestation payload here. The app resubmits the exact requested scopes for comparison. Keep the enrollment state digest locally through the offer and return it for any required reconstruction. Only successful grants persist the normalized historical scope set.

### B. Explicit registration opt-in

Fixed private grant identifier **`urn:uuid:6acd1aa6-bdf2-4777-af31-26e7ac79cdf4`**. This is an absolute URI for [RFC 6749 §4.5](https://www.rfc-editor.org/rfc/rfc6749#section-4.5). It is a proposed protocol constant, independent of client IDs, environment hosts and transaction IDs. Display it as *Native device sign-in* in operator documentation.

| Existing object | Proposed amendment |
|---|---|
| OAUTH_CLIENT | Add a unique parent key (ID, CLIENT_CATEGORY) for typed references. No new setting or secret. |
| OAUTH_CLIENT_GRANT_TYPE | Append nullable NATIVE_CATEGORY VARCHAR2(30 CHAR). Add FK (CLIENT_REGISTRATION_ID, NATIVE_CATEGORY) to the typed parent key. Replace CLIENT_GRANT_MODE_CHK. Only the extension requires DELEGATED and a non-null FIRST_PARTY_MOBILE category. Require null for both existing grant types and preserve their existing mode checks. |
| Registration reader and publisher | Preserve authorization_code for every interactive client. Permit exactly one additional grant on an explicitly enabled first-party registration. Publish the entire set and increment VERSION atomically. Expose both through the Spring registration and a typed native eligibility check. |

The nullable discriminator is a small duplication that lets Oracle reject an extension grant on a Sokan or partner client, even during direct SQL provisioning. Existing rows need no backfill. The registration-leading primary key already supports per-client reads. Check parent maintenance plans before adding a second child index. Existing registrations remain browser-only until republished. Keep client authentication method `none`, S256 for browser use, active delegated scopes, one audience, explicit consent exemption and the Phase 12 JWT ceiling. No machine, Sokan, partner, reference-token or refresh path gains access.

### C. Native grant provenance

Preserve the [existing browser FK and checks](../../dezhban-grants/src/main/resources/db/changelog/grants/012-authorization-code/sql/02-keys.sql) wherever applicable. Make LOGIN_ATTEMPT_ID nullable and append two columns to OAUTH_GRANT.

| LOGIN_MODE | LOGIN_ATTEMPT_ID | DEVICE_ATTEMPT_ID · UUID | DEVICE_KEY_VERSION · NUMBER(19,0) |
|---|---|---|---|
| INTERACTIVE or REUSED | Required FK to LOGIN_SESSION_RESULT.ATTEMPT_ID | Null | Null |
| DEVICE_BOUND | Null | Required, unique FK to LOGIN_ATTEMPT.ID | Required, zero through Long.MAX_VALUE |

Replace OAUTH_GRANT_PROFILE_CHK with the exclusive alternatives above while retaining every existing mode, revision, audience and time rule. Install the new check before relaxing nullability. An optional unique key permits multiple null browser rows in Oracle. The native attempt identifies the exact authenticator through audited evidence. The version records the revision that actually signed. No FK from a permanent grant to an expiring challenge.

Keep [OAUTH_GRANT_EVIDENCE](../../dezhban-grants/src/main/resources/db/changelog/grants/012-authorization-code/sql/04-evidence.sql) browser-only. Add **OAUTH_NATIVE_EVIDENCE** as a read-only projection of grant, login attempt, client, account, authenticator and device credential. Require DEVICE_BOUND, SUCCESS and VERIFIED, matching client and registration, mobile owner, stable subject, correct method and the recorded authenticator. Expose only grant ID, attempt ID, internal user and authenticator IDs, correlation and original start time. Verify current key status and revision separately so historical evidence survives revocation. No general runtime SELECT on login history.

Native issuance must insert one parent, its exact scope set and one JWT record in the same commit, with exactly one matching evidence row. Never insert a code. Require the device attempt to equal the consumed challenge ID linked to that SIGN_IN flow. Verify the decision binding against the server-rebuilt handoff before writing. Preserve the existing one-token-per-grant constraint. The [current cleanup job](../../db/oracle/phase-12-expired-grants.sql) starts from codes and would miss every native grant. Extend maintenance to select expired native records from token expiry, then delete token, scopes and parent in that order. Never delete source attempts while their grants remain.

### D. Android APKs distributed outside Google Play

The organization signs every APK and distributes it directly. Android is the only current target. **Keep the app a public OAuth client.** There is no shared client secret. The registry answers whether the named client may use the native grant. Dezhban needs separate evidence that the caller controls a key created for the approved app. Anyone can copy a public client ID or report the expected certificate fingerprint.

**Release policy.** Provision a versioned Android trust profile from the organization's release pipeline. Associate it with the first-party registration on the server. Record the exact package name, allowed version codes and SHA-256 digest of the DER-encoded APK signing certificate. Keep the release private key exclusively in the signing system. Use a distinct signing identity for development. Review certificate rotation before shipping an update and define when the old signer stops being accepted. This proposal has no Google Play installation, licensing or store-recognition requirement.

**How the proposed verifier decides**

1. Dezhban issues a fresh nonce and transaction ID. The app creates a temporary P-256 key in Android Keystore with an attestation challenge derived from the versioned request commitment, including that nonce and transaction. The app returns the certificate chain and signs the transaction, including the new public key.
2. Dezhban validates the certificate path to a maintained, explicitly approved hardware attestation root and checks revocation. Parse the trusted attestation extension according to the [Android verification guidance](https://developer.android.com/privacy-and-security/security-key-attestation). Check the expected challenge, attested key and proof of possession. Require approved TEE or StrongBox security levels, locked verified boot and supported OS and patch levels.
3. Inspect the OS-reported [attestationApplicationId](https://source.android.com/docs/security/features/keystore/attestation#attestation-application-id) inside the verified evidence. Check the complete package, version and signer sets against the release policy. Reject unexpected shared-UID packages or additional signers. The hardware attestation root authenticates the evidence. The APK signing certificate identifies the approved publisher within that evidence.
4. Bind the verified key to this one transaction and require its signature again at completion. Independently enforce the [Phase 10A biometric key policy](10a-device-bound.md#6-platform-assurance-before-rollout) for the enrolled credential. The temporary key alone cannot authorize a user login.

For example, a repackaged APK may present the correct client ID, package name and version. If it was signed by another party, the attested signer digest differs and step 3 rejects it. A genuine installation replaying old evidence fails step 2. A valid signer match does not establish an exact binary hash or continuous runtime integrity. It depends on OS integrity and protection of the release key.

**Pilot and fallback.** Test the final distributed APK on representative handsets, including devices without Google services. Attestation can depend on vendor provisioning, supported roots, connectivity and available attestation capacity. Measure latency and failure rates for fresh key creation on each login. Verify [Android App Links](https://developer.android.com/training/app-links/verify-android-applinks) using the release package and signing certificate. App Links protect the browser return and PKCE protects code redemption. Neither authenticates a direct API request. If evidence is insufficient, deny native enrollment and sign-in. Offer a separate browser Authorization Code flow with S256 and a verified callback where available. Never downgrade a failed native request into a token response.

**Production gate.** Two independently attested keys do not by themselves establish that both reside on the same handset. A fresh temporary key also cannot supply a stable installation tag across transactions. The one-table proposal covers the isolated verifier exercise. Before rollout, require a reviewed solution for the key association and installation tag. If that requires registering a persistent installation key, review durable storage for its public key, app identity, policy and revocation separately. Never substitute a caller-chosen UUID, hardware serial or an expiring flow row. Keep the native path disabled until a real verifier satisfies these requirements.

## 2. First phone and replacement phone

Follow the [approved password policy](../decisions/002-native-device-enrollment.md). No new OTP, repeat Mofatesh identification, second administrator or old phone approval. Application verification proves which installation participates. It does not impose another identity check.

1. **Prepare the return.** The app generates fresh state and a PKCE verifier locally. It submits the first-party client ID, exact verified callback, S256 challenge, a digest of state and explicit scopes to an HTTPS native preparation route. The server validates registration, origin configuration and bounds, generates a transaction and nonce and returns the deadline. Rate-limit before allocating any row.
2. **Verify the initiating installation.** Apply the [Android release policy](#d-android-apks-distributed-outside-google-play). Require approved application identity and fresh platform evidence bound to the server nonce, transaction, request digest and a fresh temporary installation public key. Verify possession of that key. Derive a pseudonymous rate-limit tag from trusted installation evidence, never from a caller-selected value. A verifier that cannot establish this binding must deny the feature.
3. **Use the system browser.** Only the opt-in profile permits one additional authorization parameter, `dezhban_enrollment`, containing the opaque transaction ID. Preserve the seven ordinary Phase 12 fields and exact redirect validation. Recompute the request digest. Reject expired, substituted or unverified references locally. Require a new password sign-in on Dezhban. Bind the marker to the original browser flow, including password retries. If an existing session is present, offer an explicit CSRF-protected sign-out and restart for enrollment. Never silently sign out on GET. Ordinary SSO and WebAuthn login remain available without enrollment.
4. **Bind the grant.** When the [code issuer](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/CodeIssuer.java) commits the grant, conditionally attach its ID to the verified transaction in that same commit. Check INTERACTIVE, PASSWORD, matching attempt and client, account and time. Only one tab can win. The normal callback still contains only code and state. The app verifies the return and performs the existing S256 exchange. No enrollment secret goes into a URL or token claim.
5. **Offer biometric activation.** The app keeps the digest of the returned code transiently before erasing the code. After redemption it can offer activation or defer. On acceptance require a temporary-key signature over the enrollment purpose, issuer, transaction, nonce, request digest and that code digest. Reconstruct the expected message from Oracle. Require the exact linked code consumed, its token record present and unrevoked, the client current and the original saved password fresh. The request ID, a JWT or an old password session alone cannot start enrollment.
6. **Create the long-lived key only after opt-in.** Construct [DeviceBound.Handoff](../../dezhban-authentication/src/main/java/com/khesam/authentication/api/DeviceBound.java) internally. Use [DeviceService.enroll and confirm](../../dezhban-authentication/src/main/java/com/khesam/authentication/application/DeviceService.java). Recheck binding and eligibility at confirmation. Require the attested new key, biometric-gated proof and separate installation signature. Use the earliest of transaction expiry, five minutes from password verification start and two minutes from challenge creation. Equality is expired. Discard the temporary key when finished or abandoned.

The approved Phase 10A design permits independent keys on several phones. Preserve remote removal and account-wide compromise reset. A stolen password can still let someone enroll a phone they control. Require independent enrollment notifications and a clear revocation path before rollout. Neither an app-generated device ID nor a generic OS biometric availability check supplies assurance.

## 3. Returning customer · no browser

| Stage | Server decision |
|---|---|
| Prepare | Accept only an explicitly opted-in, active FIRST_PARTY_MOBILE client. Resolve the audience server-side. Require the registered opaque device handle and 1–32 distinct delegated scopes. Prepare a new SIGN_IN transaction and verify the initiating app and its temporary key as above. |
| Challenge | Reserve the verified transaction once. Rebuild the internal handoff without a password. Ask DeviceService.authenticate for a fresh challenge for this client and credential. Bind the resulting challenge ID to the reservation before responding. Display the intended sign-in context. |
| Token request | The device prompts for local biometric approval. The credential signs the bound challenge and the installation key signs the completed response. Send the exact extension grant type, client_id, flow ID, challenge ID, scope set, device handle and both signatures in a single HTTPS form POST to /oauth2/token. No password, secret, browser cookie, redirect, access token or PKCE field. |
| Client and user proof | Resolve the client from the verified transaction. Check the installation proof over the submitted response before consuming anything. Invoke DeviceService.verify once for the enrolled key. Reject invalid or expired evidence and never accept a serialized Decision. |
| Authorization | Check the returned binding, attempt, subject, authenticator revision and registration. Re-evaluate the exact scopes with the account's live permissions and the client ceiling. Require the full requested set. The human and the public client remain distinct principals. |
| Issue | Sign a short-lived access JWT and commit the native grant, evidence check, scopes and JWT metadata together. Only after commit send the SAS response. No refresh token, ID token, code or servlet login. |

**Why an extension grant?** A browser-based device login could keep the standard code grant but would reopen a browser at each interactive sign-in. The recommended private extension trades interoperability for the requested native experience. Its use is limited to software we control. The [device authorization grant](https://www.rfc-editor.org/rfc/rfc8628) addresses devices with limited input and requires another approval interaction. Client credentials represent the service itself. A password grant would expose the password to the app and conflicts with [current OAuth security guidance](https://www.rfc-editor.org/rfc/rfc9700#section-2.4). Keep the existing browser flow as the recovery and compatibility path.

### Exactly what must be bound

[DeviceProof.binding](../../dezhban-authentication/src/main/java/com/khesam/authentication/security/devicebound/DeviceProof.java) already covers the issuer, transaction, registration, revision, client ID, correlation, deadline, installation identity, temporary key, profile and optional password proof. The original Phase 10A binding omitted the OAuth grant, scopes and audience. Phase 12A covers these through the request digest. A database association alone would leave the signed intent incomplete.

- Add an immutable request digest to the internal handoff and a versioned protocol transcript. Use the existing SHA-256, domain separation and length-prefixed UTF-8 field convention. Freeze interoperable vectors before exposing any endpoint. Never accept a digest supplied as a substitute for recalculating the request.
- In order, commit to version, purpose, issuer, exact token endpoint, transaction ID, nonce, registration UUID, public client ID, decimal revision, grant identifier, audience, scope count and each exact case-sensitive scope sorted by ASCII bytes. Reject duplicates, empty entries, noncanonical binary fields and extra parameters. For ENROLL append the exact callback, state digest, S256 method and challenge. For SIGN_IN append the credential handle. Bind the profile revision and deadlines in the signed ceremony. Use the transaction ID as the correlation for native ceremonies and retain the original password correlation separately.
- The server reconstructs this commitment at each transition. The app must compare the server context with the request it initiated before prompting. A server-provided opaque digest alone is insufficient for the app to check what it signs. Publish the exact nonsecret transcript inputs needed by the client. Reject any older transcript on these routes. Drain old challenges during rollout.
- Validate a fresh app/installation proof independently of the enrolled signing key. Require the platform verifier to establish the required installation and key association, including resistance to cross-device relay. A temporary proof key protects the transaction. Only the permanent biometric-gated key is enrolled. Neither key is a client secret. The access JWT remains a bearer token. A device-bound login cannot prevent someone copying a subsequently stolen bearer token. [DPoP](https://www.rfc-editor.org/rfc/rfc9449) would require a separate resource-server and token-binding design.

### Concurrency and failure

Preserve the [existing transaction boundaries](10a-walkthrough.md#4-replay-failures-and-concurrency). Verify application evidence outside locks. Reserve the flow atomically, call the challenge service without holding a lock, then conditionally attach the challenge. A crash between those commits may leave an unusable reservation or orphan challenge. Let it expire, reconcile it and require a new transaction. Never associate by guessing from the last login or by searching for the newest challenge.

Installation proof failure cannot burn the credential challenge. Once claimed, it remains spent even if the device signature fails or the process crashes. DeviceService records a successful login independently of token issuance. A denied scope, signing outage or lost response requires a new sign-in transaction. Never exchange an audit row, return a previous JWT or automatically retry the same signature.

Before the final write, lock the account and native registration in the same order used by revocation. Check expiry after lock waits, current client revision and cutoff, account cutoff, device ownership, active status, key version, applicable trust policy and authorized scopes. Keep signing and network calls outside these locks. Use the decision's **original challenge creation time** for evidence freshness. The unique native attempt FK prevents two grants even if verification is accidentally reused. A revoke committed first blocks issuance. A JWT already issued can remain usable offline for its remaining lifetime, at most five minutes in this profile. Removing one phone must leave other phones and browser sessions intact. Preserve account-wide compromise reset.

## 4. Spring Security and package boundaries

Verified against the resolved Spring Security 7.2.0 authorization server and config JARs. The [current token chain](../../dezhban-server/src/main/java/com/khesam/server/config/IssuingConfiguration.java) explicitly replaces the defaults. Spring's [PublicClientAuthenticationConverter](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/web/authentication/PublicClientAuthenticationConverter.java) first requires a PKCE code request. Adding only a token grant provider would leave the native client unauthenticated.

| Owner | Proposed responsibility |
|---|---|
| clients · Registration, ClientPolicy, ClientPublisher and DezhbanRegisteredClients | Publish the opt-in grant and expose native eligibility. Preserve the existing [browser and machine decisions](../../dezhban-clients/src/main/java/com/khesam/clients/api/ClientPolicy.java). Add a dedicated native decision without making a native proof valid on a browser route. |
| server.web and server.security.authorization | A NativeFlowController accepts bounded preparation and enrollment requests. A NativeFlowService assembles the trusted handoff and coordinates the existing APIs. Extend the [browser request policy](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/AuthorizationRequestPolicy.java) and CodeIssuer only for marked enrollment. No app-supplied principal or subject. |
| server.security.authorization and server.config | Add a dedicated NativeClientAuthenticationConverter and provider for the installation proof, plus NativeGrantConverter, NativeGrantAuthenticationToken and NativeGrantAuthenticationProvider for user proof and issuance. Register through the SAS client authentication and token endpoint converter/provider lists. Reuse the configured JWT generator and response handler with the human subject and approved API audience. |
| authentication · DeviceBound, DeviceService and DeviceProof | Version the request binding. Share installation response validation with the client stage. Only DeviceService consumes challenges. Keep application attestation behind an explicit verifier, separate from the existing [credential profile](../../dezhban-authentication/src/main/java/com/khesam/authentication/security/devicebound/DeviceProfile.java). No OAuth token generation here. |
| grants · api and data | Own NativeFlowStore and native issuance alongside [GrantStore](../../dezhban-grants/src/main/java/com/khesam/grants/api/GrantStore.java). Keep proof types distinct from browser grants. Use scalar references and separate SQL resources. No imports from server, clients or authentication. |

Use an additional opt-in native profile requiring authorization-code, never authorization-lab. Keep ordinary browsers unchanged and the native routes stateless. The new native routes require direct HTTPS, no-store responses, explicit body limits and strict input schemas. Reject browser cookies as proof and never accept evidence through query strings. Separate the [token admission rules](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/TokenAdmissionFilter.java) by exact grant type. Match a single permitted form shape before invoking converters. Reject Basic credentials, mixed grants and duplicate fields on the native path. Never let a failed native proof fall through to a client-ID-only alternative. No global weakening of CSRF or browser authorization.

The trusted application verifier and approved [platform profiles](10a-device-bound.md#6-platform-assurance-before-rollout) are **production dependencies still missing**. Start with synthetic verifiers confined to test sources. With no approved verifier, disable native activation and sign-in while keeping browser password and WebAuthn available. Keep iOS outside this pilot. Accept no device-PIN fallback or synced credentials in this native policy. No physical device is approved by this proposal.

## 5. Migration and acceptance

Apply the [Oracle 19c SQL and XML changesets](../../dezhban-grants/src/main/resources/db/changelog/grants/012a-native) following 012-authorization-code in the [master](../../dezhban-server/src/main/resources/db/changelog/db.changelog-master.xml). Add typed client keys, grant columns and replacement checks first. Create the flow table, constraints and supporting indexes, then the read-only view and privileges. No new DBA privilege beyond the existing owner CREATE VIEW. Restrict DEZHBAN_APP to SELECT, INSERT and column-specific transition updates on the new table and SELECT on the new view. Preserve existing audit restrictions. No runtime deletes.

Quiesce writes before migration or rollback. Leave every existing client opted out. Deploy compatible readers before publishing new grant rows. For an empty deployment reverse dependencies through Liquibase. Guard rollback before the first DDL if any native flows, opt-ins or native grant history exist. Roll forward once used. A previous reader expects exactly one grant per interactive registration and would reject a dual-grant client.

Clean up expired temporary rows before deleting referenced challenges or grants. Retain at least the existing one-day lab investigation window and respect audit holds. Handle native JWT expiry separately from browser code expiry. Keep permanent device registrations and audit history independent. Test retention and FK maintenance on the actual Oracle 19c release.

**Acceptance exercises**

- Enroll A and B independently through real HTTPS password sign-ins. Reject replay, missing callback proof, reused sessions, WebAuthn-only enrollment, client substitution, swapped transaction keys and a bearer JWT used alone.
- Exercise ordinary browser Authorization Code, Sokan hardware, mobile WebAuthn and the non-issuing lab with native support disabled and enabled. Test all four client categories, client withdrawal and a missing verifier.
- Mutate scope, handle, audience, callback, state, challenge, version and issuer independently. Verify failures create no grant or token. Test application proof failure before claim and device proof failure after claim.
- Race duplicate completions and revocation. Verify one native login attempt per claimed challenge, at most one grant and token, no session or code, no password lockout side effects and no renewed authority after expiry. Simulate crashes between commits, failed signing, lost responses and cleanup.
- Test the actual signed APK on approved hardware. Reject the same package and client ID signed with a different certificate, an unapproved version, unsupported trust chain, stale challenge, unavailable evidence and a cross-device relay. Verify no native grant is issued on failure.
- Apply bounded source, installation and account throttling before expensive processing. Keep credentials, raw device identifiers and evidence out of logs. Verify signatures and claims independently. Require vendor evidence, physical testing, revocation drills and notifications before production.

**Approved scope** covers the database changes, first-party-only extension grant, enrollment binding, versioned signed intent and isolated test scope. Production platform approval, refresh, sender-constrained API tokens and immediate offline revocation remain separate decisions.
