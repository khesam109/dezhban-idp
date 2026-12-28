# Phase 16C · Android refresh and proof of possession

**Database and security proposal for approval** · Baseline [Phase 16B](16b-walkthrough.md) at `0c39323`. Documentation only. All mobile issuance remains unchanged until approval and implementation.

## 1. Decision and database impact

I recommend **one new replay table, two columns on NATIVE_OAUTH_FLOW and four on OAUTH_GRANT**, all in DEZHBAN. Reuse the client grant rows, device enrollment, grant scopes, refresh families, generations, access JWT history and operator audit. Keep Liquibase XML as the entry point, with separate Oracle 19c forward and rollback scripts after approval.

Pilot this with one new first-party Android registration, disabled by default. Keep the APK public with client authentication method `none`. Use a **fresh, non-exportable DPoP signing key per grant**. Require proof for all pilot access tokens. Only a successful Phase 12A device-bound sign-in may start a refresh family. Neither a password nor a successful WebAuthn login alone confers background renewal.

| Path | Access | Renewal |
|---|---|---|
| Existing registrations, including Sokan | Existing behavior | Existing policy, including the opt-in [Sokan pilot](16b-refresh-http.md) |
| Android pilot, fresh browser password login linked to device enrollment | Short DPoP-bound JWT after authorization code, S256 and proof | None. Keep the original standalone enrollment evidence. |
| Android pilot, subsequent device-bound native sign-in | DPoP-bound JWT | Rotating opaque credential bound to the same key |
| Android pilot, unlinked browser request, missing proof or failed attestation | Reject | No fallback to bearer issuance |
| Third-party apps and application providers | Outside the pilot | No change |

**Proposed lab limits** · Access JWT at most five minutes. Renewal idle 15 minutes. Absolute expiry one hour after the original device authentication evidence. Credential use must never extend that ceiling. Retain the existing first-party native consent exemption for this isolated test, with explicit disclosure of background access during opt-in. If the business requires an auditable user approval for each native grant, review that separately before rollout. The Sokan notice cannot supply that evidence.

### Relationships

```text
OAUTH_CLIENT ── registration revision ──┬── NATIVE_OAUTH_FLOW (short lived)
                                      │      verified DPoP thumbprint + evidence digest
                                      │      copied once after trusted verification
                                      └── OAUTH_GRANT (immutable binding and policy snapshot)
                                            ├── browser enrollment code or native login evidence
                                            ├── OAUTH_GRANT_SCOPE
                                            ├── OAUTH_ACCESS_TOKEN (one JTI per JWT)
                                            └── optional OAUTH_REFRESH_FAMILY
                                                  └── OAUTH_REFRESH_TOKEN (one digest per generation)

OAUTH_DPOP_REPLAY (proof key thumbprint, proof ID digest)   independent short retention
```

A grant owns a single proof key across A0, R0, A1, R1 and later generations. Rotating a refresh secret preserves the key. A new key requires a new sign-in. Binding only the family would leave enrollment tokens unprotected. Repeating the binding on every JWT and refresh row would allow contradictory values. The flow may expire while the grant is live, so a lookup through the flow cannot be the lasting source of truth.

### A. Extend NATIVE_OAUTH_FLOW

| Proposed column | Oracle 19c type | Meaning |
|---|---|---|
| DPOP_JKT | RAW(32), nullable | SHA-256 JWK thumbprint of the verified proof key |
| DPOP_EVIDENCE_DIGEST | RAW(32), nullable | SHA-256 digest of the accepted DPoP key attestation evidence in the versioned verification format |

Both values must be absent together or present together, exactly 32 bytes each. Non-null values require VERIFIED_AT, the installation proof and the existing profile and policy version. Use explicit null checks to avoid Oracle accepting an UNKNOWN check result. Extend the existing [one-time verification update](../../dezhban-grants/src/main/resources/grants/native/verify.sql) to set both fields atomically. Grant DEZHBAN_APP UPDATE only on the two additional columns alongside its [existing flow privileges](../../dezhban-grants/src/main/resources/db/changelog/grants/012a-native/sql/06-runtime.sql). No raw attestation chain, private key or biometric material enters the row.

[NativeFlowService](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/NativeFlowService.java) computes REQUEST_DIGEST before the handset receives its attestation challenge. Keep that initial digest immutable. The new transcript version must identify the DPoP requirement at creation. After the keys exist, bind the original digest, the two distinct public keys and evidence digests in a second signed statement. Bind the resulting verified thumbprint into later browser and device challenges. A client cannot switch an ordinary in-flight transaction to the pilot.

Require a fresh key for each pilot flow. A unique index on non-null DPOP_JKT prevents reuse across retained flows. Legacy flows retain nulls. The named pilot must reject missing values even if a database check permits null for compatibility.

### B. Extend OAUTH_GRANT

| Proposed column | Oracle 19c type | Source |
|---|---|---|
| DPOP_JKT | RAW(32), nullable | Verified flow thumbprint |
| DPOP_EVIDENCE_DIGEST | RAW(32), nullable | Verified flow evidence digest |
| DPOP_PROFILE_ID | VARCHAR2(64 CHAR), nullable | Server-selected verification profile |
| DPOP_POLICY_VERSION | VARCHAR2(64 CHAR), nullable | Reviewed release and attestation policy revision |

All four fields must be null together or present together. Check both raw lengths, nonblank policy values and eligible login modes INTERACTIVE or DEVICE_BOUND. A unique index on non-null DPOP_JKT enforces one retained grant per proof key. Each table needs its own uniqueness check because flow and grant retention differ. Cross-table correspondence is enforced by the locked writer. Copy from the verified flow and check the same registration, revision, purpose, transaction and proof binding. Never copy a form-supplied thumbprint into a grant. Preserve the existing runtime SELECT and INSERT privileges without adding UPDATE.

A missing binding on a pilot grant, any partial binding, or a token claim inconsistent with Oracle must fail closed. Use the registration revision and grant evidence together. The enrollment grant must still respect its original deadline even after the flow is purged. Recheck the recorded profile and policy version at renewal and introspection. Withdraw access when the policy is retired. Never treat a malformed bound token as an ordinary bearer token. No backfill or automatic conversion of existing grants.

### C. New OAUTH_DPOP_REPLAY

| Column | Oracle 19c type | Rule |
|---|---|---|
| CREATED_AT | TIMESTAMP(6) WITH TIME ZONE | Mandatory, Oracle acceptance instant |
| EXPIRES_AT | TIMESTAMP(6) WITH TIME ZONE | Mandatory, strictly after creation |
| DPOP_JKT | RAW(32) | Mandatory, exact 32-byte verified thumbprint |
| PROOF_JTI_DIGEST | RAW(32) | Mandatory, SHA-256 of the UTF-8 bytes of the exact case-sensitive proof jti |

Use primary key **(DPOP_JKT, PROOF_JTI_DIGEST)** and an expiry index on EXPIRES_AT. The proof jti identifies a request. The access JWT's jti identifies an issued token and can appear on many legitimate requests. Never substitute one for the other. No surrogate ID, sequence, grant FK or copy of the HTTP body. A first proof can precede grant creation. Its replay record must survive a failed grant transaction.

For the lab, accept an iat up to 60 seconds old with at most five seconds of future skew. Retain a unique claim for 120 seconds after acceptance, even if the request later fails. Bound the expiry in the database. Use database time for the definitive freshness check. A unique insert is the admission decision across instances. A prior SELECT cannot serialize two requests. Commit the claim independently before any protected side effect or token spend, after proof validation and matching the expected key. For simultaneous token requests the matching flow or grant supplies that key even if a predecessor has already been consumed. Reject duplicates, timeouts and unavailable storage without authorizing the request. Recheck proof freshness after material waits. A fresh request always needs a new proof.

Grant DEZHBAN_APP INSERT only on this table. A separate maintenance principal removes expired rows in bounded batches. No direct database access for the banking API. No live eviction to relieve pressure. Start unpartitioned. A time-partitioned table needs global uniqueness across the time boundary and an Oracle licensing review. A UTC partition superclass adds no value to this JDBC writer.

At an illustrative **5,000 protected requests per second**, steady state is roughly **600,000 live rows** plus cleanup lag and 432 million inserts per day before counting grant requests. This scenario is deliberately different from 5,000 concurrent people. Measure actual API rates, bursts, redo, commit latency, cleanup lag and index growth before production. A shared atomic replay cache with bounded TTL is a reasonable production alternative if the measured cost is excessive. This decision is independent of Tomcat session storage.

### D. Reuse client and token tables

[CLIENT_REFRESH_MODE_CHK](../../dezhban-grants/src/main/resources/db/changelog/grants/016a-refresh/sql/06-clients.sql) already permits a delegated refresh row with both limits and null NATIVE_CATEGORY. The [native extension row](../../dezhban-grants/src/main/resources/db/changelog/grants/012a-native/sql/01-profiles.sql) carries FIRST_PARTY_MOBILE and the existing category FK. Keep these separate rows. The publisher and runtime must both validate the complete combination.

- Require exactly authorization_code, the existing private native grant and refresh_token. Require an active first-party public client, no verifier, explicit native exemption, reviewed App Link callbacks, S256, one audience, approved scopes and the pilot limits.
- Select the pilot by an explicit allowlist and registration revision. The grant combination mandates DPoP even if activation is off. An inactive pilot is unavailable. Publishing must never downgrade it into an ordinary bearer registration.
- Keep [Sokan registration validation](../../dezhban-clients/src/main/java/com/khesam/clients/domain/Registration.java) and the [Sokan allowlist](../../dezhban-clients/src/main/java/com/khesam/clients/security/RenewalPilot.java) independent. No Basic secret in the Android application. No new OAuth grant type for the proof.
- Use the existing refresh family, generation keys and per-JTI metadata. The current [code consumption check](../../dezhban-grants/src/main/resources/grants/consume.sql) equates a registration's refresh row with renewable code exchange. Split that decision by the server-verified path. The pilot's linked enrollment code must remain standalone with null REFRESH_GENERATION. No request parameter can select the exemption.

## 2. Android trust and user experience

DPoP means Demonstrating Proof of Possession. The app signs a short-lived request proof so a copied token alone cannot authorize an API call. Three different keys answer different questions.

| Key | Purpose | Lifetime and user presence |
|---|---|---|
| Existing installation transaction key | Attested participation of the reviewed app in a particular flow | Temporary, as in [Phase 12A](12a-walkthrough.md) |
| Existing device login credential | Authenticate this enrolled user on this phone | Per enrollment, biometric policy from [Phase 10A](10a-device-bound.md) |
| New DPoP proof key | Exercise this specific grant at Dezhban and the API | Fresh per grant, Android Keystore hardware-backed, non-exportable, available without a biometric prompt on every request |

A customer sets the password on Dezhban's website. The app creates a fresh enrollment proof key after receiving the server challenge. It opens the system browser with the verified enrollment reference, S256 and `dpop_jkt`. Dezhban compares that parameter to the preverified flow and binds the code to that key. The app must prove possession again at redemption. Password entry remains in the browser. App use of WebAuthn through existing registrations remains unchanged.

For subsequent native sign-in, a different fresh proof key is bound into the versioned request and biometric challenge before the user signs. The app proves possession on the initial token request. The customer can then use the banking API and renew within the approved window without being prompted for every signature. Every new phone enrolls independently. Key loss, reinstall, invalidation or a changed trust policy requires a fresh eligible sign-in or re-enrollment. No cloud backup or cross-device recovery of private keys or refresh values.

**Attestation is a separate control.** The client ID, DPoP signature and self-reported device identifiers cannot establish that the request originated from your signed APK. Verify the fresh server challenge, attested public key, signer and package sets, supported version, trusted hardware chain and revocation, key authorizations, verified boot and patch policy. Use separate challenge purposes for the installation and DPoP keys. Bind both keys into the installation signature and the final login or enrollment transcript. Check the original request, client, callback where relevant, issuer, scopes and transaction. Reject reuse of either existing key as the DPoP key.

The [installation verifier](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/InstallationVerifier.java) has no production implementation. Independent valid attestations alone cannot establish that all keys are on the same handset. Require a reviewed association and anti-relay mechanism, including the login key for native sign-in, before enabling real traffic. No assumption of Play Store distribution or a stable hardware serial. A compromised device could still ask its own Keystore to sign. DPoP supplies no fresh user presence and cannot approve a transfer amount or beneficiary.

## 3. What each service verifies

Use [RFC 9449](https://www.rfc-editor.org/rfc/rfc9449) and the [RFC 7638 thumbprint](https://www.rfc-editor.org/rfc/rfc7638). The pilot accepts ES256 with a validated P-256 public JWK. Constrain each proof jti to a fresh, canonical random UUID so the two services agree on the bytes to hash. Hash the canonical required public JWK members for the thumbprint. The existing SPKI fingerprint and APK signer certificate hash have different encodings and purposes. Store the raw 32 bytes and use unpadded base64url in protocol fields.

| Endpoint | Required checks |
|---|---|
| Dezhban token endpoint | One DPoP proof, exact method and configured public target URI, valid signature, fresh iat, unique proof jti, matching verified flow or grant key, current client and user policy. Retain the existing native signatures or browser S256 verification as appropriate. |
| Mobile renewal | Authenticate possession of the bound key, check client_id against the stored public registration and validate the original device, revision, trust and granted scope set. Accept omitted scope or the exact original set. No browser cookie or Basic secret. |
| Banking API | Require the DPoP authorization scheme and one DPoP proof for bound tokens. Verify method, canonical external URI, proof signature, freshness, replay and ath over the exact access-token string. Check audience, issuer, scopes and the proof thumbprint against authenticated online status. |
| Online introspection | Keep separate resource-server credentials. A bound JWT carries cnf.jkt and the response reports token_type DPoP with the same cnf.jkt. Reject any discrepancy between signed claims and Oracle. Preserve ordinary Bearer behavior only for unbound tokens. A refresh credential is never an API token. |
| Mobile sign-out | Require a fresh proof for the revocation endpoint and the correct registered owner and bound key. Close the family on refresh withdrawal. Keep the browser and operator recovery paths available if the phone is lost. |

For every proof require typ `dpop+jwt`, a single allowed asymmetric algorithm and a public-only JWK. Reject private key material, duplicate headers or claims, remote key references and unsupported algorithms. The htu comparison excludes query and fragment per RFC 9449. Resolve it from configured public origins and trusted routing. Never trust arbitrary forwarded headers. The proof covers neither the query nor the request body. Use TLS throughout. Reserve separate short-lived server nonces for Dezhban and the API, with distinct validation domains and expiry. Require a current nonce in the pilot. Issue a standard `use_dpop_nonce` challenge with DPoP-Nonce before consuming any code, challenge or refresh token. For the single-instance lab each service can issue independent unpredictable, short-lived nonces in a bounded local store. A restart invalidates that service’s outstanding nonces and triggers a new challenge. Nonces may be reused within their valid window with fresh proof IDs. The app may answer an explicit nonce challenge with a new proof. A timeout after sending a refresh credential must never trigger the same retry behavior.

### Shared replay protection and the banking API

I recommend a **private extension to the existing online introspection call** for the isolated banking API. The API validates the request proof locally against the actual HTTP request, including ath. Its authenticated back-channel request then supplies the verified thumbprint, proof jti digest and iat as an all-or-none tuple. Dezhban checks that the caller may inspect this audience, the token is active, and the thumbprint matches. It atomically registers the proof before returning active status. The API must check the returned binding before dispatching to a controller.

This is a Dezhban contract beyond [RFC 7662](https://www.rfc-editor.org/rfc/rfc7662). Accept the extension only from the reviewed API identity. Reject missing proof metadata for a bound token on this pilot path. Strip or ignore any client-supplied forwarding metadata and construct the tuple from verified proof claims. No generic active response, cached result, or fallback to Bearer can satisfy a bound request. Fail closed on service outage. The API receives neither an Oracle login nor access to another audience. Add back-channel request limits before accepting proof records.

An API-owned shared cache would preserve standard introspection and reduce Oracle writes, at the cost of another durable operational dependency. A local in-memory cache alone loses replay history on restart or between replicas. The pilot deliberately measures the cost of sharing replay state through the existing online path. Revisit this choice before broad API onboarding.

### Two replay decisions

| Presentation | Required result |
|---|---|
| Someone copies a refresh token and supplies the wrong key | Reject without spending the token or closing the owner's family. Knowledge of a stolen value must not grant a denial-of-service capability. |
| The exact same valid proof is presented twice | Reject the repeated proof. A captured signed request alone cannot trigger family closure. |
| A new proof from the correct key presents a spent refresh token on a live family | Commit family closure under the existing strict rotation policy. This also applies after that predecessor's own expiry. |
| Two requests use distinct valid proofs and the same current refresh token | One may rotate first. The second sees spent state and closes the family. Serialize refresh per grant across Android workers. |
| A token response is lost | Never automatically retry a potentially spent refresh token. Reauthorize. A digest cannot recreate the successor. |

The order matters. Validate the proof and expected binding before reporting refresh reuse. Keep slow trust checks outside the grant locks. Recheck current policy, key, time and state after waiting. Persist the replay decision independently of the OAuth error. A proof failure has no authority to revoke an unrelated grant.

## 4. Transaction and framework review

**Native grants have no authorization code.** The current [digest lookup](../../dezhban-grants/src/main/resources/grants/refresh/resolve.sql) filters to Basic Sokan, [grant reconstruction](../../dezhban-grants/src/main/resources/grants/refresh/grant.sql) joins a consumed browser code and [OracleRefreshStore](../../dezhban-grants/src/main/java/com/khesam/grants/data/OracleRefreshStore.java) locks that code first. Relaxing the Sokan category predicate alone would be incorrect.

| Boundary | Proposed invariant |
|---|---|
| Flow and enrollment | Verify the new key against a purpose-specific attestation challenge derived from the server transaction. Have the installation key sign the complete response, including the new key. Verify the initial [NativeRequest](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/NativeRequest.java) commitment and the second signed statement before publishing the thumbprint. Persist the browser binding before issuing the code. Require matching proof before any replay mutation. Keep the existing code and enrollment lock order. |
| First native issuance | [OracleNativeFlowStore](../../dezhban-grants/src/main/java/com/khesam/grants/data/OracleNativeFlowStore.java) retains account-before-client ordering and [consumed challenge provenance](../../dezhban-grants/src/main/resources/grants/native/issue.sql). Commit grant, scopes, family, R0 digest and A0 metadata atomically. One device attempt can produce only one grant. Never release a partial pair. |
| Native renewal | Reconstruct through [OAUTH_NATIVE_EVIDENCE](../../dezhban-grants/src/main/resources/db/changelog/grants/012a-native/sql/05-evidence.sql). Where needed lock account, then client, then family, then generation and JTI. A native family is the serialization point. Re-read digest, version, current generation, proof freshness, user and client cutoffs, credential ID and version, current installation policy, exact scope set and expiry after waiting. Reuse shared rotation primitives. No synthetic browser code, hardware principal or Tomcat session. |
| Revocation and introspection | For native families lock family before children. Preserve [operator audit](../../dezhban-grants/src/main/java/com/khesam/grants/operations/GrantRevoker.java) and idempotent request IDs. Sign-out closes one family. Revoking the device disables all dependent grants on the next online check. Keep other independently enrolled phones usable. Check [online activity](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/TokenActivity.java) again after external trust work. |
| Sokan | Keep the 16B Basic provider, browser code → consent pair → family lock order, hardware checks and explicit renewal notice. Never route a public client through the confidential-client provider. |

**Spring Security 7.2.0** · I inspected the resolved authorization-server, JOSE and resource-server jars. The public-client authorization-code branch of [OAuth2RefreshTokenGenerator](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/token/OAuth2RefreshTokenGenerator.java) skips refresh issuance. The native extension already has its [own provider](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/NativeGrantAuthenticationProvider.java). Public renewal needs a narrowly scoped, verified proof path. Spring's internal DPoPProofVerifier is package-private. Use supported public proof facilities and the project's existing Spring provider boundaries.

The JOSE module exposes DPoPProofJwtDecoderFactory and DPoPProofReplayValidator. The resource-server module exposes DPoPAuthenticationConverter and DPoPAuthenticationProvider, including a proof verifier factory hook. Keep signature and claim checks when adding shared replay enforcement. Verify how the provider passes cnf through the online principal. The current [introspection provider](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/IntrospectionProvider.java) emits Bearer, the [API reader](../../dezhban-resource-server-lab/src/main/java/com/khesam/resourceserverlab/security/DezhbanOpaqueTokenIntrospector.java) requires Bearer and the [filter chain](../../dezhban-resource-server-lab/src/main/java/com/khesam/resourceserverlab/config/ResourceServerSecurityConfiguration.java) handles bearer requests. All three must agree on token type, proof and binding. A JWT claim on its own cannot enforce possession.

## 5. Migration, retention and acceptance

1. After the [16A changelog](../../dezhban-grants/src/main/resources/db/changelog/grants/016a-refresh/changelog.xml), append a new XML group with separate Oracle forward and rollback files. Add nullable columns first, then checks and unique indexes. Create replay storage, its PK, expiry index and restricted grants. Preserve existing rows, checksums and privileges. No Hibernate schema generation or mass client update.
2. Update the [grant cleanup job](../../db/oracle/phase-12-expired-grants.sql) before pilot activation. Its native cursor currently selects an expired JWT and deletes the entire grant's JWTs. Replace this with one candidate per grant. Skip locked rows, active families, any live or retained JWT, dependent enrollment evidence and audit holds. Preserve the existing day beyond the latest relevant expiry. Delete access rows before refresh generations, then family, scopes and eligible grant. Purge replay records separately by database expiry.
3. Deploy compatible readers, online status, proof-aware API and maintenance first. Use a disposable registration and synthetic verifier. Never serve a bound grant through a legacy node or silently fall back to a bearer path. During shutdown stop new issuance and renewal while keeping verification, replay admission and withdrawal available. Revoke or drain remaining credentials.
4. Quiesce writers before rollback. Refuse reverse DDL while pilot registrations, bound flows, grants, audit dependencies or unexpired replay records remain. Preserve retained evidence and roll forward when required. Rehearse on Oracle 19c before deployment.

### Acceptance criteria

- Upgrade from 16B and verify existing bearer, hardware, browser enrollment, Sokan consent and family behavior. Check null constraints, exact raw lengths, unique thumbprints, least privileges, migration rerun, empty rollback and refusal with retained state.
- Exercise two independent phones. Reject swapped keys, mismatched signer or profile, stale attestation, missing association, wrong transaction, altered dpop_jkt, invalid PKCE and ordinary bearer requests for the pilot. Verify a new key cannot take over an existing grant.
- Exercise [real native HTTPS requests](../../dezhban-server/src/test/java/com/khesam/server/security/browser/NativeHttpsTest.java), [Oracle provenance](../../dezhban-server/src/test/java/com/khesam/server/security/browser/OracleNativeIT.java) and the [independent banking API](../../dezhban-server/src/test/java/com/khesam/server/security/browser/BankingJourney.java). Verify method, URI, ath, nonce, clock boundaries, duplicate headers, stale proofs, introspection identity and rejection of proof metadata injected by the phone.
- Race identical proofs and distinct proofs, restart a verifier, simulate a lost response and force a failed commit. Confirm that replay protection survives process loss, an incorrect key cannot close a family, and a distinct valid reuse closes only the affected family. Prove cleanup retains a live successor after A0 expires.
- Verify device revocation, sign-out, policy withdrawal and key loss. Confirm no secrets, raw proofs, app evidence or device identifiers enter logs. Measure Oracle contention and end-to-end tail latency at realistic API rates.

**Approval requested** · Approve the isolated Android pilot, the one-table and six-column schema change, the per-grant key with no biometric prompt on individual requests, and shared replay checks through authenticated online introspection. Approval would cover the reference server and banking lab with synthetic Android evidence. Production APK trust and live rollout require separate verification.

### References

- [RFC 9449 · DPoP](https://www.rfc-editor.org/rfc/rfc9449), especially §§ 4–8, 10–11 and 13
- [RFC 9700 §4.14 · Refresh-token protection](https://www.rfc-editor.org/rfc/rfc9700#section-4.14)
- [RFC 8252 · Native apps and external browsers](https://www.rfc-editor.org/rfc/rfc8252)
- [Android Keystore](https://developer.android.com/privacy-and-security/keystore) and [key attestation verification](https://developer.android.com/privacy-and-security/security-key-attestation)
- [Phase 12A distribution and association requirements](12a-native-oauth.md#d-android-apks-distributed-outside-google-play)
