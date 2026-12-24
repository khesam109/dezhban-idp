# Phase 10A · Native device-bound authentication

**Database and architecture proposal for approval.** Add DEVICE_BOUND as a fourth authentication method for MOBILE_USER in the first-party native app. Keep password, [WebAuthn](07-webauthn.md) and Sokan hardware login intact. This phase issues no OAuth tokens, enables no new grant and creates no browser session for a native login.

## 1. What the customer experiences

Follow the [approved enrollment decision](../decisions/002-native-device-enrollment.md). Enrollment on a second phone uses exactly the same account verification as the first. **A fresh password entered on Dezhban's website is sufficient.** No OTP, repeat Mofatesh check or approval from the previous phone. The app never receives the password.

1. Complete initial Mofatesh verification and password setup once. After a fresh browser sign-in, an eligible installation offers **Enable biometric login** or **Maybe later**. Declining creates no credential. Security settings can start another enrollment later with a fresh password.
2. On acceptance, the operating system creates a new, non-exportable signing key for this account and installation. A biometric prompt authorizes signing the enrollment challenge. This proves custody of the new key. The biometric on the new phone does not establish who owns the account.
3. Dezhban validates the proof and platform evidence before showing success. The user can see a safe label, platform, enrollment date, last successful use and status. Notify an existing verified contact of a new registration. Notification is advisory and must never gate enrollment.
4. A later sign-in uses a fresh challenge and a biometric-gated signature. A failed biometric prompt cannot unlock this credential through the device PIN. **Use password** opens the separate system-browser journey. If the device loses the key, create a new registration. Never export, copy or restore the original key.

A stolen password can let an attacker enroll their own phone. The approved policy accepts that risk. Throttle enrollment, record attempts, notify the customer and make remote revocation easy. Notifications require a trusted delivery integration. An event record alone does not deliver a message.

## 2. Scope and trust boundaries

| Boundary | Decision |
|---|---|
| Phase 10A | Registry, one-use ceremonies, policy validation, authentication decisions, device management and audit. Exercise with synthetic evidence in isolated tests. No production attestation profile is trusted by default. |
| Phases 11–12 | Bind the fresh browser password event to a validated first-party Authorization Code transaction, PKCE verifier and initiating installation. The existing [client registry](10-walkthrough.md) remains read-only. |
| Phase 12A | Review how a fresh native proof can authorize a browserless token exchange. Any extension grant needs a separate protocol and schema review. A successful signature alone conveys no scope or reusable grant. |

The browser handoff is a genuine dependency. Phase 10A can test a trusted internal handoff contract. It must not publish a production endpoint accepting a claimed password event, client ID or account ID from the app. A successful database row, an old SSO session, an API bearer token or a WebAuthn login alone cannot authorize adding a key.

The server must establish that an **active FIRST_PARTY_MOBILE** registration started the transaction, that the installed app is approved and that the initiating installation controls a transaction-bound proof key. A public client ID is copyable. Bind the future return transaction to a fresh per-flow public key commitment, the validated callback and PKCE. Require proof of possession again at enrollment completion. This short-lived binding is separate from the permanent biometric key generated after opt-in. Never forward a password, session cookie or reusable enrollment secret in a deep link.

## 3. Oracle 19c model

Use the single DEZHBAN schema. The [existing registry](../../dezhban-authentication/src/main/resources/db/changelog/authentication/004-authenticators/sql/02-authenticator.sql) owns user identity, method, status, revocation time and lifecycle version. Each enrolled key receives a separate AUTHENTICATOR row. The same account can have several. A registration identifies a key. One handset may have several keys. Reinstalling an app can leave an old registration that the customer must revoke.

| Parent | Child | Relationship |
|---|---|---|
| END_USER | AUTHENTICATOR | Existing one-to-many ownership. Only MOBILE_USER may have DEVICE_BOUND rows. |
| AUTHENTICATOR | DEVICE_BOUND_CREDENTIAL | Shared primary key, one child per enrolled native key. A missing child denies use. |
| LOGIN_SESSION_RESULT | DEVICE_BOUND_CHALLENGE | At most one enrollment challenge per successful password session result. No such link for sign-in. |
| DEVICE_BOUND_CREDENTIAL | DEVICE_BOUND_CHALLENGE | Many temporary authentication challenges per key. A pending enrollment has no permanent credential yet. |
| OAUTH_CLIENT | DEVICE_BOUND_CREDENTIAL and DEVICE_BOUND_CHALLENGE | Scalar registration UUIDs bind the credential and each transaction to the intended client. |
| END_USER and optionally DEVICE_BOUND_CREDENTIAL | DEVICE_BOUND_EVENT | Append-only management history, including denied enrollment before a credential exists. |

All instants below use TIMESTAMP(6) WITH TIME ZONE normalized to UTC. UUIDs are canonical VARCHAR2(36 CHAR). All columns are mandatory unless explicitly optional or conditional. Put common columns first in DDL and last in any mapped entity. Numeric versions are nonnegative NUMBER(19,0) values within Java Long. No new sequences, general device inventory or account-level biometric flag.

### A. DEVICE_BOUND_CREDENTIAL

| Column in declaration order | Oracle type | Meaning and integrity |
|---|---|---|
| AUTHENTICATOR_ID | NUMBER(19,0) | PK. Together with METHOD references the [existing unique key](../../dezhban-authentication/src/main/resources/db/changelog/authentication/005-passwords/sql/01-method-key.sql) on AUTHENTICATOR(ID, METHOD). |
| CREATED_AT | Instant | Immutable registration time. |
| LAST_USED_AT | Optional instant | Last accepted native login, never before creation. Advance monotonically. |
| METHOD | VARCHAR2(30 CHAR) | Fixed DEVICE_BOUND. |
| CREDENTIAL_ID | RAW(32) | Unique random client-facing handle. No public sequence IDs. The handle is a lookup hint, never a secret or proof. |
| CLIENT_REGISTRATION_ID | UUID | FK to OAUTH_CLIENT.ID. Require the same first-party registration on every use. |
| PLATFORM | VARCHAR2(12 CHAR) | ANDROID or IOS. |
| LABEL | VARCHAR2(64 CHAR) | Nonblank sanitized display label. No trust decisions depend on it. |
| ALGORITHM | VARCHAR2(24 CHAR) | Proposed initial suite ECDSA_P256_SHA256 only. |
| PUBLIC_KEY_SPKI | RAW(256) | Validated canonical DER SubjectPublicKeyInfo for the approved curve. Fits the fixed initial suite. |
| KEY_FINGERPRINT | RAW(32) | Unique SHA-256 of canonical public key bytes, retained after revocation. Block reusing the same key across accounts, clients or registrations. |
| PROFILE_ID, POLICY_VERSION | VARCHAR2(64 CHAR) each | Immutable identifiers of the approved platform profile and policy applied at enrollment. |
| EVIDENCE_DIGEST | RAW(32) | SHA-256 of the verified enrollment evidence. Correlates the decision without retaining the raw attestation or unique hardware identifiers. |
| TRUST_ANCHOR_SHA256 | RAW(32) | Fingerprint of the pinned trust anchor used for the evidence decision. A trusted app assertion alone cannot satisfy key policy. |

Require exact byte lengths for all fixed-size RAW fields. Bound and parse submitted key and evidence data before storage. Reject unsupported algorithms and alternate key encodings. Keep public key material immutable. Only LAST_USED_AT is mutable here. Use AUTHENTICATOR.VERSION for lifecycle changes so concurrent successful logins do not invalidate each other.

**Evidence retention trade-off.** A digest cannot recreate the evidence or support later re-verification of the chain. Retain the evaluated policy and trust metadata under change control. Reject use when that profile, policy or anchor is withdrawn. Require re-enrollment when stronger evidence becomes necessary. Add a restricted evidence store only if independent forensic replay becomes a requirement. Never store biometric templates, PINs, private keys, IMEI, serial numbers or advertising identifiers.

### B. DEVICE_BOUND_CHALLENGE

Use one short-lived row per enrollment or sign-in. For enrollment the row also consumes the right to start a ceremony from a particular password event. No separate enrollment bearer token is needed in this phase.

| Column in declaration order | Oracle type | Meaning and integrity |
|---|---|---|
| ID | UUID | PK and public challenge reference. |
| CREATED_AT, EXPIRES_AT | Instants | Positive lifetime of at most two minutes. Expiry is exclusive. |
| CONSUMED_AT | Optional instant | Claimed once by a matching flow, before expensive verification. Claiming does not imply success. |
| PURPOSE | VARCHAR2(16 CHAR) | ENROLL or AUTHENTICATE. Never accept one purpose as the other. |
| NONCE | RAW(32) | Fresh cryptographically random challenge. |
| BINDING_DIGEST | RAW(32) | Digest of the trusted transaction binding, including the installation proof key commitment. A caller-supplied digest alone is insufficient. |
| CORRELATION_ID | UUID | Audit correlation, never an authorization credential. |
| CLIENT_REGISTRATION_ID, CLIENT_VERSION | UUID, NUMBER(19,0) | FK to OAUTH_CLIENT.ID and the reviewed revision at issuance. Reject a changed registration or stale cutoff. |
| PROFILE_ID, POLICY_VERSION | VARCHAR2(64 CHAR) each | Exact allowed policy frozen at issuance and checked again at completion. |
| PASSWORD_ATTEMPT_ID | Conditional UUID | Unique FK to LOGIN_SESSION_RESULT.ATTEMPT_ID for ENROLL. Multiple nulls allow independent login challenges. |
| AUTHENTICATOR_ID, AUTHENTICATOR_VERSION | Conditional NUMBER(19,0) each | FK to DEVICE_BOUND_CREDENTIAL.AUTHENTICATOR_ID and the parent lifecycle revision at issuance for AUTHENTICATE. |

A shape check requires the password reference alone for ENROLL and both credential fields alone for AUTHENTICATE. Derive the account through that reference. Do not copy a request's account identifier. Always verify ownership, account eligibility, matching client and exact field lengths in addition to the FKs.

**Timing.** Use the original password proof time. [PasswordLogin](../../dezhban-authentication/src/main/java/com/khesam/authentication/application/PasswordLogin.java) uses LOGIN_ATTEMPT.STARTED_AT for authenticatedAt, while CREATED_AT records the decision. End enrollment at the earliest of challenge creation plus two minutes, password proof plus five minutes and the trusted handoff deadline. Reject already expired contexts. Do not restart the five-minute clock after redirects.

**Replay and retry.** Reserve the password event using the unique FK when the customer accepts. A second request cannot mint another challenge for it. A canceled or failed enrollment that cannot resume its original unclaimed transaction requires another fresh password sign-in. Keep consumed and expired enrollment rows until well beyond the five-minute window. Never purge the uniqueness record while the original password proof could still be reused.

### C. DEVICE_BOUND_EVENT

Keep a durable history of security decisions after challenges expire. A changed status alone loses who acted, when and why.

| Column in declaration order | Oracle type | Meaning and integrity |
|---|---|---|
| ID, CREATED_AT | UUID, instant | Event PK and decision time. |
| USER_ID | NUMBER(19,0) | FK to END_USER.ID, derived from trusted account evidence. |
| AUTHENTICATOR_ID | Conditional NUMBER(19,0) | FK to DEVICE_BOUND_CREDENTIAL. Required for a specific enrolled key. Verify owner in the transaction. |
| CORRELATION_ID | UUID | Groups related decisions. No FK to temporary state. |
| ACTOR_KIND, ACTOR_REF | VARCHAR2(16 CHAR), optional UUID | OWNER, OPERATOR or SYSTEM. Use an opaque audited actor reference for a human actor. No username or contact details. |
| EVENT_TYPE, REASON_CODE | VARCHAR2(24 CHAR), VARCHAR2(48 CHAR) | Constrain valid pairs. Distinguish ENROLLED, ENROLL_DENIED, DISABLED, REVOKED and ACCOUNT_RESET. Never persist free-form errors. |
| CLIENT_REGISTRATION_ID | Optional UUID | FK to OAUTH_CLIENT.ID where a verified registration exists. |
| POLICY_VERSION | Optional VARCHAR2(64 CHAR) | Mandatory for an evaluated policy. |

For a denial before registration, record only a proven account and leave the key reference empty. Group a bulk action with one event per changed key and a summary event, even if there were no keys. Record policy failures with bounded internal reason codes. Keep identity-free telemetry for untrusted requests. Use the challenge ID as the terminal enrollment event ID and native LOGIN_ATTEMPT.ID for the respective purposes. The primary keys prevent duplicate terminal decisions on retries. Grant the runtime insert-only access to this audit table. Restrict reads to authorized audit tooling. Agree retention with compliance before enabling a destructive purge.

**Sign-in history.** Reuse [LOGIN_ATTEMPT](../../dezhban-authentication/src/main/resources/db/changelog/authentication/005-passwords/sql/06-attempt.sql) for native authentication decisions. Record the validated public OAuth client ID where available, otherwise leave it null. Attach user and key only after proof of possession. Include at most one terminal decision per claimed ceremony. Native authentication does not save a servlet context, so it creates no [LOGIN_SESSION_RESULT](../../dezhban-authentication/src/main/resources/db/changelog/authentication/006-browser/sql/02-constraints.sql). Keep password lockout counters independent. A bad native signature must never lock a user's password.

## 4. How a decision becomes final

1. **Start.** Apply bounded per-source, per-installation and per-account limits before expensive work. For enrollment, require the trusted transaction from section 2. Join the saved session result (SAVED / CONTEXT_SAVED) to a successful PASSWORD attempt (VERIFIED or UPGRADED) for that account and client. Check the original password registration and account are still eligible. For sign-in, resolve the random handle under the validated client. Return generic failures without account details. Do not invent a credential row for an unknown handle.
2. **Claim.** Check the initiating transaction proof, purpose, binding, deadline and unclaimed state. Commit a conditional claim in a short independent transaction. Exactly one request can win. An unrelated caller must not be able to consume the challenge by guessing its ID. A malformed signature after a valid claim burns the attempt. A crash or timeout cannot reopen it. Monitor claimed rows without a terminal audit decision for interrupted requests.
3. **Verify outside locks.** Define versioned, unambiguous signed bytes covering issuer, purpose, client and revision, challenge ID, nonce, timestamps, policy, transaction binding and the credential handle or new public key commitment. Use fresh attestation challenges derived from the transaction before key generation. Then verify possession over the complete transcript including the generated key. Verify the pinned algorithm and strict signature encoding using established libraries. A replay from enrollment, another client or another installation must fail. Never log the transcript, signature or attestation payload.
4. **Commit.** Revalidate client revision and cutoff under a consistent transaction, then lock the [account](../../dezhban-identity/src/main/java/com/khesam/identity/api/Accounts.java) before its authenticator. Recheck ownership, method, status, evidence time against cutoffs, policy trust, expiry and expected versions. For enrollment, recheck password evidence and atomically create the parent, credential and event. For authentication, atomically advance last use and save the successful attempt. Return success only after commit. On rejection or rollback, record a sanitized denial or error separately. An audit outage cannot turn failure into success.
5. **Use.** The internal decision carries the account, registration, authenticator revision, original proof time and transaction binding. A future consumer must recheck those facts before issuing anything. This closes the gap where a phone is revoked after signature verification but before a grant is used.

## 5. Revocation and recovery

[AuthenticatorService.invalidate](../../dezhban-authentication/src/main/java/com/khesam/authentication/application/AuthenticatorService.java) currently advances the account cutoff on every disable or revoke. That would invalidate unrelated evidence when a customer removes one phone. I recommend a method-specific rule at this shared entry point, including administrative calls. Preserve existing behavior for the other three methods.

| Action | Server effect |
|---|---|
| Remove this phone or a lost phone | Authorize management using fresh owner verification on the website, or a separately authorized operator. Resolve the target within the owner's registrations. Check account and authenticator versions under lock. Revoke that key, increment its revision, set REVOKED_AT and append the event atomically. Preserve END_USER.NOT_BEFORE and every other key. |
| Disable a key | DISABLED also invalidates in-flight proofs by revision. No reactivation path in 10A. Require review before adding one. REVOKED is terminal. |
| Account compromise reset | Revoke every native key in stable ID order under the account lock and advance END_USER.NOT_BEFORE in the same transaction. This deliberately invalidates earlier browser evidence and pending enrollments too. Password and WebAuthn registrations remain. A stolen password still requires separate recovery. Label the broader effect explicitly. |

If a phone is available, remove its local key after server confirmation. A lost or offline phone can be revoked remotely. Local deletion alone cannot confirm server revocation. A re-enrollment always creates a distinct key. Later token work must bind renewal credentials to the authenticating key and revoke affected grants. Resource servers validating JWTs offline may accept an already issued token until expiry.

## 6. Platform assurance before rollout

| Platform | Local control | Server evidence and limitation |
|---|---|---|
| Android | Generate an Android Keystore key in StrongBox or an approved hardware-backed TEE. Require strong biometric authorization per signature, exclude device credential fallback and invalidate on biometric enrollment changes. | Verify [key attestation](https://developer.android.com/privacy-and-security/security-key-attestation) against approved roots and revocation data. Check nonce, attested public key, app identity and signing certificate, security levels, verified boot, patch policy and hardware-enforced authorizations. Validate [biometric behavior](https://developer.android.com/identity/sign-in/biometric-auth) on each approved profile. A signature by itself cannot identify the local prompt. |
| iOS | Require a Secure Enclave key with private key usage, [biometryCurrentSet](https://developer.apple.com/documentation/security/secaccesscontrolcreateflags/biometrycurrentset) and device-only protection. Exclude generic user presence and passcode fallback. | [App Attest](https://developer.apple.com/documentation/devicecheck/validating-apps-that-connect-to-your-server) uses a separate key. An assertion can bind app data to the transaction. It cannot independently attest the access controls of an arbitrary signing key or prove Face ID was used. Keep iOS disabled if that gap remains. |

Start with **no trusted production profiles**. Require documented evidence and physical-device tests for each approved configuration, including a failed biometric, PIN fallback, changed biometric set, backup restore, reinstall and lost-key behavior. If the required controls cannot be established, offer browser password login. No native client or production trust chain is supplied by this proposal.

## 7. Implementation boundaries and migration for review

| Location | Proposed responsibility |
|---|---|
| dezhban-authentication · api and domain | Extend [AuthenticatorMethod](../../dezhban-authentication/src/main/java/com/khesam/authentication/api/AuthenticatorMethod.java) and [AuthenticatorPolicy](../../dezhban-authentication/src/main/java/com/khesam/authentication/domain/AuthenticatorPolicy.java). Add a native ceremony API, a short-lived internal decision and eligibility rules. Keep [MobilePrincipal](../../dezhban-authentication/src/main/java/com/khesam/authentication/api/MobilePrincipal.java) restricted to browser proofs. |
| dezhban-authentication · application and data | Enrollment, authentication and revocation services own transactions. Repositories handle claims, current state, lifecycle writes and history. Use scalar references across modules. |
| dezhban-authentication · security.devicebound | Platform evidence and signature verification, isolated from WebAuthn and the Sokan verifier. No permissive test verifier in runtime configuration. |
| dezhban-server · security | Adapt current client policy and trusted handoff to the authentication API. Resolve active registration state again in the final transaction. No authentication-to-clients module dependency, public ceremony routes, new browser filter or Spring provider in this phase. Keep [ClientPolicy.Proof](../../dezhban-clients/src/main/java/com/khesam/clients/api/ClientPolicy.java) unchanged. |

**Migration order after approval**

1. Append an authentication XML include after 010-clients in the [master changelog](../../dezhban-server/src/main/resources/db/changelog/db.changelog-master.xml). Keep earlier changelogs intact. Supply separate Oracle SQL files and rollback files for each change.
2. Replace the [registry method check](../../dezhban-authentication/src/main/resources/db/changelog/authentication/004-authenticators/sql/03-constraints.sql) and [login history check](../../dezhban-authentication/src/main/resources/db/changelog/authentication/008-hardware/sql/04-history.sql), preserving every existing branch. Add DEVICE_BOUND for mobile only. Allow native SUCCESS / VERIFIED with owner and key, FAILURE / INVALID_SIGNATURE or INVALID_CHALLENGE, BLOCKED / INELIGIBLE or STALE_PROOF, and ERROR / SYSTEM_ERROR.
3. Create credential, challenge and event tables in dependency order, then constraints, indexes and least-privilege grants. Index uncovered FKs, expiry for bounded cleanup, and event history by owner and time. Retain the unique password reservation across the full freshness window. Begin with indexed batch cleanup. Revisit Oracle range partitioning when observed volume warrants the extra uniqueness and maintenance work.
4. Roll back in reverse dependency order only after a preflight checks for native rows, history and active transactions **before any Oracle DDL**. Once real evidence exists, disable new use and migrate forward to preserve it. Stop old binaries that cannot read the new method before enabling writes.

## 8. Acceptance tests after approval

- **Enrollment** — prove first and second device success independently. Deny a restored session, failed context save, stale password, wrong account, wrong client category, substituted app return and reused password event.
- **Proof** — reject untrusted profiles, incorrect nonce, wrong key, malformed signature, policy withdrawal and cross-purpose replay. Test boundary instants with a controlled clock.
- **Concurrency** — race two starts, two claims, duplicate key creation, credential revocation during verification, password replacement and account reset. Check both persisted state and history.
- **Isolation** — revoke A while B remains usable. Confirm the broader reset invalidates both and pending earlier enrollment. Preserve password lockout, WebAuthn, Sokan and browser session behavior.
- **Oracle** — exercise XML upgrade and guarded rollback, constraints, grants, expiry cleanup and concurrent transactions on the supported Oracle line. Verify default builds issue no OAuth tokens and expose no native login endpoints.

**Approval requested** for the three tables, freshness and retry rules, targeted revocation, broader compromise reset and default-deny platform policy. Implementation, SQL and Liquibase work wait for that approval.
