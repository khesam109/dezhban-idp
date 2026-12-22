# Phase 08 · Sokan hardware-token login

**Approved design.** See the [walkthrough](08-walkthrough.md) for running the tests, provisioning a credential and integrating the middleware. The [008 migration](../../dezhban-authentication/src/main/resources/db/changelog/authentication/008-hardware/changelog.xml) adds two tables in the existing DEZHBAN schema and widens one audit constraint. The scope is browser authentication for a separately provisioned SOKAN_USER. Permissions, OAuth client registration and token issuance stay in their planned phases.

**Decision.** Keep one hardware login method for every token brand. Use the middleware already installed on company PCs. Select raw RSA or CMS through server configuration and record the selected format on each challenge. Both paths use the same company CA trust policy, external certificate validation service, account binding and session rules. The middleware's exact output and the validator's contract are still unconfirmed.

## 1. One sign-in, three questions

1. **Which account owns this certificate?** A trusted operator binds a specific certificate to a Sokan account before the first login. The same person’s mobile account is irrelevant. Never auto-link by name, username, national ID, serial number alone or certificate subject.
2. **Did the holder sign this particular login?** Dezhban issues a one-time challenge for the current browser flow. The USB token signs a server-defined message that includes the challenge ID, fresh nonce, purpose, audience, expiry, flow reference, signature format and policy version. Dezhban checks the signature and the certificate against the current trust policy. A certificate file alone grants no access.
3. **Did the browser receive a valid session?** The existing login attempt records the authentication decision. A separate session result records whether Dezhban established the session. A later client authorization still needs its own decision.

The useful parallel with [Phase 07](07-walkthrough.md) is the order of those decisions. WebAuthn creates an RP-specific key in a browser ceremony. Here an organization has already issued a certificate and someone must verify its assignment to the administrator. The database can be simpler because Dezhban receives an existing credential.

## 2. Relationships

| Relationship | Cardinality and ownership |
|---|---|
| END_USER to AUTHENTICATOR | Existing one-to-many. A Sokan account may have several independent tokens, for example a primary and a backup. Zero active registrations means no login. |
| AUTHENTICATOR to HARDWARE_TOKEN_CREDENTIAL | One shared primary key. Exactly one child is required for a usable hardware registration. A foreign key prevents an orphan child. Login denies a missing child. |
| HARDWARE_TOKEN_CHALLENGE to browser flow | One row per issued challenge, identified by a random UUID. Its session and flow binding are server-owned. The token can be selected when signing. |
| LOGIN_ATTEMPT to LOGIN_SESSION_RESULT | Existing one-to-zero-or-one. A failed signature never creates a session result. A verified signature may still have a failed session result. |

The [registry constraint](../../dezhban-authentication/src/main/resources/db/changelog/authentication/004-authenticators/sql/03-constraints.sql) already restricts HARDWARE_TOKEN to SOKAN_USER. The [existing unique pair](../../dezhban-authentication/src/main/resources/db/changelog/authentication/005-passwords/sql/01-method-key.sql) lets Oracle enforce the child method. No new method lookup, account column, sequence or password guard is needed.

## 3. Oracle 19c schema

All fields are required unless marked optional. Times use UTC instants at microsecond precision. Common fields appear first in DDL and last in Hibernate, following the [foundation conventions](../decisions/001-foundation.md). The names below describe the review contract.

### HARDWARE_TOKEN_CREDENTIAL

| Column | Oracle type | Meaning and rules |
|---|---|---|
| AUTHENTICATOR_ID | NUMBER(19,0) | Primary key, inherited from the registry. |
| CREATED_AT | TIMESTAMP(6) WITH TIME ZONE | Immutable binding time. |
| CREATED_BY | VARCHAR2(100 CHAR) | Stable, nonblank provisioner identity from the controlled provisioning process. |
| METHOD | VARCHAR2(30 CHAR) | Fixed to HARDWARE_TOKEN. Composite FK with AUTHENTICATOR_ID references AUTHENTICATOR (ID, METHOD). |
| CERTIFICATE_DER | BLOB | One public X.509 leaf certificate. Parse exactly one DER object, reject trailing data and enforce a provisional 16 KiB bound at provisioning. |
| CERTIFICATE_SHA256 | RAW(32) | Unique SHA-256 digest of the complete DER leaf, checked for exactly 32 bytes. Login lookup key. |
| PUBLIC_KEY_SHA256 | RAW(32) | Unique SHA-256 digest of the canonical DER RSAPublicKey (modulus and public exponent), exactly 32 bytes. Reject a reused RSA key even if its certificate or outer encoding changes. |
| NOT_BEFORE | TIMESTAMP(6) WITH TIME ZONE | Certificate validity start. Distinct from the account evidence cutoff. |
| NOT_AFTER | TIMESTAMP(6) WITH TIME ZONE | Certificate validity end, strictly later than NOT_BEFORE. Index for fleet expiry reports. |
| TRUST_PROFILE | VARCHAR2(64 CHAR) | Stable identifier of the company CA and hardware issuance policy. An unknown or disabled profile fails closed. |

**Why DER?** DER gives a stable fingerprint regardless of PEM whitespace. The certificate already contains the verification key, issuer, subject and serial. Extract those values during validation. Keep the two validity columns for operational reporting. Derive and verify all copied values from the actual certificate. Never trust values supplied independently by a browser. Keep approved trust anchors, intermediates, status sources and policy versions under operator control. Store no token private key, PIN, raw signature or browser session secret.

**Provisioning.** A controlled operator verifies the assignment, certificate, issuance policy and proof of possession before binding parent and child in one transaction. The registry owns lifecycle status, optimistic version and revocation. Keep the child immutable. Derive last successful use from the audit trail. The same credential can support either signing format if the middleware and policy permit it. No token-brand column is necessary.

**Expiry, revocation and replacement.** The company requires a new RSA key pair and a new certificate after either expiry or revocation.

1. Deny an expired or revoked certificate immediately upon detection, including use of sessions backed by that credential. Expiry follows the certificate validity period. A verified revocation is terminal. A validation outage blocks use without permanently marking the credential revoked.
2. Retire the affected registration through the existing lifecycle service and apply the [account cutoff](04-authenticators.md) on disable or revocation. Existing sessions for the account then fail their next check. A separate valid backup token can still start a fresh login. Keep administrative retirement independent of replacement so a failed issuance cannot restore access.
3. Generate a fresh non-exportable RSA pair on the approved token and have the company CA issue a new leaf. The operator verifies the new assignment and possession and provisions a new AUTHENTICATOR and child for the same account. Keep both unique fingerprints across retired rows. A new serial number with the same public key fails the uniqueness check. A different public key alone cannot prove hardware generation, so rely on controlled issuance and the CA policy for that assurance.
4. Retain the original binding and its audit history. Record actor, reason and ticket in the controlled administrative process. Never overwrite a certificate, silently transfer it to another user or fall back to a mobile password.

### HARDWARE_TOKEN_CHALLENGE

| Column | Oracle type | Meaning and rules |
|---|---|---|
| ID | VARCHAR2(36 CHAR) | Primary key, random UUID. Safe to present as an opaque reference. |
| CREATED_AT | TIMESTAMP(6) WITH TIME ZONE | Immutable issue time. |
| EXPIRES_AT | TIMESTAMP(6) WITH TIME ZONE | Later than creation and at most two minutes later. Indexed for cleanup. |
| CONSUMED_AT | TIMESTAMP(6) WITH TIME ZONE | Optional until claimed. Must fall within the validity window. |
| VERSION | NUMBER(19,0) | Nonnegative optimistic version for the claim, initially zero. |
| CHALLENGE | RAW(32) | Exactly 32 fresh cryptographically random bytes. |
| BINDING_DIGEST | RAW(32) | Exactly 32 bytes, derived from a high-entropy server-side session nonce. Keep the session nonce itself out of the signed payload and Oracle. It is independent of CHALLENGE. |
| CORRELATION_ID | VARCHAR2(36 CHAR) | UUID of the live server-owned login flow. Retries on the same form may have separate challenges. |
| PURPOSE | VARCHAR2(24 CHAR) | Fixed to SOKAN_LOGIN. Never authorize a document signature, transfer or credential change with this challenge. |
| SIGNATURE_FORMAT | VARCHAR2(16 CHAR) | Immutable server choice. Check constraint permits RAW_RSA, CMS_DETACHED or CMS_ATTACHED. |
| POLICY_VERSION | VARCHAR2(64 CHAR) | Immutable revision of the signed message encoding, allowed format, RSA parameters, audience and validation policy. Reject disabled or unknown revisions. |

**Why store the format on the challenge?** The same RSA certificate can verify a raw signature today and a CMS signature after a middleware update. A format on the credential would turn a software rollout into a credential migration. Keeping it on the challenge also makes the expected response explicit during a configuration change. POLICY_VERSION pins the precise rules. Reject an inconsistent pair. No additional settings table, JSON configuration column or stored signature is needed.

**Why no mandatory user or authenticator FK?** The operator has registered the certificate, but the browser may only present it after the token picker opens. Issuing an anonymous challenge avoids an account lookup and an enumeration response. On submission, resolve the exact registered leaf, check that it was already bound at challenge issuance and derive the owner through the registry. A user-supplied ID never selects the account. LOGIN_ATTEMPT retains the proven relationship after challenges are purged. There is no permanent audit FK to a short-lived challenge.

**Why a separate table?** [WEBAUTHN_CEREMONY](../../dezhban-authentication/src/main/resources/db/changelog/authentication/007-webauthn/sql/02-keys.sql) enforces registration and confirmation rules tied to mobile password evidence. Reusing it would broaden those rules and mix unrelated protocol lifecycles. Keep the tables separate and reuse the browser session, login correlation, cutoff and audit mechanisms.

**Concurrency.** Check purpose, flow, session, format policy, deadline and prior use under a short row lock. Read the clock after waiting for the lock. Commit the claim before any certificate or signature work. A failed or interrupted verification needs a fresh challenge. A wrong-session submission cannot burn the rightful owner's challenge. Never hold a database lock during interaction with a USB device or certificate-status services. Before success, lock the account, recheck registration, account cutoff, validity, policy freshness and deadline, then record the decision. Only a committed success can reach session rotation and publication.

## 4. History and operational controls

- Extend [LOGIN_ATTEMPT_FACTOR_CHK](../../dezhban-authentication/src/main/resources/db/changelog/authentication/007-webauthn/sql/04-history.sql), preserving both existing branches. For HARDWARE_TOKEN use SUCCESS with VERIFIED and required user and authenticator IDs. Use FAILURE for INVALID_CHALLENGE, UNKNOWN_CREDENTIAL, FORMAT_MISMATCH or INVALID_SIGNATURE. Use BLOCKED for INELIGIBLE, STALE_PROOF, CERTIFICATE_INVALID, CERTIFICATE_REVOKED or STATUS_UNAVAILABLE. Use ERROR with SYSTEM_ERROR for other infrastructure failures. Keep internal reasons distinct from the generic browser denial.
- Record one outcome per admitted submission. A canceled PIN prompt or abandoned challenge is not a failed password guess. Apply bounded source, session and issuance limits before expensive work. Never change LOGIN_GUARD or lock out an administrator because someone submitted their public certificate. Keep unproven attempts unattributed. Use the existing correlation ID, pseudonymous source tag and nullable OAuth client identifier. Populate the client only from a future validated authorization request.
- Preserve [LOGIN_SESSION_RESULT](../../dezhban-authentication/src/main/resources/db/changelog/authentication/006-browser/sql/02-constraints.sql) unchanged. Recheck account, factor, credential, trust and session age during protected use. Deny a mobile session at Sokan endpoints and a Sokan session at mobile enrollment endpoints. A valid certificate signature grants no application role.
- Use the existing schema owner for Liquibase. The runtime needs SELECT on credentials and SELECT, INSERT and column-limited UPDATE of CONSUMED_AT and VERSION on challenges. Keep credential writes with the controlled provisioning identity. Retain insert-only runtime audit access. No cascading deletes or runtime purge privilege.
- Begin with an expiry index and bounded maintenance deletes. Size for peak **Sokan login starts including abandoned challenges**, independent of mobile account count. Revisit UTC expiry-day range partitioning only when measured purge pressure and Oracle licensing justify it. Preserve uniqueness on ID across partitions. See the [partition review](../decisions/001-foundation.md#partitioning-decision-for-the-challenge-phase).
- The XML changelog runs after 007 with separate SQL for tables, constraints, indexes, the widened audit check and grants. Install the widened check before removing the old one. Reverse dependencies only on an empty installation. Refuse destructive rollback when hardware credential, challenge or audit evidence remains. Disabling the feature must preserve evidence.

## 5. Signing formats and server configuration

**Separate the container from the signature algorithm.** Raw RSA means the middleware returns the signature bytes separately. CMS (often called PKCS#7 by vendors) packages the signature with signer information and may include certificates and content. Either format can use RSA. Base64 only transports bytes and does not identify the format. Raw RSA here always means a standard signature scheme with approved hashing and padding.

| Profile | What the middleware returns | What Dezhban verifies |
|---|---|---|
| RAW_RSA | Signature bytes plus a separately supplied public leaf or its fingerprint. | Resolve the registered certificate. Verify the signature over the exact server-generated login message with the configured RSA scheme. |
| CMS_DETACHED | A CMS SignedData envelope without embedded content. | Supply the exact server-generated message as detached content. Resolve exactly one signer and verify the CMS signature and content binding. |
| CMS_ATTACHED | A CMS SignedData envelope with embedded content. | Require byte-for-byte equality between the embedded content and the expected login message, then apply the same CMS checks. |

**Recommendation.** Prefer RAW_RSA if the installed middleware documents that interface. Prefer CMS_DETACHED when it produces CMS and supports detached content. Enable CMS_ATTACHED only if required. A CMS library must verify signed attributes when present, including content type and message digest. Extracting a signature from CMS and feeding it to the raw verifier can verify the wrong bytes. Require a single unambiguous signer matching the enrolled leaf. Treat bundled certificates as untrusted input. Never trust a root or a claimed signing time from the envelope.

Use external Spring Boot configuration for the enabled profiles and the active profile per trusted deployment. Each operator-managed profile selects one format, the exact message encoding, input convention, allowed RSA scheme and parameters, size limits and a policy revision. If different installations need different profiles, select one through trusted deployment configuration before issuance. A browser-supplied brand or algorithm cannot expand the allowed set. Keep hardware login disabled for unverified profiles.

- **Message or digest.** Confirm whether the middleware accepts the original bytes or expects a precomputed digest. For a digest-only interface, specify the hash input and division of responsibility precisely. Use a vendor test vector to catch double hashing, accidental signing of Base64 text, or character conversion.
- **RSA parameters.** Prefer RSASSA-PSS with SHA-256, MGF1-SHA-256 and a 32-byte salt if supported. Permit RSASSA-PKCS1-v1_5 with SHA-256 only in an explicitly approved compatibility profile. The CA's signature on the certificate does not identify the token's login signature scheme.
- **One challenge, one profile.** Dezhban reconstructs the exact signed bytes from the stored challenge and immutable policy. Do not select a parser from response content or retry another format, hash or padding after failure. After a rollout, finish a pending challenge only under its original still-approved policy or require a fresh challenge.
- **Browser boundary.** Confirm the middleware can restrict callers to the exact Dezhban HTTPS origin and show a recognizable Sokan sign-in prompt. Bind the signed audience and purpose to that operation. Signing a relayed message on a different site remains a risk if the bridge accepts arbitrary callers. Keep the PIN in the local trusted interaction. No browser form or Dezhban API should collect it. Test this boundary on every supported middleware version.

References include [CMS SignedData and signed attributes, RFC 5652 §5](https://www.rfc-editor.org/rfc/rfc5652#section-5) and [RSA signature schemes, RFC 8017 §8](https://www.rfc-editor.org/rfc/rfc8017#section-8).

## 6. Company CA and external validation service

**Two independent decisions are required.** Dezhban verifies possession and account ownership. The company's validation service supplies current certificate status. A positive service result alone cannot prove that the caller signed this login, and a valid signature cannot establish that the certificate is still authorized.

1. Enforce input size limits before parsing. After claiming the challenge, resolve the exact enrolled leaf and verify the login signature. Check the Sokan binding, the leaf validity period, signing usage, accepted RSA parameters and company issuance policy. This avoids sending arbitrary certificates to the validator.
2. Require a valid certification path to approved company trust anchors. Until the service contract is confirmed, assume that Dezhban validates the path locally and the service provides authoritative status for the required certificates. If the service performs full path validation, document its policy and coverage before delegating those checks. A generic success flag cannot establish which checks it performed.
3. Call only a configured service endpoint using authenticated HTTPS and the agreed service credentials. Bind the response to the request, exact certificate and applicable policy. Require a current, unambiguous positive decision. Do not use network addresses supplied by the token or embedded in the certificate. No database lock spans this call.
4. Deny revoked, expired, unknown, mismatched and stale results. A timeout or service error also blocks login. Record the internal reason and return a generic browser denial. Never turn unavailability into permanent revocation. Recheck freshness, expiry, registration and account state after any final lock wait.
5. For existing Sokan sessions, require current status on protected access. Start without a shared positive cache. If the service supplies trustworthy freshness information, a later approved reuse window must end by the earliest of status expiry, certificate expiry, session expiry and the local maximum age. Without a reuse window, revalidate on protected access. This increases service load and makes availability a production dependency. Keep the status decision out of the immutable credential row. An expired certificate must never be accepted on the strength of an earlier successful check.

The [PKIX validation model in RFC 5280](https://www.rfc-editor.org/rfc/rfc5280#section-6) is the reference for certificate paths. The actual validation service protocol is still unknown.

## 7. Review decisions

**Approved scope.** Two tables, the challenge's SIGNATURE_FORMAT constraint, immutable RSA key uniqueness through retirement, and the widened login history check. The approved company renewal requirement is incorporated. No separate brand, CA, signature history or validation cache table is proposed.

**Compatibility evidence for the integration.** A sanitized middleware API description or synthetic example should identify the browser interface, input convention, output container and RSA parameters. A redacted validator contract should identify service authentication, certificate identifiers, path and revocation coverage, status meanings and freshness. These details determine which profiles can be enabled. Do not supply private keys, PINs, live credentials or personal certificate data.
