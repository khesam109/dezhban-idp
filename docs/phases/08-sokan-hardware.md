# Phase 08 · Sokan hardware-token login

**Database design for approval.** This branch proposes two tables in the existing DEZHBAN schema and one change to an audit constraint. There is no migration or runtime change. The scope is browser authentication for a separately provisioned SOKAN_USER. Permissions, OAuth client registration and token issuance stay in their planned phases.

## 1. One sign-in, three questions

1. **Which account owns this certificate?** A trusted operator binds a specific certificate to a Sokan account before the first login. The same person’s mobile account is irrelevant. Never auto-link by name, username, national ID, serial number alone or certificate subject.
2. **Did the holder sign this particular login?** Dezhban issues a one-time challenge for the current browser flow. The USB token signs a server-defined message that includes the challenge ID, fresh nonce, purpose, audience, expiry and flow reference. Dezhban checks the signature and the certificate against the current trust policy. A certificate file alone grants no access.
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

## 3. Proposed Oracle 19c schema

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
| PUBLIC_KEY_SHA256 | RAW(32) | Unique SHA-256 digest of the approved canonical public-key encoding, exactly 32 bytes. Prevent reuse under another certificate or account. |
| NOT_BEFORE | TIMESTAMP(6) WITH TIME ZONE | Certificate validity start. Distinct from the account evidence cutoff. |
| NOT_AFTER | TIMESTAMP(6) WITH TIME ZONE | Certificate validity end, strictly later than NOT_BEFORE. Index for fleet expiry reports. |
| TRUST_PROFILE | VARCHAR2(64 CHAR) | Stable identifier of the approved issuer and hardware issuance policy. An unknown or disabled profile fails closed. |

**Why DER?** DER gives a stable fingerprint regardless of PEM whitespace. The certificate already contains the verification key, issuer, subject and serial. Extract those values during validation. Keep the two validity columns for operational reporting. Derive and verify all copied values from the actual certificate. Never trust values supplied independently by a browser. Keep approved trust anchors, intermediates, status sources and policy versions under operator control. Store no token private key, PIN, raw signature or browser session secret.

**Lifecycle.** Provision parent and child in one controlled transaction after checking the assignment, certificate, policy and proof of possession. Use the existing registry for status, optimistic version and revocation. No mutable child state or extra version column. Derive last successful use from the audit trail. The proposed unique public-key digest applies even to retired rows. It deliberately requires a fresh key pair on renewal. Confirm this with the issuing CA. If renewal must reuse a key, revisit this constraint and model key ownership separately before implementation. Never overwrite an old certificate or silently transfer it to a new owner.

Use the existing [account cutoff](04-authenticators.md) when disabling or revoking a registration. Preserve old rows for investigations. Record provisioning and operator changes through the controlled administrative process with actor, reason and ticket. An independently authorized replacement path is required for lost tokens. No mobile password fallback.

### HARDWARE_TOKEN_CHALLENGE

| Column | Oracle type | Meaning and rules |
|---|---|---|
| ID | VARCHAR2(36 CHAR) | Primary key, random UUID. Safe to present as an opaque reference. |
| CREATED_AT | TIMESTAMP(6) WITH TIME ZONE | Immutable issue time. |
| EXPIRES_AT | TIMESTAMP(6) WITH TIME ZONE | Later than creation and at most two minutes later. Indexed for cleanup. |
| CONSUMED_AT | TIMESTAMP(6) WITH TIME ZONE | Optional until claimed. Must fall within the validity window. |
| VERSION | NUMBER(19,0) | Nonnegative optimistic version for the claim, initially zero. |
| CHALLENGE | RAW(32) | Exactly 32 fresh cryptographically random bytes. |
| BINDING_DIGEST | RAW(32) | Exactly 32 bytes, derived from a high-entropy server-side session nonce. Keep the nonce out of the signed payload and Oracle. |
| CORRELATION_ID | VARCHAR2(36 CHAR) | UUID of the live server-owned login flow. Retries on the same form may have separate challenges. |
| PURPOSE | VARCHAR2(24 CHAR) | Fixed to SOKAN_LOGIN. Never authorize a document signature, transfer or credential change with this challenge. |
| POLICY_VERSION | VARCHAR2(64 CHAR) | Immutable revision of the signing format, audience and allowed trust policy. Reject obsolete versions. |

**Why no mandatory user or authenticator FK?** The operator has registered the certificate, but the browser may only present it after the token picker opens. Issuing an anonymous challenge avoids an account lookup and an enumeration response. On submission, resolve the exact registered leaf, check that it was already bound at challenge issuance and derive the owner through the registry. A user-supplied ID never selects the account. LOGIN_ATTEMPT retains the proven relationship after challenges are purged. There is no permanent audit FK to a short-lived challenge.

**Why a separate table?** [WEBAUTHN_CEREMONY](../../dezhban-authentication/src/main/resources/db/changelog/authentication/007-webauthn/sql/02-keys.sql) enforces registration and confirmation rules tied to mobile password evidence. Reusing it would broaden those rules and mix unrelated protocol lifecycles. Keep the tables separate and reuse the browser session, login correlation, cutoff and audit mechanisms.

**Concurrency.** Check purpose, flow, session, policy, deadline and prior use under a short row lock. Read the clock after waiting for the lock. Commit the claim before any certificate or signature work. A failed or interrupted verification needs a fresh challenge. A wrong-session submission cannot burn the rightful owner's challenge. Never hold a database lock during interaction with a USB device or certificate-status services. Before success, lock the account, recheck registration, account cutoff, validity, policy freshness and deadline, then record the decision. Only a committed success can reach session rotation and publication.

## 4. History and operational controls

- Extend [LOGIN_ATTEMPT_FACTOR_CHK](../../dezhban-authentication/src/main/resources/db/changelog/authentication/007-webauthn/sql/04-history.sql), preserving both existing branches. For HARDWARE_TOKEN use SUCCESS with VERIFIED and required user and authenticator IDs. Use FAILURE for INVALID_CHALLENGE, UNKNOWN_CREDENTIAL or INVALID_SIGNATURE. Use BLOCKED for INELIGIBLE, STALE_PROOF, CERTIFICATE_INVALID, CERTIFICATE_REVOKED or STATUS_UNAVAILABLE. Use ERROR with SYSTEM_ERROR for other infrastructure failures. Keep internal reasons distinct from the generic browser denial.
- Record one outcome per admitted submission. A canceled PIN prompt or abandoned challenge is not a failed password guess. Apply bounded source, session and issuance limits before expensive work. Never change LOGIN_GUARD or lock out an administrator because someone submitted their public certificate. Keep unproven attempts unattributed. Use the existing correlation ID, pseudonymous source tag and nullable OAuth client identifier. Populate the client only from a future validated authorization request.
- Preserve [LOGIN_SESSION_RESULT](../../dezhban-authentication/src/main/resources/db/changelog/authentication/006-browser/sql/02-constraints.sql) unchanged. Recheck account, factor, credential, trust and session age during protected use. Deny a mobile session at Sokan endpoints and a Sokan session at mobile enrollment endpoints. A valid certificate signature grants no application role.
- Use the existing schema owner for Liquibase. The runtime needs SELECT on credentials and SELECT, INSERT and column-limited UPDATE of CONSUMED_AT and VERSION on challenges. Keep credential writes with the controlled provisioning identity. Retain insert-only runtime audit access. No cascading deletes or runtime purge privilege.
- Begin with an expiry index and bounded maintenance deletes. Size for peak **Sokan login starts including abandoned challenges**, independent of mobile account count. Revisit UTC expiry-day range partitioning only when measured purge pressure and Oracle licensing justify it. Preserve uniqueness on ID across partitions. See the [partition review](../decisions/001-foundation.md#partitioning-decision-for-the-challenge-phase).
- Following approval, the XML changelog would run after 007 with separate SQL for tables, constraints, indexes, the widened audit check and grants. Install the widened check before removing the old one. Reverse dependencies only on an empty installation. Refuse destructive rollback when hardware credential, challenge or audit evidence remains. Disabling the feature must preserve evidence.

## 5. Decisions that affect approval

**Browser integration.** A browser has no portable API for signing arbitrary bytes with an existing PKCS#11 X.509 USB token. WebAuthn cannot turn that certificate into a WebAuthn credential. The proposed challenge table assumes an approved signing bridge or equivalent token integration. Require a trusted binding to the calling origin, a fixed Dezhban audience, explicit login intent, an unambiguous versioned message and user confirmation. A signature over an arbitrary supplied nonce alone is vulnerable to relay. A token PIN stays in the trusted local token interaction. If only browser-native TLS client authentication is available and the certificates support it, review a separate mTLS design first. In that case the TLS handshake supplies possession evidence and the application challenge table may be unnecessary.

**Certificate policy.** Require a dedicated approved issuer policy that establishes hardware key generation and protection. A valid X.509 signature alone only demonstrates possession. Validate path, time, allowed algorithms, signing usage, required certificate policy and fresh revocation status at login. Fail closed on unknown or stale status. Use approved CRL or OCSP sources. No unrestricted network requests to URLs from a presented certificate. Decide the precise certificate and signing profile from the actual token documentation.

**Approval requested.** Review the two tables, the audit constraint, controlled provisioning and fresh-key renewal. The most useful compatibility details are the token model, desktop browser integration, whether the signer returns a raw signature or CMS, and whether the issuer permits fresh keys at renewal. Do not send PINs, private keys or personal certificate data.
