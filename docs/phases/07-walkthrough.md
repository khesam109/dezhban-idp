# Phase 07 · From password session to device sign-in

Read the [approved policy](07-webauthn.md) for feasibility limits and the [README comparison](../../README.md#banking-and-signature-as-a-service-examples) for banking and e-signature examples. This phase implements one narrow, opt-in verifier. **There are no approved production profiles in the repository.** A fully functional password journey must remain available to users whose platform cannot meet the device policy.

## 1. Follow a user

A mobile user completes [Mofatesh verification and initial password setup](06a-walkthrough.md), then signs in through the Dezhban HTTPS page. The enrollment grant is spent. The password provider now supplies the identity, even for an imported account. A native app token, correlation ID, browser-supplied user ID or old Mofatesh result cannot start this flow on its own.

| Browser action | Server decision | State after success |
|---|---|---|
| Visit `/account` after password login | [LoginController](../../dezhban-server/src/main/java/com/khesam/server/web/LoginController.java) checks the proof type and age. [Device script](../../dezhban-server/src/main/resources/browser/device.html) checks platform availability. | The user can choose setup or skip it. The original password session remains usable. |
| POST `/webauthn/register` | [DeviceController](../../dezhban-server/src/main/java/com/khesam/server/web/DeviceController.java) takes the authenticated principal. [WebAuthnService](../../dezhban-authentication/src/main/java/com/khesam/authentication/application/WebAuthnService.java) locks and checks the account and recent password proof. | A 32-byte random challenge, purpose REGISTER, expires in two minutes. The browser receives the 16-byte subject handle in base64url. |
| Create a credential and POST `/webauthn/verify` | The server consumes REGISTER, verifies the attestation, key and device policy, and checks the owner again. | One candidate in the local session and a new CONFIRM challenge. The confirmation allow-list names exactly the proposed credential. No active registration yet. |
| Unlock again and POST `/webauthn/confirm` | Consume CONFIRM, verify possession and backup flags, recheck session, recent password, deadline and account. | One atomic commit creates the registry entry, key, evidence and CONFIRMED event. The session still has only password evidence. |
| Sign out, visit `/login` and choose device sign-in | POST `/webauthn/options` binds AUTHENTICATE to the anonymous browser and a live login form. No username lookup. | The authenticator chooses a discoverable credential for this RP. |
| POST `/webauthn/login` | Resolve by credential ID. Match user handle and owner. Verify trust, signature, flags and counter. Recheck account and registration under lock. | A successful LOGIN_ATTEMPT commits before Spring rotates the session and saves the WebAuthn factor. |
| POST `/webauthn/revoke` from the account page | Restrict selection to the current account's WebAuthn registrations. Revoke the chosen registration and advance the account evidence cutoff. | The local session ends. Other older sessions fail their next guard check. The other keys remain eligible for a fresh login. |

**Why the second unlock?** Attestation establishes provenance. An assertion with a second challenge proves that the newly registered private key works and signs the required flags. This step confers no independent business approval. A user with the password can register another credential within five minutes, as agreed. That includes an attacker who obtained the password or controls a recent session. Do not equate any browser login with approval of payments, identity updates or signing operations. Protect those separately. A device login cannot bootstrap another credential.

**Why no biometric label?** A qualifying platform may verify with a PIN. The browser cannot require a fingerprint or determine whether the user added someone else's biometric. A platform authenticator can sometimes sign for another device via hybrid transport. The attachment field is a browser hint and the server also rejects a missing or non-platform value. The trusted model review and signed evidence do the security work. No IMEI, serial number, biometric or PIN is collected.

## 2. Debug Spring Security 7.2.0

1. Start at [BrowserSecurityConfiguration](../../dezhban-server/src/main/java/com/khesam/server/config/BrowserSecurityConfiguration.java). The login filters occupy the same position with disjoint POST matchers. Each has a dedicated ProviderManager. Filter selection cannot silently retry an invalid assertion as a password. Profile-off requests are rejected at admission.
2. [BrowserEntryFilter](../../dezhban-server/src/main/java/com/khesam/server/security/browser/BrowserEntryFilter.java) requires HTTPS, a valid session, bounded form submissions, an allowed route and source capacity. Spring's [CsrfFilter](https://github.com/spring-projects/spring-security/blob/7.2.0/web/src/main/java/org/springframework/security/web/csrf/CsrfFilter.java) validates the same hidden token for HTML forms and JavaScript. No credential data goes in a query string. A login POST is processed before AuthorizationFilter, so the entry filter also enforces anonymous-only admission on sign-in. Management POSTs require authentication at both boundaries.
3. [LoginAdmissionFilter](../../dezhban-server/src/main/java/com/khesam/server/security/browser/LoginAdmissionFilter.java) claims a session-local login form. Its server-created LoginContext supplies correlation and the source tag. The OAuth client ID stays null for direct login. Only a later validated authorization request may supply it. Do not accept client_id from these forms. Password identifier throttling and the durable password guess budget stay independent.
4. [DeviceLoginFilter](../../dezhban-server/src/main/java/com/khesam/server/security/browser/DeviceLoginFilter.java) builds an unauthenticated request. [DeviceAuthenticationProvider](../../dezhban-authentication/src/main/java/com/khesam/authentication/security/webauthn/DeviceAuthenticationProvider.java) delegates to the application service, erases assertion material and returns one WebAuthn factor. Set a breakpoint in Spring's [AbstractAuthenticationProcessingFilter](https://github.com/spring-projects/spring-security/blob/7.2.0/web/src/main/java/org/springframework/security/web/authentication/AbstractAuthenticationProcessingFilter.java) immediately after attemptAuthentication.
5. [BrowserLoginCompletion](../../dezhban-server/src/main/java/com/khesam/server/security/browser/BrowserLoginCompletion.java) rotates the session ID and renews CSRF. [BrowserSecurityContextRepository](../../dezhban-server/src/main/java/com/khesam/server/security/browser/BrowserSecurityContextRepository.java) saves a new minimal authentication without request details. [SessionEvidenceGuard](../../dezhban-server/src/main/java/com/khesam/server/security/browser/SessionEvidenceGuard.java) checks factor, evidence lifetime, current trust, active account and registration. The completion handler records CONTEXT_SAVED before publishing access. The [Phase 06 failure rules](06-walkthrough.md) still apply.

The [Spring passkeys guide](https://docs.spring.io/spring-security/reference/7.2/servlet/authentication/passkeys.html) explains the standard integration. Its [7.2.0 source archive](https://repo.maven.apache.org/maven2/org/springframework/security/spring-security-webauthn/7.2.0/spring-security-webauthn-7.2.0-sources.jar) contains Webauthn4JRelyingPartyOperations. We need policy checks and a second assertion before storage, so this phase calls [WebAuthn4J 0.31.11](https://repo.maven.apache.org/maven2/com/webauthn4j/webauthn4j-core/0.31.11.RELEASE/webauthn4j-core-0.31.11.RELEASE-sources.jar) directly. Spring still owns browser authentication, CSRF, the security context and session lifecycle. SAS will consume the resulting authenticated identity in a later phase.

## 3. Understand what is verified

[DeviceVerifier](../../dezhban-authentication/src/main/java/com/khesam/authentication/security/webauthn/DeviceVerifier.java) accepts only ES256 P-256 credential keys, packed x5c attestation and an approved model. It checks the original client data, exact HTTPS origin, ceremony type and top-level context. WebAuthn4J verifies the challenge, RP ID hash and signatures. No authenticator extension output is accepted in this profile. Each ceremony requires UP and UV set and BE and BS clear. BE alone disqualifies a credential even before its first backup.

[AttestationPolicy](../../dezhban-authentication/src/main/java/com/khesam/authentication/security/webauthn/AttestationPolicy.java) requires exactly one approved batch certificate signed directly by a dedicated root, a current signed full issuer CRL and PKIX validation. Registration rejects none and self attestation. Login reconstructs the original credential, checks the stored public-key fingerprint and re-evaluates the chain against the currently configured trust material. The device does not resend its attestation on login. A trust change can invalidate existing sessions. Root or batch replacement can also disable older keys. Prepare a reviewed overlap policy before rotating across multiple profiles.

A WebAuthn credential with an increasing counter must advance on each successful assertion. Zero followed by zero is valid for authenticators that do not count. A stale nonzero count fails the request. Investigate repeated anomalies, including possible reordering. No automatic account lockout follows a failed assertion.

A boolean backup flag alone cannot establish hardware properties. The **operator** must independently validate current [FIDO metadata](https://fidoalliance.org/metadata/), vendor evidence, approved model/version coverage, hardware key generation, non-exportability, non-migration, compromise reports and applicable patch requirements. The metadata reference is an audit identifier. This implementation has no automatic metadata fetcher. A batch that covers unsupported firmware or cannot distinguish eligible devices must stay unapproved.

## 4. Configure a reviewed environment

Run the [ordinary migration and HTTPS prerequisites](../../README.md#connect-to-oracle-19c). Keep the migrate process separate. Add the `webauthn` profile only to the HTTPS runtime. It can coexist with the `enrollment` profile. Set each application property below through the operator-controlled external configuration. There is deliberately no trusted example certificate.

| Property under `dezhban.webauthn.` | Value |
|---|---|
| `rp-id` | Dedicated DNS name, for example login.example.org. Keep it stable. |
| `origin` | Exact browser HTTPS origin with the same host, no path or trailing slash. Include a non-default port if used. |
| `profile`, `version` | Stable reviewed device profile ID and independent policy revision. Increment the revision on changes. |
| `model` | Approved nonzero AAGUID in UUID notation. |
| `root`, `crl` | Read-only filesystem paths for the dedicated X.509 root and full issuer CRL. |
| `batch-sha256` | 64 hexadecimal digits for the SHA-256 digest of the pinned batch leaf certificate in DER form. |
| `metadata`, `valid-until` | Immutable review reference and UTC ISO-8601 approval deadline, bounded by the earliest required metadata refresh. |

Missing configuration prevents startup with this profile. Refresh the signed material and restart before the earliest expiry. This single-instance deployment loses browser sessions on restart. If a security incident invalidates trust, disable the profile immediately and review the affected accounts. Ordinary password access remains available when the profile is off. Plan an operator revocation path during outages.

## 5. Oracle transactions and operations

[Master XML](../../dezhban-server/src/main/resources/db/changelog/db.changelog-master.xml) includes [007 after 006A](../../dezhban-authentication/src/main/resources/db/changelog/authentication/007-webauthn/changelog.xml). The [separate Oracle scripts](../../dezhban-authentication/src/main/resources/db/changelog/authentication/007-webauthn/sql) create tables, keys and checks, indexes, the method-specific login constraint and least-privilege runtime grants, in that order. Shared primary keys enforce at most one credential and evidence row per authenticator. The unique credential ID and normalized public-key fingerprint prevent reuse under another registration. Multiple keys may belong to one user.

- [WebAuthnCeremony](../../dezhban-authentication/src/main/java/com/khesam/authentication/data/entity/WebAuthnCeremony.java) checks the deadline after a row lock. Consumption commits independently before expensive verification. Bad proofs cannot restore a challenge. The browser must start over. The session holds one bounded candidate, at most 16 KiB of attestation and 2 KiB of client data plus options and overhead. A competing verification can replace it. The two-minute Oracle deadline is authoritative even if the session retains an expired candidate until replacement or expiry.
- [WebAuthnStore](../../dezhban-authentication/src/main/java/com/khesam/authentication/data/repository/WebAuthnStore.java) persists immutable evidence. During login the account lock precedes the credential lock. Check the latest counter and registry state again before writing the successful attempt. Parallel logins cannot roll a counter back. An invalid assertion has no proven user and gets a generic failure record. Rejections before provider dispatch stay outside the login-decision history.
- Protect Oracle data files, backups, audit access and connections. Restrict access to attestation objects and raw registration client data. Set retention and legal-hold policies. The [bounded purge statement](../../db/oracle/phase-07-expired-ceremonies.sql) is for an external maintenance account. Run batches only after retention approval. No runtime DELETE grant or scheduler is installed.
- A CONFIRMED or REVOKED event commits with the operation. Use the [restricted event query](../../db/oracle/phase-07-device-events.sql) for a separate notification worker. Deduplicate by event ID, reconcile late commits and alert through an existing verified channel. No external delivery provider is connected here. Make delivery and recovery testing a release condition.
- For rollback, disable the feature and preserve history. The [rollback guard](../../dezhban-authentication/src/main/resources/db/changelog/authentication/007-webauthn/rollback/06-guard.sql) refuses destructive reversal if credentials, ceremonies or audit rows exist. Oracle DDL commits independently. Drain writers, verify the ledger and use reverse changeset order only on an empty schema.

## 6. Reproduce the tests

Use Java 25 with the JDK keytool available. [TestAuthenticator](../../dezhban-server/src/test/java/com/khesam/server/security/browser/TestAuthenticator.java) generates a temporary issuer, CRL, batch key and independent credential keys. Its software keys are disposable fixtures. Never install the fixture root in a deployment.

```sh
mvn -pl dezhban-server -am test -Dtest=DeviceVerifierTest -Dsurefire.failIfNoSpecifiedTests=false
mvn -pl dezhban-server -am -Poracle-it -Dit.test=OracleWebAuthnIT verify
```

The second command requires the [disposable Oracle test PDB and test credentials](../../README.md#3-run-the-oracle-integration-test).

- [DeviceVerifierTest](../../dezhban-server/src/test/java/com/khesam/server/security/browser/DeviceVerifierTest.java) checks binding, expiry, policy changes, trusted model and certificate, wrong challenge, zero counters and discoverable handle requirements.
- [OracleWebAuthnIT](../../dezhban-server/src/test/java/com/khesam/server/security/browser/OracleWebAuthnIT.java) uses real HTTPS cookies, CSRF, signatures, Oracle locks and runtime privileges. It checks two devices, a rejected confirmation, duplicate key material, altered origin and flags, replay, rotation, audit, revocation and surviving-key login.
- Before enabling any customer platform, verify actual device/browser combinations, refusal of direct attestation, provider migration, hybrid transport, PIN fallback, account recovery and trust expiry. Load test the heap, evidence reads, CRL checks, revocation and Oracle contention with peak interactive login traffic. The HTTP client exercises the protocol without running browser JavaScript or certifying device hardware.

### Verification record

The Phase 07 rehearsal used JDK 25.0.5, Maven 3.9.16, Spring Boot 4.2.0, Spring Security 7.2.0 and disposable Oracle Free 23.26.4. The full clean build with the `oracle-it` and `oracle-import-it` profiles passed 132 tests with no skips. The rollback guard raised ORA-20071 against populated tables as expected. A separate JavaScript smoke check used mocked browser credential APIs. Repeat the migration and integration suite on the deployed Oracle 19c patch level. No production attestation material, physical device, real customer data or external notification service was used.
