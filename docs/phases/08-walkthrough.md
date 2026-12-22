# Phase 08 · Sokan hardware authentication

Start with the [approved database design](08-sokan-hardware.md). The reference uses Java 25, Boot 4.2.0, Spring Security 7.2.0 and Bouncy Castle 1.87. The optional `hardware` profile adds an HTTPS test page at `/sokan/login`. The browser bridge and validator contracts below are proposals for the company integrations. The software tokens and local validation service exist only in tests.

## 1. Read one successful login

Consider a person who has a mobile account and a separate Sokan account. An operator has bound a company certificate to the Sokan account. The customer password gives no access to the panel. A valid USB signature identifies a registration. Its owner is obtained through the registry. Dezhban never tries to link the certificate to the mobile account by national ID or name.

| Step | Where to put a breakpoint | What to observe |
|---|---|---|
| 1. Open the page | [SokanController.login](../../dezhban-server/src/main/java/com/khesam/server/web/SokanController.java) | The browser has an anonymous session, CSRF field and server-issued Sokan flow reference. The mobile form reference is ineligible. |
| 2. Click the button | [LoginFlowStore](../../dezhban-server/src/main/java/com/khesam/server/security/browser/LoginFlowStore.java) and [HardwareLogin.issue](../../dezhban-authentication/src/main/java/com/khesam/authentication/application/HardwareLogin.java) | POST `/sokan/challenge` requires the current form. A fresh 32-byte challenge and a separate session binding digest go to Oracle. The browser receives the exact message to sign. |
| 3. Approve on the token | [sokan.html](../../dezhban-server/src/main/resources/browser/sokan.html) | The middleware picks a certificate and asks locally for approval. The page receives signature material and the leaf fingerprint. No PIN enters an HTML field. |
| 4. Submit the proof | [HardwareLoginFilter](../../dezhban-server/src/main/java/com/khesam/server/security/browser/HardwareLoginFilter.java) and [HardwareAuthenticationProvider](../../dezhban-authentication/src/main/java/com/khesam/authentication/security/hardware/HardwareAuthenticationProvider.java) | POST `/sokan/login` carries form-encoded fields. LoginContext is built from trusted server state. The provider delegates to the application service and clears the submitted proof. |
| 5. Verify the decision | [HardwareLogin.verify](../../dezhban-authentication/src/main/java/com/khesam/authentication/application/HardwareLogin.java) | Inspect the consumed challenge, registered public key, signature result, external status deadline, account lock and final audit insert. Do not log request bodies. |
| 6. Publish the session | [BrowserLoginCompletion](../../dezhban-server/src/main/java/com/khesam/server/security/browser/BrowserLoginCompletion.java) | Observe the ID rotation, CSRF renewal, context save, fresh guard check, session audit and publication. Only then does HTTP 303 send the browser to `/sokan/account`. |
| 7. Use or end the session | [SessionEvidenceGuard](../../dezhban-server/src/main/java/com/khesam/server/security/browser/SessionEvidenceGuard.java) | Protected use rechecks the factor, account type, account cutoff, registry, certificate and external status. CSRF-protected logout can still invalidate a session during an outage. |

### Why Spring needs another authentication type

Inspect [BrowserSecurityConfiguration](../../dezhban-server/src/main/java/com/khesam/server/config/BrowserSecurityConfiguration.java). The password, device and hardware filters have disjoint POST matchers and their own providers. Each translates a different HTTP submission into an authentication request. A rejected Sokan submission has no route into the mobile provider.

Spring's [AbstractAuthenticationProcessingFilter](https://github.com/spring-projects/spring-security/blob/7.2.0/web/src/main/java/org/springframework/security/web/authentication/AbstractAuthenticationProcessingFilter.java) invokes the session strategy before the success handler. The provider returns a [HardwareAuthentication](../../dezhban-authentication/src/main/java/com/khesam/authentication/security/hardware/HardwareAuthentication.java) with a single custom factor, `FACTOR_HARDWARE_TOKEN`. Spring's X.509 pre-authentication support assumes a certificate authenticated by the transport. This flow verifies a signature on application data.

The new sealed [BrowserPrincipal](../../dezhban-authentication/src/main/java/com/khesam/authentication/api/BrowserPrincipal.java) shares the fields required for session completion and audit. Only PasswordPrincipal and WebAuthnPrincipal implement MobilePrincipal. A Sokan proof cannot enroll a mobile key. [BrowserEntryFilter](../../dezhban-server/src/main/java/com/khesam/server/security/browser/BrowserEntryFilter.java) rejects crossing account areas. [BrowserSecurityContextRepository](../../dezhban-server/src/main/java/com/khesam/server/security/browser/BrowserSecurityContextRepository.java) saves a new minimal authentication with the correct factor. It leaves out the signature, certificate and request details. A browser already signed in under one population must log out before switching.

Compare with [Phase 07](07-walkthrough.md). The application session machinery is shared. The WebAuthn attestation verifier and backup flags have no role in this USB certificate protocol. No OAuth code, JWT, scope or administrative role is issued here. Later, SAS must validate the client's account-population requirement before reusing a browser session.

## 2. Challenge and transaction boundaries

1. **Claim.** [HardwareChallenge.consume](../../dezhban-authentication/src/main/java/com/khesam/authentication/data/entity/HardwareChallenge.java) checks the browser binding, correlation, purpose, revision, configured format and two-minute deadline after obtaining a row lock. A different browser cannot consume this challenge. Commit before verifying the submission. A bad signature burns the owner's challenge. Browser cookies and CSRF alone cannot enforce single use.
2. **Verify outside locks.** Resolve the immutable leaf by its 32-byte SHA-256 digest. Check registration age, derived metadata, company path and the exact message signature. Ask for current status only after verifying possession. The user can retry a canceled prompt by obtaining another challenge. Issuance is bounded to ten per session per minute across tabs, in addition to the existing per-source limits.
3. **Decide.** Lock the account and reread the registration. Reject suspension, cutoff changes, a changed registration, or expired challenge, trust or status evidence. Record exactly one admitted attempt. Leave user and credential IDs empty until possession has been proven. Store a validated OAuth client identifier only when a future authorization request supplies one. Password lockout counters are untouched.
4. **Publish.** A verified attempt can still have a failed session result. Follow the [Phase 06 audit rules](06-walkthrough.md) if a commit outcome is uncertain. In particular, never repeat a login because an audit acknowledgment timed out.

## 3. Proposed company middleware interface

The approved managed-browser integration must expose `window.dezhbanHardware.sign(challenge)` to the [page](../../dezhban-server/src/main/resources/browser/sokan.html). This is an adapter contract. Installation of an arbitrary desktop PKCS#11 driver alone does not provide it. With no bridge the page reports that it is unavailable. Dezhban never calls arbitrary localhost URLs or loads a visitor-supplied script.

The challenge contains `id`, `expiresAt`, `format`, `scheme` and `message`. The adapter must independently restrict callers to the exact approved HTTPS origin, check the intended audience and purpose, and require a clear local approval. A generic signing bridge that accepts arbitrary origins permits relay. Confirm those properties with the vendor before deployment.

Decode `message` from unpadded base64url and sign those exact bytes. [HardwarePolicy](../../dezhban-authentication/src/main/java/com/khesam/authentication/security/hardware/HardwarePolicy.java) produces ordered ASCII lines separated by one LF with no final newline.

| Position | Value |
|---|---|
| 1–3 | DEZHBAN-1, SOKAN_LOGIN, configured HTTPS audience |
| 4–7 | Trust profile, immutable policy revision, signature format, RSA scheme |
| 8–11 | Challenge UUID, server flow UUID, UTC expiry in Instant text, base64url challenge nonce |

For binding, the offline command uses SOKAN_BIND and replaces the flow UUID with the subject UUID. Never sign a binding message through the login page. For a digest-only vendor interface, confirm the vendor hashing convention with a test vector before adapting it. Hash exactly once. Do not sign the base64url text. CMS signed attributes require the CMS signing operation.

The adapter returns `certificateSha256` and `signature`, both unpadded base64url. Compute the fingerprint from the DER leaf even if the vendor returns PEM or includes its certificate in CMS. The web form uses `flow`, `_csrf`, `id`, `format` and these two values. The client cannot choose an alternative algorithm. The server reconstructs the bytes from Oracle and the current policy.

| Configuration | Acceptance rule |
|---|---|
| RAW_RSA | Raw signature bytes, at most 512 bytes, using the enrolled RSA public key. |
| CMS_DETACHED | CMS SignedData with detached content. Supply the original server message to the CMS verifier. |
| CMS_ATTACHED | Require embedded content identical to the expected bytes. Reject a detached envelope even if its signature would be valid. |
| PSS_SHA256 | Preferred. SHA-256, MGF1 with SHA-256, salt length 32 and trailer field 1. |
| PKCS1_SHA256 | Explicit compatibility profile using RSASSA-PKCS1-v1_5 with SHA-256. |

[HardwareSignatures](../../dezhban-authentication/src/main/java/com/khesam/authentication/security/hardware/HardwareSignatures.java) restricts CMS to 32 KiB, one signer, the data content type, SHA-256 and no unsigned attributes. Bouncy Castle verifies the signature and signed attributes. The signer ID must match the enrolled certificate. Embedded certificates cannot extend the trust store. A vendor timestamp or countersignature requires a separate compatibility review. There is no format guessing. See [RFC 5652 §5](https://www.rfc-editor.org/rfc/rfc5652#section-5) and [RFC 8017 §8](https://www.rfc-editor.org/rfc/rfc8017#section-8).

## 4. Certificate trust and the proposed validator contract

[HardwareTrust](../../dezhban-authentication/src/main/java/com/khesam/authentication/security/hardware/HardwareTrust.java) parses a single DER leaf, recomputes both fingerprints and dates, checks signing key usage, and verifies a dedicated company path with Java [PKIXParameters](https://docs.oracle.com/en/java/javase/25/docs/api/java.base/java/security/cert/PKIXParameters.html). Require a non-CA RSA leaf, 2048–4096 bits, public exponent at least 65537, an explicit hardware certificate policy OID and the configured anchor. Policy mapping and anyPolicy are inhibited. An operator must establish that issuance under this OID really requires a hardware-generated, non-exportable key. Possession alone cannot establish that fact. Confirm any additional required extended key usage with the CA before enabling the profile.

The local PKIX pass explicitly delegates revocation to the external status service. The service must check the complete configured path, including applicable intermediate revocation. Dezhban does not retrieve certificates or status URLs from submitted material. Do not deploy this contract with a service that only checks an unrelated certificate serial or that accepts a different trust policy.

[HardwareStatusClient](../../dezhban-server/src/main/java/com/khesam/server/integration/HardwareStatusClient.java) uses a fixed HTTPS endpoint with normal JVM hostname and server certificate checks, a dedicated bearer credential, no redirects, a two-second connect timeout, a four-second request timeout and a 4096-byte response limit. The CA for the HTTPS server belongs in the JVM trust configuration. The hardware signing trust chain has a different purpose.

| JSON field | Request | HTTP 200 response |
|---|---|---|
| requestId | Fresh UUID per check | Echo exactly |
| certificateSha256 | Base64url digest of registered DER | Echo exactly |
| profile | Approved issuance profile | Echo exactly |
| status | Omitted | GOOD, REVOKED or UNKNOWN |
| checkedAt | Omitted | UTC instant of the actual status check |
| validUntil | Omitted | Exclusive UTC deadline for that result |

The service needs a fingerprint lookup for the configured profile. Only a fresh, correlated GOOD response permits access. Clocks must be synchronized. A future result, a result aged 60 seconds or more, or an expired result cannot authorize use. Pending database work must finish its decision before the earliest applicable deadline. Each protected request asks again. There is no positive cache. Login also rechecks status at session publication. Include these calls in capacity planning.

An outage denies use, including invalidating the current browser session on a failed guard check. It leaves the credential eligible for a later sign-in. A trustworthy REVOKED decision or detection of leaf expiry retires the registration independently and advances the account cutoff. A different valid backup may start a fresh session. The cutoff is checked during use. There is no background polling of idle sessions.

## 5. Operate the two profiles

### Database first

Use the [ordinary migration process](../../README.md#1-migrate) with only `migrate` active. The module [XML changelog](../../dezhban-authentication/src/main/resources/db/changelog/authentication/008-hardware/changelog.xml) follows Phase 07. Review the [standalone DDL](../../dezhban-authentication/src/main/resources/db/changelog/authentication/008-hardware/sql) in execution order.

1. Create HARDWARE_TOKEN_CREDENTIAL and HARDWARE_TOKEN_CHALLENGE.
2. Enforce registry method consistency, immutable fingerprint uniqueness, time windows and allowed formats.
3. Index certificate and challenge expiry separately. Start with [bounded maintenance batches](../../db/oracle/phase-08-expired-challenges.sql) under an authorized maintenance identity. The scheduler binds a timestamp with time zone and owns the transaction.
4. Install the widened login-attempt check before removing its predecessor. LOGIN_SESSION_RESULT stays unchanged.
5. Give DEZHBAN_APP read-only credential access and restricted challenge writes. Preserve the existing append-only audit grants.

Disable the feature before application rollback. Keep the additive schema and evidence. The [rollback guard](../../dezhban-authentication/src/main/resources/db/changelog/authentication/008-hardware/rollback/06-guard.sql) raises ORA-20081 for populated hardware tables or hardware login history. Reverse changes only on an empty installation after draining traffic and removing provisioner grants. Oracle DDL commits implicitly.

### Shared external settings

Set these Spring properties for both profiles through controlled external configuration. Do not commit credentials, accept a validator endpoint from a request, or put secrets on the command line.

| Property under `dezhban.hardware.` | Required value |
|---|---|
| audience | Exact public HTTPS origin, without a path or trailing slash. The bridge must independently enforce it. |
| revision | Policy revision of up to 64 letters, digits, dot, underscore or hyphen. Change it with message, trust or algorithm changes. |
| trust-profile | Stable issuance policy name with the same character limits. An unmatched stored profile is denied. |
| format | RAW_RSA, CMS_DETACHED or CMS_ATTACHED |
| scheme | PSS_SHA256 or PKCS1_SHA256 |
| ca-chain | Operator-controlled file of issuing CA certificates in issuer-to-root order, ending in the self-signed root. For direct issuance one DER root suffices. For a chain use concatenated PEM. |
| policy-oid | Actual company hardware issuance policy OID. Do not substitute anyPolicy. |
| validator-url | Fixed HTTPS URL of the approved service |
| validator-token | Dedicated high-entropy service token supplied by a secret manager, 32–2048 URL-safe characters. Adapt the client if the actual service uses another mechanism. |

One policy is active per deployment. Different USB brands can use it when the managed adapter returns the same contract. No per-request algorithm negotiation or automatic fallback is allowed. Only enable formats after testing representative vendor outputs.

### Bind an existing Sokan account offline

Prepare the Sokan account and profile under the [identity rules](02-identity.md). The account may remain disabled while provisioning. The operator verifies the assignment independently and retains an approved ticket. A requester cannot enroll a certificate simply by presenting it.

A DBA creates the normally locked DEZHBAN_PROVISION login and applies the [limited grants](../../db/oracle/phase-08-provision-grants.sql) after migration. Supply DEZHBAN_DB_URL and DEZHBAN_PROVISION_PASSWORD to a dedicated process. Keep the owner and web passwords out of that environment. [The offline profile](../../dezhban-server/src/main/resources/application-hardware-provision.properties) disables HTTP and whole-schema Hibernate validation because the provisioner cannot read unrelated tables. Liquibase still owns the schema. The web application uses Hibernate validation.

Set `dezhban.hardware.subject` to the verified Sokan subject UUID, `dezhban.hardware.operator` to the accountable operator identifier and `dezhban.hardware.certificate` to a public DER file of at most 16 KiB. Only a supplied subject selects the interactive command. Protect operator configuration and independently audit who ran the command. An operator label alone is self-asserted.

```sh
java -jar dezhban-server/target/dezhban-server-0.1.0-SNAPSHOT.jar --spring.profiles.active=hardware-provision
```

[HardwareProvisioningCommand](../../dezhban-server/src/main/java/com/khesam/server/config/HardwareProvisioningCommand.java) prints a SOKAN_BIND line with format, scheme and message. Use the approved operator middleware to sign the decoded message and return one line containing only the unpadded base64url signature or envelope on standard input within two minutes. Prefer a pipe for CMS responses which can exceed terminal line limits. The private key and PIN stay on the operator's token and local prompt.

[HardwareProvisioner](../../dezhban-authentication/src/main/java/com/khesam/authentication/application/HardwareProvisioner.java) checks the fresh signature and status, locks and rechecks the account, then writes parent and child in one transaction. On expiry or revocation require a new key pair and new certificate. The unique fingerprint of the canonical DER RSA public key rejects a new leaf reusing an old key. Close the process and sessions, [revoke temporary grants](../../db/oracle/phase-08-provision-revoke.sql), and lock the provisioning account. The process does not activate the user.

### Serve the login page

Run the web process with only the runtime database credentials, [HTTPS settings](06-walkthrough.md) and shared hardware settings. Never combine the provisioning and web profiles.

```sh
java -jar dezhban-server/target/dezhban-server-0.1.0-SNAPSHOT.jar --spring.profiles.active=hardware
```

Open `/sokan/login` at the configured origin. If the bridge is unavailable, the page must stop there. Check cancellation, wrong token, expired credential, blocked account, successful login, logout and validator outage. Verify that the trusted prompt identifies the correct origin and operation. Test replay from a second browser and confirm no middleware diagnostic or PIN reaches server logs.

## 6. Reproduce the checks

```sh
mvn -pl dezhban-server -am test -Dtest=HardwarePolicyTest,BrowserFlowTest -Dsurefire.failIfNoSpecifiedTests=false
mvn -pl dezhban-server -am -Poracle-it -Dit.test=OracleHardwareIT verify
```

The second command requires a [disposable Oracle test PDB](../../README.md#3-run-the-oracle-integration-test). It commits synthetic users and registrations. For least-privilege testing provision DEZHBAN_PROVISION as described above and supply its test password. If that optional password is absent, only the integration fixture uses the test schema owner for provisioning. The production command has no owner fallback.

- [HardwarePolicyTest](../../dezhban-server/src/test/java/com/khesam/server/security/browser/HardwarePolicyTest.java) uses genuine signatures from [ephemeral test keys](../../dezhban-server/src/test/java/com/khesam/server/security/browser/TestCompanyToken.java). Compare both schemes, wrong content, changed format, wrong issuer and stale decisions.
- [BrowserFlowTest](../../dezhban-server/src/test/java/com/khesam/server/security/browser/BrowserFlowTest.java) checks cross-tab admission and prevents a mobile form being used for Sokan login.
- [OracleHardwareIT](../../dezhban-server/src/test/java/com/khesam/server/security/browser/OracleHardwareIT.java) exercises provisioning, HTTPS form posts, a local TLS status endpoint, concurrent claims, Oracle privileges and audit, session isolation, outage, revocation and key replacement for all three formats. The test HTTP client stands in for browser JavaScript.

Before production, repeat the tests on the deployed Oracle 19c patch level. Validate representative hardware and middleware versions, the exact message-versus-digest convention, CA issuance controls, certificate and status policy, protected operation latency and the actual service's authentication and failure semantics. The local fixtures cannot establish those facts.

## Verification record

The Phase 08 build used Java 25.0.5, Maven 3.9.16 and a disposable Oracle Free 23.26.4 database. A clean reactor build with both `oracle-it` and `oracle-import-it` passed 98 standard tests and 44 integration tests, with no skips. The policy tests covered both RSA schemes across all three formats. The HTTPS login tests covered all three formats with a local certificate status service.

We also ran the packaged provisioning command with the restricted Oracle account and an independently generated software RSA key. The privilege revocation script succeeded after provisioning. The migration guard raised ORA-20081 on a populated hardware registry. A JavaScript smoke test used a simulated browser bridge. These checks leave Oracle 19c, the physical USB tokens, installed middleware and company validator for deployment testing.
