# Phase 06A · From verified mobile identity to a real password login

[Approved database design](06a-mofatesh-enrollment.md) · [Session lifecycle](../security/06-browser-sessions.md) · [Phase 06 login walkthrough](06-walkthrough.md)

**What works here.** A synthetic mobile client receives an enrollment link and code through the real service boundary. Dezhban fetches verified attributes over HTTPS, binds a one-use claim to a browser and creates the user and first password in Oracle. The browser then signs in through Phase 06. Only Mofatesh and the native client are simulated. The production Mofatesh API, credentials, authoritative timestamps and finality guarantees still require confirmation. The integration is disabled by default.

## 1. Try it without manually creating an account

Use JDK 25, Maven 3.9.x and a **disposable** Oracle PDB. The [DBA grants and migration procedure](../../README.md#connect-to-oracle-19c) apply unchanged. Run the migrator as the owner first. After migration, keep the owner credential out of the interactive lab. Set `DEZHBAN_TEST_DB_URL` to the test PDB and provide `DEZHBAN_DB_PASSWORD` for DEZHBAN_APP. Each successful run creates persistent synthetic data.

From the project root run the opt-in [EnrollmentLab](../../dezhban-server/src/test/java/com/khesam/server/security/browser/EnrollmentLab.java).

```sh
mvn -pl dezhban-server -am -Dtest=EnrollmentLab -Dsurefire.failIfNoSpecifiedTests=false test
```

1. On the machine running Maven, open the **Synthetic mobile screen** file printed in the output. The private temporary file represents the verified app screen. Treat it as sensitive. The lab uses loopback HTTPS and a short-lived self-signed certificate. Verify the SHA-256 fingerprint printed by the lab in an isolated test browser. Never disable TLS verification globally. If local file navigation is restricted, use the automated HTTPS test below.
2. Keep the synthetic username and code available. Open the registration link within five minutes. Its fragment disappears when the [confirmation page](../../dezhban-server/src/main/resources/browser/enroll.html) loads. Enter the eight digits, preserving leading zeros. A refresh loses the in-memory ticket. Reopen the original link before claiming if needed.
3. Choose a **test-only** passphrase on the [first password page](../../dezhban-server/src/main/resources/browser/password.html). Use at least 15 characters. First try mismatched inputs and then a matching pair. The lab includes one blocked example, `known compromised password`. Never use the fixture list for a live deployment.
4. The redirect opens the [real login page](../../dezhban-server/src/main/resources/browser/login.html). Enter the synthetic username and the new password. Verify that /account loads, sign out, then check that /account requires a login again. Reopening the claimed registration link cannot enroll a second user.
5. The lab stops after ten minutes. Delete just the generated mobile HTML file to finish early. The test process cleans up its temporary directory on normal exit. If interrupted, remove the private fixture directory after confirming the lab has stopped. A new lab run starts a fresh attempt. No test route, identity or credential is packaged in the server JAR.

The interactive lab's Maven result reports fixture startup and shutdown. Use the automated suite for assertions. With both test database passwords available, the following commands run the default tests and the focused Oracle test respectively.

```sh
mvn clean verify
mvn -pl dezhban-server -am -Poracle-it -Dit.test=OracleEnrollmentIT verify
```

## 2. Follow the actual security boundaries

| Stop here | What to inspect with synthetic data |
|---|---|
| [EnrollmentConfiguration.enrollmentIssuer](../../dezhban-server/src/main/java/com/khesam/server/config/EnrollmentConfiguration.java) | The first matching chain restricts one internal POST to a dedicated service credential on HTTPS. No browser SecurityContext, CSRF cookie or saved request is used here. |
| [EnrollmentController.issue](../../dezhban-server/src/main/java/com/khesam/server/web/EnrollmentController.java) | The backend supplies one attempt locator. No client-supplied identity or endpoint enters the trusted record. The no-store response contains a one-use ticket and a separate app code. |
| [MofateshClient.retrieve](../../dezhban-server/src/main/java/com/khesam/server/integration/MofateshClient.java) | A fixed HTTPS endpoint receives a second, independent credential. Inspect the decision before and after password setup. The lookup disallows redirects and limits response bytes, time and JSON ambiguity. |
| [EnrollmentPolicy.validate](../../dezhban-authentication/src/main/java/com/khesam/authentication/domain/EnrollmentPolicy.java) | Check purpose, exact attempt, trusted clock, both verification instants and the [identity constraints](../../dezhban-identity/src/main/java/com/khesam/identity/api/VerifiedMobileIdentity.java). A keyed tag covers the normalized evidence and original times. Changing a verified attribute on the second lookup cancels enrollment. |
| [BrowserEntryFilter](../../dezhban-server/src/main/java/com/khesam/server/security/browser/BrowserEntryFilter.java) and [LoginFlowStore.reserve](../../dezhban-server/src/main/java/com/khesam/server/security/browser/LoginFlowStore.java) | HTTPS, source admission and form limits apply before the controller. Spring checks CSRF. A short reservation excludes a concurrent password login or enrollment within the same browser. Oracle arbitrates different browsers. |
| [EnrollmentService.claim](../../dezhban-authentication/src/main/java/com/khesam/authentication/application/EnrollmentService.java) | A locking read rechecks the digest after waiting. A wrong code commits its counter and event before returning rejection. A winning claim erases ticket and code data. Only the server session receives the new random binding nonce. |
| [EnrollmentController.claim](../../dezhban-server/src/main/java/com/khesam/server/web/EnrollmentController.java) | Rotate the session identifier, clear the old CSRF token and discard login forms. The next GET gets a fresh CSRF token. Spring still sees an anonymous visitor. |
| [EnrollmentService.complete](../../dezhban-authentication/src/main/java/com/khesam/authentication/application/EnrollmentService.java) | Validate the binding before remote retrieval and Argon2id. Recheck under lock. Provision a disabled identity, bind its password and guard, activate, append success and flush before the final clock check. |
| [BrowserSecurityConfiguration](../../dezhban-server/src/main/java/com/khesam/server/config/BrowserSecurityConfiguration.java) | Enrollment invalidates the restricted session and sends 303 to /login. Only a later successful password submission goes through the authentication filter, saves a context and writes login history. |

**Why two rotations?** A grant permits one sensitive action in an anonymous session. There is no successful Authentication here to trigger Spring's login strategy. The controller explicitly calls [changeSessionId](https://github.com/apache/tomcat/blob/11.0.27/java/jakarta/servlet/http/HttpServletRequest.java) and clears the [session CSRF repository](https://github.com/spring-projects/spring-security/blob/7.2.0/web/src/main/java/org/springframework/security/web/csrf/HttpSessionCsrfTokenRepository.java). After registration, the normal login flow independently applies Spring's [session fixation protection](https://github.com/spring-projects/spring-security/blob/7.2.0/docs/modules/ROOT/pages/servlet/authentication/session-management.adoc). The code shown in the app protects against disclosure of the link alone. Anyone who obtains both secrets before claim can race the intended user. Keep both out of logs, telemetry, notifications and shared screenshots.

## 3. Adapter contract for the Mofatesh team

These are **reference wire choices** to confirm against the real service. The [Mofatesh interface](../../dezhban-authentication/src/main/java/com/khesam/authentication/api/Mofatesh.java) isolates changes to the outbound adapter. The mobile device never calls the internal issuance endpoint with service credentials.

| Direction | Request | Response |
|---|---|---|
| Trusted registration backend → Dezhban | POST /internal/mobile-enrollments with Authorization Bearer, exact Content-Type text/plain and an ASCII correlation ID as the entire body. Require Content-Length 1–128 and no query. Accepted characters are letters, digits, dot, underscore, colon and hyphen. | 201 JSON containing ticket, code and ticketExpiresAt. Return these once to the already verified app session. Duplicate attempts cannot recover secrets. |
| Dezhban → Mofatesh | POST the fixed lookup URI, Authorization Bearer, application/json body with only correlationId. Connect timeout 3 seconds, request timeout 5 seconds, maximum response 16 KiB. | 200 application/json with the fields below. A missing or withdrawn result (404 or 410), malformed document or rejected verification is terminal. Transport failures and other non-200 responses fail closed as unavailable. |
| Native app → system browser | Open the configured Dezhban HTTPS origin followed by /enroll# and the ticket. Show the code separately in the app. Never include the code, username or locator in that URL. | The browser confirms through a CSRF-protected POST and follows a fixed local destination. No app-provided redirect is honored. |

The expected lookup document is a flat JSON object. All fields are required strings. See the [parser tests](../../dezhban-server/src/test/java/com/khesam/server/integration/MofateshClientTest.java) for a synthetic example.

| Field group | Required values |
|---|---|
| correlationId, purpose, status | Exact locator, MOBILE_REGISTRATION and VERIFIED |
| startedAt, expiresAt | Original registration start and authoritative expiry in ISO-8601 instants. Must remain stable across reads. |
| identityVerifiedAt, mobileVerifiedAt | ISO-8601 instants within the original attempt and no later than the current clock |
| nationalId, firstName, lastName, birthDate, mobile | Ten ASCII digits, nonblank names, ISO local date and verified international mobile including the leading plus |

Require an authoritative final decision valid through the effective deadline. If the real verifier can revoke a decision concurrently, agree on reservation semantics before release. A second lookup cannot make a remote decision and a local commit atomic.

## 4. Configure a real sandbox

Run the standard migration first. Keep the web and migration processes separate. Set the runtime profile to `enrollment` only after agreeing on the transport contract. Without that profile the browser filter rejects enrollment and the machine endpoint falls through to the deny-all chain. The existing login remains available over HTTPS.

Supply the [Phase 06 HTTPS settings](06-walkthrough.md#1-reproduce-the-flow), runtime credentials, emergency audit directory and the following properties through protected external configuration. The names below are Spring property names. Never place service credentials on the command line or in the mobile application.

| Property under dezhban.enrollment | How to provision it |
|---|---|
| endpoint | Fixed HTTPS lookup URI without userinfo, query or fragment. Restrict outbound access to this service. |
| issue-token | Dedicated random bearer secret for the trusted registration backend to request handoffs. Limit the internal path at ingress to that backend. |
| lookup-token | Independent bearer secret accepted only by Mofatesh for the lookup operation. Each token accepts 43–256 URL-safe letters, digits, underscores or hyphens. Generate at least 32 random bytes per secret and encode as unpadded base64url. |
| ca-file | Optional PEM or DER CA certificate for a private authority. When set, the lookup client trusts this certificate only. Otherwise the default JDK trust store applies. Hostname checks stay enabled. |
| keys-file | Private Java properties file mapping key IDs to standard Base64-encoded random 32-byte HMAC keys. Keep key material outside Oracle, separate from bearer tokens and accessible only to the service. |
| key-id | Active entry in that file. New attempts use this version. Retain old versions for the full lifetime of existing grants. The code and evidence tags use separate input domains. |
| blocklist | Local UTF-8 file of SHA-256 digests of compromised passwords, one 64-digit hex string per line. Hash exact UTF-8 input without trimming. This list is for membership checks only. Stored password verifiers use Argon2id. Supply a maintained, sized list and budget heap for the in-memory set. |

Settings are loaded at startup. A restart loses active browser bindings. An unclaimed ticket remains subject to its original deadline and key version. Never reactivate a claimed link after a restart. Keep clocks synchronized and use UTC. Configure source admission and trusted TLS topology as described in the [browser deployment guide](06-walkthrough.md#4-tune-the-deployment).

## 5. Oracle, failures and operations

[Master XML](../../dezhban-server/src/main/resources/db/changelog/db.changelog-master.xml) includes [006a after 006](../../dezhban-authentication/src/main/resources/db/changelog/authentication/006a-enrollment/changelog.xml). Apply the scripts only through Liquibase.

| Sequence | Files and purpose |
|---|---|
| 01–02 | [Grant state](../../dezhban-authentication/src/main/resources/db/changelog/authentication/006a-enrollment/sql/01-enrollment.sql) then [event history](../../dezhban-authentication/src/main/resources/db/changelog/authentication/006a-enrollment/sql/02-event.sql). No second copy of profile fields. Treat the stored external locator as restricted. |
| 03–04 | [Constraints](../../dezhban-authentication/src/main/resources/db/changelog/authentication/006a-enrollment/sql/03-constraints.sql) enforce the state, time, uniqueness and FK rules. [Indexes](../../dezhban-authentication/src/main/resources/db/changelog/authentication/006a-enrollment/sql/04-indexes.sql) support cleanup and auditing. |
| 05 | [Runtime grants](../../dezhban-authentication/src/main/resources/db/changelog/authentication/006a-enrollment/sql/05-runtime.sql) limit updates to mutable columns. History is INSERT only. No rights are added to the importer. |
| Rollback | Stop writers. The [guard](../../dezhban-authentication/src/main/resources/db/changelog/authentication/006a-enrollment/rollback/06-guard.sql) refuses rollback if any handoff remains. Preserve active records and retained history. Prefer reverting the application with the additive schema intact. On empty tables the [rollback scripts](../../dezhban-authentication/src/main/resources/db/changelog/authentication/006a-enrollment/rollback) reverse grants, indexes, constraints and tables. |

- A ticket expires at the earlier of five minutes after issuance and the journey deadline. A bound grant ends at the earlier of the source deadline and start plus 30 minutes. Browser inactivity can end it sooner. Each admission checks time independently of the 30-second cleanup task, which handles up to 100 rows per batch. Size and monitor cleanup lag. Expiry removes redeemable state and leaves history for the retention process.
- Five failed eight-digit guesses cancel the grant across browsers. Each failure produces a rejection event. The fifth also records cancellation. Invalid form shapes, denied service calls and unknown tickets cannot consume an account password budget. Monitor aggregate ingress rejections separately.
- A changed result or existing identity ends enrollment. A transient lookup failure returns a generic 503. Reopen the password page in the same bound session before the deadline to retry. No response echoes a submitted password. Failure to deliver an issued ticket or loss of the claimed browser requires a fresh verified attempt.
- The [store](../../dezhban-authentication/src/main/java/com/khesam/authentication/data/repository/EnrollmentStore.java) uses a pessimistic write lock by immutable ID and rechecks the digest. A new identity, profile, contact, password registration, verifier, guard and terminal event share one Oracle commit. A late flush rolls back all writes. The two-second margin before commit is a conservative reference choice. Measure real latency. An application clock cannot guarantee the time of a remote commit.
- After an uncertain completion, a fresh read can confirm COMPLETED. The server never retries account creation automatically. Reconcile through an authorized reader using the [event query](../../dezhban-server/src/test/resources/oracle/enrollment/history.sql). Protect correlation IDs. Keep credential material out of diagnostics. The broader account query is for synthetic Oracle tests only.

## 6. Review the tests

- [Policy tests](../../dezhban-authentication/src/test/java/com/khesam/authentication/domain/EnrollmentPolicyTest.java) check exact time boundaries, key rotation, password policy and the difference between ticket and binding expiry.
- [Security baseline](../../dezhban-server/src/test/java/com/khesam/SecurityBaselineTest.java) verifies that a default deployment refuses the new paths without allocating browser state.
- [OracleEnrollmentIT](../../dezhban-server/src/test/java/com/khesam/server/security/browser/OracleEnrollmentIT.java) exercises actual TLS, service authorization, CSRF, separate cookie jars, retries, evidence changes, guess limits, concurrent claims, two verified attempts for one person, transaction rollback, expiry and database privileges. This test uses an adjustable clock and expires synthetic data. Use an isolated test database.
- Repeat the journey against the actual Mofatesh sandbox and the deployed Oracle 19c patch level before release. Verify service authorization, immutable decision semantics, original timing authority, native browser launch and operational telemetry. The simulator cannot establish these external properties.

### Reference verification

The Phase 06A rehearsal used JDK 25.0.5, Maven 3.9.16, Boot 4.2.0, Security 7.2.0 and disposable Oracle Free 23.26.4. The full build with the `oracle-it` and `oracle-import-it` profiles passed 129 tests with no skips. The rollback guard raised ORA-20062 on populated history. The packaged server included the browser templates and excluded the test simulator.

A separate Chromium run at 390 × 844 loaded the synthetic app screen as test content and pinned the temporary certificate's public key. It exercised the fragment-removal script, confirmation POST (204), first-password submission (303), login (303), protected account (200) and sign-out (303). The local browser policy blocked direct file navigation, so the automation supplied the fixture HTML to the initial tab. All subsequent requests went through the running HTTPS server. This exercise used a simulated app and verifier. A physical phone, the live Mofatesh service and Oracle 19c remain unverified.
