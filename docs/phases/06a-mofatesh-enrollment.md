# Phase 06A · Verified mobile enrollment through Mofatesh

**Database and browser flow proposal for approval** · [Identity rules](02-identity.md) · [Password enrollment](05-passwords.md) · [Existing browser walkthrough](06-walkthrough.md)

## 1. What the tester sees

The [existing login form](../../dezhban-server/src/main/resources/browser/login.html) is functional for an active mobile account. [LoginController](../../dezhban-server/src/main/java/com/khesam/server/web/LoginController.java) renders the pages. The [browser chain](../../dezhban-server/src/main/java/com/khesam/server/config/BrowserSecurityConfiguration.java) handles credential submission, session rotation and sign-out. [OracleBrowserIT](../../dezhban-server/src/test/java/com/khesam/server/security/browser/OracleBrowserIT.java) currently provisions its fixture through internal APIs. That test cannot establish whether a Mofatesh handoff works.

| Browser interaction | Already in Phase 06 | Proposed for Phase 06A |
|---|---|---|
| Start in the mobile app | No enrollment path | Complete identification with Mofatesh. Open a Dezhban link in the system browser. |
| Confirm the handoff | No | Minimal confirmation form. Enter a short code displayed separately in the verified app session. |
| Set the first password | No | Restricted server-rendered password and confirmation form, with policy feedback and an expired or invalid handoff page. |
| Test the credential | HTTPS GET and POST /login | Clear the enrollment session and redirect to the existing sign-in page. The tester enters their username and newly chosen password. |
| Verify the result | Protected /account and POST /logout | Reuse both unchanged. Check that revisiting /account after logout requires login. |

Use the same minimal HTML styling and the real password provider. A separate public registration form, an automatic login after registration or a test-only authentication bypass would weaken this exercise. No OAuth code or JWT is issued in this phase.

## 2. Trust and continuity

**Known facts.** A Mofatesh correlation ID identifies one attempt. A later attempt by the same person has a different ID. Mofatesh can return identity data by that identifier. The entire journey has 30 minutes from its original start. The service that owns that clock is still to be confirmed.

**Proposed service contract, pending confirmation.** After success, Mofatesh or its trusted registration backend requests a handoff from Dezhban over server-authenticated HTTPS with a dedicated, scoped service credential. Dezhban retrieves the result directly over authenticated HTTPS from the configured Mofatesh endpoint. Each direction has its own credential and audience. No mTLS is required. Service credentials stay off the device. Never accept a browser-supplied result URL, identity fields or verification flag.

Require a final successful mobile-registration decision, matching correlation, original start and authoritative expiry, identity and mobile verification times, and all five mandatory fields. Validate national ID as ten ASCII digits preserving leading zeros, first name, last name, birth date and a canonical verified mobile. Use the existing [trusted identity contract](../../dezhban-identity/src/main/java/com/khesam/identity/api/VerifiedMobileIdentity.java). Fetch again before finalizing and require the same immutable verified evidence. Fail closed if the source cannot supply trustworthy timing, status or binding. A successful lookup alone proves too little.

| Step | Boundary and decision |
|---|---|
| Issue | Only after trusted verification, issue a random 256-bit opaque ticket and an independent 8-digit confirmation code. Return them once over the back channel to the verified app session. Keep the code in the app and out of the link. |
| Open | The app launches a fixed HTTPS enrollment page with the ticket in a URL fragment. A small same-origin script removes the fragment from history immediately and submits the ticket in the confirmation POST with the code and CSRF token. Keep the ticket only in page memory until submission. Use no external resources, analytics, persistent browser storage or referrer. GET alone never consumes proof. |
| Claim | Verify both values, remaining lifetime and attempt budget atomically. Rotate the anonymous session ID and CSRF token. Bind a random server-side nonce to this one enrollment. Reject a signed-in browser or another outstanding claim. Keep the browser anonymous and unable to access /account. |
| Complete | Accept only the password and confirmation in the bound flow with CSRF protection. Validate strength and a local compromised-password blocklist. Retrieve current evidence and apply the final Oracle checks. Clear the restricted session on success. Redirect to /login. |

**Why the code?** A leaked link alone should never let the first browser choose the password. The code checks continuity with the verified app session. It provides no independent authentication factor. It does not protect a compromised app or prevent real-time phishing. Limit to five wrong codes per ticket across all browsers and apply source admission limits before lookup. Invalid guesses must never lock a user's password. Never send the code in the URL or return both values to a browser endpoint.

**Time calculation.** Use the earlier of the trusted expiry and original start plus 30 minutes. Also limit the ticket to five minutes from issuance, capped at that original deadline. A claim before ticket expiry can continue only until the original deadline and while its bound session survives. Never extend the deadline on refresh, retry, reissue or session rotation. At 10:28 in a journey begun at 10:00, at most two minutes remain. Reject at 10:30 exactly. Recheck after network calls, hashing and lock waits, and immediately before commit. Allow a conservative margin for clock uncertainty and commit latency. A local time check cannot guarantee when a remote commit acknowledgement will arrive.

## 3. Proposed Oracle 19c model

Use the single DEZHBAN schema. Add two tables owned by authentication. One row holds the mutable handoff, the other records append-only enrollment events. Existing account and credential tables remain unchanged. The application stores no second copy of profile fields or password material in either new table.

```text
MOBILE_ENROLLMENT  1 ───── 0..*  ENROLLMENT_EVENT
        │
        └── optional USER_ID ──→ END_USER ──→ USER_PROFILE, USER_CONTACT
                                     └──────→ AUTHENTICATOR ──→ PASSWORD_CREDENTIAL
```

### MOBILE_ENROLLMENT

| Column in DDL order | Oracle type | Meaning and constraints |
|---|---|---|
| ID | VARCHAR2(36 CHAR) | Primary key, server-generated UUID. Internal correlation for events. |
| CREATED_AT | TIMESTAMP(6) WITH TIME ZONE | First issuance. |
| MODIFIED_AT | TIMESTAMP(6) WITH TIME ZONE | Nullable until the first change. |
| VERSION | NUMBER(10,0) | Nonnegative optimistic version, initially zero. |
| MOFATESH_CORRELATION_ID | VARCHAR2(128 CHAR) | Unique, case-sensitive opaque attempt locator for authenticated retrieval. Confirm upstream maximum. Treat as restricted and never log it. |
| STARTED_AT, EXPIRES_AT | TIMESTAMP(6) WITH TIME ZONE each | Original trusted start and effective absolute deadline. |
| STATUS | VARCHAR2(16 CHAR) | ISSUED, CLAIMED, COMPLETED, CANCELLED or EXPIRED. |
| TICKET_DIGEST | RAW(32) | Unique digest of the random ticket. Clear on claim or termination. |
| TICKET_EXPIRES_AT | TIMESTAMP(6) WITH TIME ZONE | No later than EXPIRES_AT. |
| CODE_TAG | RAW(32) | Keyed tag of enrollment ID and short code. Clear with the ticket. An ordinary digest of an eight-digit code permits offline guessing. |
| FAILED_CODES | NUMBER(1,0) | Zero through five, initially zero. Never reset by resending. |
| EVIDENCE_TAG | RAW(32) | Keyed tag of canonical verified claims, purpose, correlation and original timing. Compare to the final retrieval. |
| KEY_ID | VARCHAR2(64 CHAR) | Version of external secret material for domain-separated tags. Retain active keys through the maximum grant lifetime. |
| BINDING_DIGEST | RAW(32) | Digest of a separate random nonce kept in the restricted session. Never store the session ID. |
| CLAIMED_AT, COMPLETED_AT | TIMESTAMP(6) WITH TIME ZONE each | Lifecycle times, initially null. |
| USER_ID | NUMBER(19,0) | Nullable FK to END_USER.ID, populated only on successful creation. Unique for this first-registration use case. |

All fields are required unless state-dependent or marked nullable. Use UTC instants at microsecond precision. Enforce chronological checks, allowed states, counter bounds and exact tag lengths. ISSUED alone has a ticket and code tag. CLAIMED alone has a binding digest. Both CLAIMED and COMPLETED require a claim time. Only COMPLETED has both a user and completion time. Cancellation and expiry clear all redeemable state and may preserve the claim time. A fifth failed code cancels the ticket. A wrong code never consumes the link before that threshold. Late cleanup never grants extra validity.

Use a unique index for each unique key and an index on (STATUS, EXPIRES_AT) for cleanup. The unique user index covers the FK. Avoid an index on the short code. No new sequence, partition or base entity is necessary at current volumes. Store common properties last in Hibernate mappings.

### ENROLLMENT_EVENT

| Column in DDL order | Oracle type | Meaning and constraints |
|---|---|---|
| ID | VARCHAR2(36 CHAR) | Primary key, new UUID for every event. |
| CREATED_AT | TIMESTAMP(6) WITH TIME ZONE | UTC decision time. |
| ENROLLMENT_ID | VARCHAR2(36 CHAR) | Required FK to MOBILE_ENROLLMENT.ID, no cascade. |
| EVENT_TYPE | VARCHAR2(24 CHAR) | ISSUE, REJECT, CLAIM, COMPLETE, CANCEL or EXPIRE. |
| REASON_CODE | VARCHAR2(32 CHAR) | Closed combinations such as CLAIM with CODE_CONFIRMED, REJECT with WRONG_CODE, CANCEL with BUDGET_EXHAUSTED or COMPLETE with ACCOUNT_CREATED. |

All columns are mandatory. Index (ENROLLMENT_ID, CREATED_AT) for investigation and CREATED_AT for retention. Keep pre-issuance refusals and unrecognized tickets in rate-limited sanitized operational telemetry. Do not create a durable row per arbitrary Internet request. Keep enrollment events separate from LOGIN_ATTEMPT and LOGIN_SESSION_RESULT. Only a later login reaches the password history and lockout logic.

### Ownership, retention and rollback

After approval, include a dedicated XML changelog after 006. Separate Oracle scripts create the parent then event table, constraints and foreign keys, additional indexes, then grants. DEZHBAN_APP needs SELECT, INSERT and limited state updates on the parent and INSERT only on events. No importer access. Restrict readers and purging separately. Keep the attempt key at least through the trusted replay window and retain evidence under the approved audit policy. Purge children first, honor holds and reject expired upstream evidence even after local retention ends. Rollback must guard populated history and active handoffs before reversing grants, indexes, constraints and tables.

## 4. Transaction and failure rules

- **Issue once.** The unique Mofatesh attempt locator serializes duplicate creation. A repeated request can return status to the authorized backend but cannot retrieve old secrets or create another grant. The initial proposal requires a fresh verified attempt if delivery is lost, the ticket expires or a claimed session disappears. This is a conservative usability trade-off. Supporting replacement within the same attempt would need explicit revocation and generation rules.
- **Claim once.** Lock the enrollment row briefly and recheck state and time after acquiring the lock. Commit a rejected code counter and its event before returning the generic error. A winning claim removes the ticket and code tag, stores the binding digest and appends the event. If browser state cannot be installed after commit, deny continuation. Restart cannot reactivate a consumed link.
- **Finish atomically.** Verify the browser binding before expensive work. Perform remote retrieval, evidence checks, password checks and Argon2id hashing outside the write transaction. Inside one local transaction, lock and recheck the grant and deadline, [provision a disabled mobile account](../../dezhban-identity/src/main/java/com/khesam/identity/application/AccountService.java), bind its first password and guard, activate the account and record COMPLETED with the success event. Roll back all writes together on failure. Keep the profile, contact and username constraints as final arbiters across different attempts for the same person.
- **A necessary integration detail.** [PasswordService.enroll](../../dezhban-authentication/src/main/java/com/khesam/authentication/application/PasswordService.java) hashes before starting its own transaction. Calling it inside an outer transaction would still hold database resources while hashing. Keep preparation and binding internal to authentication, with a narrow enrollment coordinator. Never expose a browser API that accepts a verifier. Use [Accounts](../../dezhban-identity/src/main/java/com/khesam/identity/api/Accounts.java) for identity writes.
- **Failure is separate from recovery.** Existing mobile accounts, including disabled ones, cannot be overwritten, reactivated or assigned a replacement password here. A Sokan account remains separate. Return generic browser errors and record bounded reasons. On an uncertain commit, reconcile the attempt through a fresh authorized read. Never grant a session or replay account creation on a guess. A transient lookup outage may be retried only by the bound browser within the deadline.
- **No distributed transaction.** Oracle protects Dezhban's one-time consumption. The external authority must supply a final decision valid through the agreed deadline or define a reservation contract. A final remote read alone cannot serialize an upstream revocation racing with Oracle commit. This requirement needs agreement before connecting to the live service.

## 5. End-to-end acceptance criteria

| Test | Required observation |
|---|---|
| Real Mofatesh sandbox and native app | Start verification with a fresh synthetic identity, receive the link and app code through the real integration, set a password, sign in through /login, reach /account and sign out. No manual Oracle setup of that user. |
| Repeatable local test | A test-only Mofatesh fixture and simulated native client exercise the same service contract, HTTPS pages, session rules, Oracle writes and password provider. Keep the simulator out of the deployed server. This proves Dezhban's behavior, while interoperability needs the real sandbox run. |
| Boundary abuse | Reject correlation alone, absent service authentication, unverified status, missing mandatory claims, changed verified data, link previews, missing CSRF, a copied link without the app code, another browser after claim and tampered destinations. |
| Deadline and concurrency | Test the exact cutoff, slow verification, simultaneous claims, duplicate submissions, restart and two different attempts for the same national ID. At most one new mobile account and first password may commit. |
| Isolation and rollback | Inject a credential or event write failure. No partially activated account survives. Enrollment alone never authorizes /account. Only the subsequent login produces a login attempt and session result. |

**Review requested.** Approve the two-table model, separate app confirmation code, first-registration-only scope and return to normal login. The proposed service contract still needs the actual Mofatesh endpoint specification, service authentication arrangement, authoritative journey timestamps and a sandbox for the real integration test. These integration details remain unverified. No Phase 06A code or schema changes have been applied.
