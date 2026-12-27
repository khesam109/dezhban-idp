# Phase 15 · OAuth authorization consent

**Oracle 19c database and architecture proposal for approval.** Documentation only. Phase 14 is the baseline. No migrations, application changes or partner activation are included in this review.

## 1. Database decision

I recommend **three related tables in DEZHBAN and one nullable reference on OAUTH_GRANT**. Use the existing grants module and transaction manager. Consent records the account owner's decision about a specific client. A grant records what Dezhban actually issued on one occasion. A login proves identity. Each has a separate lifetime.

Consider a customer who grants the mobile app access to accounts and transactions. Two logins later, two live JWTs may rely on that approval. The customer disconnects the app and then approves accounts only. Both old JWTs must stay inactive, including any old token that happened to contain only accounts.read. Checking today's scope list alone would incorrectly restore that token.

| Object | Cardinality and purpose |
|---|---|
| OAUTH_CONSENT | One row per subject and internal client registration that has a recorded decision. Serializes decisions and records the last withdrawal. |
| OAUTH_CONSENT_DECISION | Many immutable decisions per pair. Records approval, denial or withdrawal with the registration revision and authenticated browser attempt. |
| OAUTH_CONSENT_SCOPE | One row per scope presented in an approval or denial. Records what the user saw and selected. |
| OAUTH_GRANT.CONSENT_DECISION_ID | Each consent-backed browser grant points to exactly one approval. One remembered approval can support multiple grants. Existing exempt and native grants remain unlinked. |

```text
END_USER.SUBJECT ─────────┐
                          ├── OAUTH_CONSENT (subject, registration)
OAUTH_CLIENT.ID ──────────┘          │ 1
                                     │ *
LOGIN_SESSION_RESULT ──────── OAUTH_CONSENT_DECISION
                                │                 │
                                │ 0..32           │ 0..* grants per approval
                                ▼                 ▼
                     OAUTH_CONSENT_SCOPE     OAUTH_GRANT ─── OAUTH_GRANT_SCOPE
                                │                 │
                                ▼                 ├── authorization code
                          OAUTH_SCOPE             └── access token
```

**Why three tables?** A mutable list per user would lose the evidence behind old grants. Storing only decisions would require a reliable way to serialize concurrent submissions, withdrawal and reuse even when a pair has no approvals. The small parent row provides that lock and a constant-time withdrawal check. Separate scope rows allow keys, exact membership checks and historical display text. A scope is a value belonging to a decision, with no separate entity ID. Use the existing [JDBC grant persistence](../../dezhban-grants/src/main/java/com/khesam/grants/data/OracleGrantStore.java) and scalar identifiers across module boundaries. No new JPA graph, JSON, sequence, Redis cache or serialized Spring objects.

### A. OAUTH_CONSENT

All columns are mandatory except MODIFIED_AT. All time columns in this proposal use TIMESTAMP(6) WITH TIME ZONE and database UTC instants. Common fields lead every definition.

| Column | Oracle type | Meaning |
|---|---|---|
| CREATED_AT | TIMESTAMP(6) WITH TIME ZONE | First committed decision for this pair |
| MODIFIED_AT | TIMESTAMP(6) WITH TIME ZONE | Last subsequent decision, at or after creation |
| VERSION | NUMBER(19,0) | Monotonic decision number. Zero only during creation before the first decision. |
| SUBJECT | VARCHAR2(36 CHAR) | Stable account UUID, FK to END_USER.SUBJECT |
| CLIENT_REGISTRATION_ID | VARCHAR2(36 CHAR) | Internal UUID, FK to OAUTH_CLIENT.ID |
| WITHDRAWN_THROUGH | NUMBER(19,0) | Initially zero. At withdrawal set to that decision's version. Never decrease. |

Use the composite primary key (SUBJECT, CLIENT_REGISTRATION_ID). It supports per-user listing and exact locking. Index CLIENT_REGISTRATION_ID separately for its FK. Require 0 ≤ WITHDRAWN_THROUGH ≤ VERSION ≤ Long.MAX_VALUE. Enforce monotonic changes through conditional writes and restricted privileges. A check constraint alone cannot compare the old and new row.

### B. OAUTH_CONSENT_DECISION

All columns mandatory except REMEMBER_UNTIL. Use canonical lowercase UUIDs. The decision version orders changes within one pair independently of clock precision.

| Column | Oracle type | Meaning |
|---|---|---|
| ID | VARCHAR2(36 CHAR) | Primary key, server-generated decision UUID, distinct from the browser nonce |
| CREATED_AT | TIMESTAMP(6) WITH TIME ZONE | Decision time, sampled after the lock |
| SUBJECT | VARCHAR2(36 CHAR) | Same account as the parent |
| CLIENT_REGISTRATION_ID | VARCHAR2(36 CHAR) | Same registration as the parent |
| DECISION_VERSION | NUMBER(19,0) | Parent VERSION after this transition, positive Java long |
| CLIENT_VERSION | NUMBER(19,0) | Registration revision shown to the user, nonnegative Java long |
| LOGIN_ATTEMPT_ID | VARCHAR2(36 CHAR) | FK to LOGIN_SESSION_RESULT.ATTEMPT_ID for the acting authenticated session |
| OUTCOME | VARCHAR2(12 CHAR) | APPROVED, DENIED or WITHDRAWN |
| REMEMBER_UNTIL | TIMESTAMP(6) WITH TIME ZONE | Optional upper bound for silently reusing this approval, strictly after creation and at most 30 days later |
| CLIENT_NAME | VARCHAR2(200 CHAR) | Snapshot of the displayed client name |
| RESOURCE_AUDIENCE | VARCHAR2(255 CHAR) | Exact displayed API audience |
| NOTICE_VERSION | VARCHAR2(64 CHAR) | Immutable version of the reviewed consent or withdrawal text. Retain the matching template in the release archive. |

Use a composite FK to the parent and a unique key on (SUBJECT, CLIENT_REGISTRATION_ID, DECISION_VERSION). This supports history and latest-decision queries. Index LOGIN_ATTEMPT_ID. Add a unique key on (ID, SUBJECT, CLIENT_REGISTRATION_ID, CLIENT_VERSION) to support the grant FK below. The extra index buys a database guarantee against linking a grant to another user, client or revision. Never reference the mutable current client version as a foreign key.

Require nonblank display fields, a whitespace-free audience and a bounded notice identifier. Only APPROVED may have REMEMBER_UNTIL. A withdrawal needs no live client secret, callback or current scope assignments. The owner must be able to disconnect an unavailable registration. Resolve its identity from the stored relationship and the existing [client identity lookup](../../dezhban-clients/src/main/java/com/khesam/clients/api/ClientRegistry.java).

### C. OAUTH_CONSENT_SCOPE

All columns mandatory. The primary key is (DECISION_ID, SCOPE_CODE).

| Column | Oracle type | Meaning |
|---|---|---|
| DECISION_ID | VARCHAR2(36 CHAR) | FK to OAUTH_CONSENT_DECISION.ID |
| SCOPE_CODE | VARCHAR2(128 CHAR) | Case-sensitive code from the catalog |
| ACCESS_MODE | VARCHAR2(12 CHAR) | Fixed to DELEGATED |
| SCOPE_VERSION | NUMBER(19,0) | Nonnegative catalog revision shown on the page |
| DESCRIPTION | VARCHAR2(500 CHAR) | Nonblank snapshot of the reviewed user-facing explanation |
| SELECTED | NUMBER(1,0) | 0 or 1 |

Use the existing [composite catalog key](../../dezhban-access/src/main/resources/db/changelog/access/010-scope-mode/sql/03-scope-keys.sql) for (SCOPE_CODE, ACCESS_MODE), with a matching leading index. Avoid an FK to OAUTH_CLIENT_SCOPE because client publication replaces those rows. Never cascade-delete history. An approval has 1–32 requested rows and at least one selection. A denial records the requested set with zero selected. A withdrawal applies to the whole consent relationship and has no scope rows. Validate these cross-row rules in the writing transaction and fail closed on inconsistencies.

The [scope description](../../dezhban-access/src/main/resources/db/changelog/access/009-access/sql/05-oauth-scope.sql) is nullable today. Leave unrelated scopes unchanged. Require reviewed, nonblank descriptions for clients needing consent. Escape all display values as text. Require a catalog version increment whenever meaning, description or permission requirements change. A changed scope requires a new decision before use under the new meaning. Use a new code for a materially different capability.

### D. OAUTH_GRANT extension

Add nullable CONSENT_DECISION_ID VARCHAR2(36 CHAR) without a default. Add the composite FK (CONSENT_DECISION_ID, SUBJECT, CLIENT_REGISTRATION_ID, CLIENT_VERSION) to the decision key above, plus an index with those leading columns. Check that DEVICE_BOUND grants cannot have a consent reference. Existing rows need no backfill. Keep [grant scopes](../../dezhban-grants/src/main/resources/db/changelog/grants/012-authorization-code/sql/02-keys.sql) as the exact issued subset.

A null link is valid only for a matching registration revision with an explicit exemption. Verify this at issuance, code exchange and online introspection. A missing required link, a link to a denial, a mismatched audience or any unapproved scope must fail closed. Oracle foreign keys cannot enforce these conditional cross-table rules by themselves.

## 2. Recommended user experience and policy

I recommend starting with a separate consent-required **browser** registration in the banking lab. This exercises the real code path without changing existing mobile login or enabling external banks.

| Client | Phase 15 behavior |
|---|---|
| First-party mobile | Keep explicit exemptions working. With REQUIRE_AUTHORIZATION_CONSENT = 1, prompt after mobile password or approved WebAuthn login, including a reused browser session without valid remembered consent. |
| Sokan | A consent-required registration prompts the separate Sokan account after its hardware-token authentication. Keep confidential Basic authentication and PKCE at exchange. |
| Application provider | Machine authorization has no human decision. Keep consent null. No machine issuance changes in this phase. |
| Third-party mobile | Keep disabled. The database already requires consent. Partner onboarding, contractual terms and callback ownership are still separate launch decisions. |

**Device enrollment and returning device login.** Reject publication of a consent-required registration with the native extension enabled. Reject native enrollment and sign-in on such a registration even if misconfigured directly in Oracle. A device signature cannot answer a browser consent prompt. Continue the existing explicitly exempt first-party device journey unchanged. A future requirement to combine them needs a separate design.

### Decisions on the page

1. After authentication, check the exact requested scopes against the registered client and the [user's current permissions](../../dezhban-access/src/main/resources/access/effective-access.sql). Reject an ineligible request before showing the page. A customer cannot consent around a permission restriction.
2. Show the client name, public ID, API audience, callback host, account context, notice and explanation of each requested scope. Use unchecked selections, explicit Allow and Deny controls and a separate unchecked remember option only when eligible.
3. Allow a nonempty subset. Reject duplicate or injected scopes and an empty Allow. Deny creates no grant or code. Return access_denied and the original state only to a still-valid registered callback. Reject malformed, stale or untrusted requests locally. Closing the page is abandonment, never approval.
4. Approval authorizes one issuance by default. Offer **optional reuse for up to 30 days** only for explicitly reviewed read-only scopes on first-party mobile registrations. Default the allowlist to empty. For the lab allow accounts.read and transactions.read. No reuse for Sokan, transfers.write, mixed write requests or a scope inferred to be safe from its spelling.
5. For reuse, the latest decision must be an unwithdrawn approval with an unexpired remember window. Require the exact account, registration revision, audience, notice, applicable scope versions and current eligibility. The requested set must fit within that one approval. Never combine approvals. If it does not fit, show the complete new request. Always issue only the currently requested and approved subset.
6. Denying a new request prevents silent reuse of earlier approvals under this latest-decision policy. It leaves issued grants intact. Explain this on screen and provide a separate **Disconnect this client** action. Expiry of the remember window ends silent reuse. The access token still has its own maximum five-minute lifetime. No refresh token is introduced.

**Example.** A customer approves only accounts.read from a request for accounts.read and transactions.read. Store both requested rows, one selected. Only accounts.read enters the code, token response, JWT and introspection response. The [Phase 14 API](14-walkthrough.md) should return 200 for accounts and 403 for transactions. A later request including transactions.read needs another explicit decision. Consent to transfers.write would still grant no authority to execute a specific financial transaction.

## 3. Withdrawal, concurrency and retention

Provide an authenticated browser page listing the user's client relationships and explicitly distinguish remembered scopes from outstanding grants. A CSRF-protected POST disconnects one registration for the current subject. The target comes from a session-bound selection. Never accept a supplied subject, user ID or arbitrary callback. A disconnect covers all consent-backed grants for that pair. It does not remove a device, revoke an explicitly exempt grant or disable the user. Never label an exempt registration as disconnected by this action. Keep logout and single-grant [operator withdrawal](13-walkthrough.md#3-withdraw-a-grant) separate.

| Event | Pair version | Withdrawn through | Result |
|---|---:|---:|---|
| Customer approves and remembers read access | 1 | 0 | Grant A links to decision 1 |
| A later request reuses decision 1 | 1 | 0 | Grant B also links to decision 1 |
| Customer disconnects | 2 | 2 | Codes and online tokens from A and B become unusable |
| Customer approves again | 3 | 2 | Only the new approval can support fresh grants. A and B remain unusable. |

Require an approval's DECISION_VERSION to exceed WITHDRAWN_THROUGH. Withdrawal inserts a new decision and advances the parent atomically. No bulk updates to token rows, new token revocation reason or rewrite of previous terminal causes. The [Phase 13 introspection policy](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/TokenActivity.java) must consult the relationship on every check, including the final read after slow trust checks. An offline verifier can still accept a valid signature until expiry. An API request already in flight cannot be recalled.

- **Prompt.** Keep one bounded, one-use continuation in the existing browser session. Bind it to the original validated request, login attempt, subject, state, PKCE challenge, callback, requested scopes, client and scope revisions, notice, pair version and original deadline. Generate an independent random form reference. No new pending-request table. Session expiry, restart or logout discards the prompt. Never use OAuth state as the CSRF token.
- **Decision.** Spend the continuation before external work. Recheck live eligibility and trust outside database locks. In a short transaction lock the pair with a bounded wait, compare the displayed version and re-read local policy and database time. For a first decision use a unique insert. A concurrent winner makes the stale request restart. A second disconnect with no new approval is a no-op. A stale disconnect form must never withdraw a newer approval. Do not retry a stale approval as a new decision. Persist the approval, scope rows, grant, grant scopes and code digest atomically. Return the redirect only after commit. Commit a denial separately with no grant.
- **Reuse and exchange.** Check the pair under lock again before reusing an approval. A one-time approval can create only the grant in its original transaction. Later issuance requires a current remembered approval or a fresh decision. At exchange, retain the existing [code lock](../../dezhban-grants/src/main/resources/grants/lock.sql), then lock the referenced pair and re-read eligibility before [consumption](../../dezhban-grants/src/main/resources/grants/consume.sql). Withdrawal locks only the pair and never waits on the code or token. If exchange commits first, the next online check after withdrawal is inactive. If withdrawal commits first, exchange fails. No remote call under a row lock.
- **Retention.** Keep historical decisions independent of ordinary grant expiry. Retain referenced login attempts and session-save outcomes while decisions exist. Use the existing FK protections and review retention jobs before migration. No stored bearer, code, secret, session ID, national ID, browser state or PKCE value in consent records. Begin without partitioning. Measure decision volume, scope fan-out and legal retention before adding time partitions. Define retention and restricted archival with the business before production.

## 4. Spring Security 7.2 integration

I inspected the locally resolved spring-security-oauth2-authorization-server 7.2.0 JAR and the current Dezhban source. Enabling the client setting alone cannot enable consent.

| Existing boundary | Proposed change after approval |
|---|---|
| [Registration.usableAt](../../dezhban-clients/src/main/java/com/khesam/clients/domain/Registration.java), [ClientPublisher](../../dezhban-clients/src/main/java/com/khesam/clients/provisioning/ClientPublisher.java) and [ClientPolicy](../../dezhban-clients/src/main/java/com/khesam/clients/api/ClientPolicy.java) | Carry the existing mandatory delegated consent flag through the policy projection. Admit approved browser configurations while preserving the machine, partner and native restrictions. The publisher reads back its own changes, so eligibility and publication must agree. |
| [AuthorizationRequestPolicy](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/AuthorizationRequestPolicy.java) | Preserve SAS validation, exact callback, S256, state, category and scope checks. Allow consent-required requests only in the explicitly enabled issuing flow. Keep the non-issuing lab closed to them. |
| [AuthorizationLabController.result](../../dezhban-server/src/main/java/com/khesam/server/web/AuthorizationLabController.java) and [LoginFlowStore](../../dezhban-server/src/main/java/com/khesam/server/security/browser/LoginFlowStore.java) | The result handler already spends the continuation. If a prompt is needed, exchange it for a distinct, bounded consent continuation. Never restore the original result. Add authenticated browser routes with CSRF, same-origin checks, no-store, no framing and no external page content. |
| [CodeIssuer](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/CodeIssuer.java) | Replace the empty per-call consent service for this path. Supply a validated, request-scoped Spring consent projection for the exact approved subset. Preserve the final staged-response checks against that subset. |
| [CodeLookup](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/CodeLookup.java), [CodeExchangeProvider](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/CodeExchangeProvider.java), [OracleTokenLifecycle](../../dezhban-grants/src/main/java/com/khesam/grants/data/OracleTokenLifecycle.java) | Restore only issued scopes. Enforce the consent link, current client revision, scope versions, selected scopes and withdrawal boundary at redemption and introspection. Never drop a denied scope from a join and then treat the remaining rows as the entire grant. Preserve code replay handling and independent client revocation. |
| [NativeFlowService](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/NativeFlowService.java) and [Phase 14 lab](14-walkthrough.md) | Preserve native rejection of prompt-required clients. The API continues using introspection with no new consent protocol or database access. |

### Why keep the prompt in the existing browser flow?

Spring's [OAuth2AuthorizationConsentService](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/OAuth2AuthorizationConsentService.java) looks up a registration ID and principal name. Dezhban's [BrowserPrincipal](../../dezhban-authentication/src/main/java/com/khesam/authentication/api/BrowserPrincipal.java) uses the subject UUID. The [authorization code request provider](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/authentication/OAuth2AuthorizationCodeRequestAuthenticationProvider.java) checks whether existing consent covers the requested scopes. When another decision is necessary it can return a consent authentication token instead of a code.

Spring also provides a [consent submission provider](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/authentication/OAuth2AuthorizationConsentAuthenticationProvider.java). Adopting that full endpoint flow would require restoring Spring's pending authorization by state across requests. Today the [authorization chain](../../dezhban-server/src/main/java/com/khesam/server/config/AuthorizationServerConfiguration.java) admits GET only and [ProtocolAuthorization](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/ProtocolAuthorization.java) stages one provider invocation. I recommend retaining Dezhban's one existing browser state machine. SAS still validates the final scoped request and generates the code.

Only after validating the original request and the decision should the adapter present a covered subset to SAS. Bind the projection to the exact internal registration and principal name. Reject unexpected saves, removals or a provider response asking for further consent. Never globally suppress Spring's consent predicate, change a required flag to false, or infer approval from a browser session. Keep the full original scope request in the decision evidence. When narrowing, return the actual scope in the token response as required by [RFC 6749 section 3.3](https://www.rfc-editor.org/rfc/rfc6749#section-3.3). Preserve [authorization errors and state](https://www.rfc-editor.org/rfc/rfc6749#section-4.1.2.1).

### Proposed classes and boundaries

| Package | Proposed responsibility |
|---|---|
| com.khesam.grants.api | ConsentStore exposes decision snapshots, history, atomic decision plus grant persistence, and withdrawal. Extend GrantStore and TokenLifecycle with the consent binding where needed. |
| com.khesam.grants.data | OracleConsentStore owns JDBC mapping, pair locks, conditional writes and immutable scope rows. Keep transaction boundaries explicit and share the existing grant writer. |
| com.khesam.server.security.authorization | ConsentPolicy evaluates exact coverage and reuse. ConsentService coordinates current account, client, scope metadata, eligibility and decision persistence. ConsentProjection adapts one verified result to the SAS service contract. |
| com.khesam.server.security.browser | Extend LoginFlowStore and BrowserEntryFilter for the bounded prompt and management form references. Retain the current session lifecycle. |
| com.khesam.server.web | ConsentController presents escaped test pages, accepts the decision and handles owner withdrawal. It delegates policy and persistence. |
| com.khesam.clients.api and com.khesam.clients.data | Extend the existing public policy and registration snapshot with the required flag, client display name and reviewed scope metadata. Keep credentials inside the clients module. |

No new Maven module. Server orchestration uses feature APIs. The grants module has no dependency on controllers, Spring Authorization Server or the client registry implementation.

## 5. Migration and release review

1. After approval, supply separate Oracle SQL and XML changelogs in the grants module following 013-lifecycle. Create the three tables, parent keys, decision and scope constraints, the optional grant link, indexes, narrow evidence view and privileges in dependency order. Keep Liquibase authoritative.
2. Runtime rights are SELECT and INSERT on the new tables, plus column-limited UPDATE of MODIFIED_AT, VERSION and WITHDRAWN_THROUGH on the parent. No deletes or edits to historical rows. Use a read-only projection of saved successful browser attempts keyed by attempt and subject for decisions including denials. Keep [session-result privileges](../../dezhban-authentication/src/main/resources/db/changelog/authentication/006-browser/sql/04-runtime.sql) narrow. No general login-history SELECT.
3. Review any existing registrations with the consent flag set before rollout. Keep new prompts and consent-required issuance disabled until explicitly enabled with authorization-code and token-lifecycle. Validate required metadata before activation. Never let disabling the prompt or downgrading an issuer bypass the online check for a linked grant. Drain old nodes before enabling issuance. Keep partner registrations blocked independently.
4. Existing codes and tokens for explicitly exempt clients keep their historical rules. Do not silently convert an existing native registration or assume prior approval. A changed registration revision invalidates old delegation under the existing policy.
5. For rollback, stop new issuance and quiesce writers. Check for any consent rows or linked grants before the first Oracle DDL. Refuse destructive rollback if evidence exists. Prefer disabling new issuance and rolling forward. For an empty installation reverse privileges, view, indexes, grant link and child-to-parent objects. Rehearse on an isolated 19c PDB. Measure index-build time and storage on the existing grant table.

## 6. Acceptance criteria

- Verify clean migration, upgrade from Phase 14, unchanged exempt flows, runtime least privilege, rollback on empty state and refusal with retained decisions.
- Exercise full approval, partial approval, denial, abandoned prompts, expired sessions, forged scope additions, replayed forms, stale tabs, CSRF, account switches, callback changes and reused browser sessions. Ensure no code reaches an unvalidated callback.
- Verify prompt-required mobile and Sokan users remain separate. Verify no consent bypass through native sign-in, machine or partner registrations.
- Check time boundaries, notice and scope revisions, permission loss, partial selection, explicit reuse opt-in and allowlist removal. New approval cannot revive an earlier withdrawal.
- Race first approvals, approval against withdrawal, exchange against withdrawal and a second disconnect. Verify stale operations fail safely, audit and code writes roll back together, and no response releases a code before commit.
- Repeat the [two-process banking journey](../../dezhban-server/src/test/java/com/khesam/server/security/browser/BankingJourney.java) with a narrowed scope and withdrawal. Prove 403 for a missing scope, 401 after disconnection and 503 for dependency failure.

**Approval requested.** Review the three-table design, optional grant reference, scope selection, default one-time approval with limited opt-in reuse, full client disconnection and separation from native and partner onboarding. The 30-day limit is a proposed product policy, independent of OAuth token lifetime.
