# Phase 15 · Who approved this grant?

A mobile customer signs in, allows account access and leaves transaction access unchecked. The banking API returns 200 for accounts and 403 for transactions. After the customer disconnects the app, the same accounts request returns 401. The JWT bytes never changed.

The [approved design](15-authorization-consent.md) adds a user decision between the Phase 11 browser flow and Phase 12 code issuance. It reuses Phase 13 online introspection. The [Phase 14 API](14-walkthrough.md) needs no additional endpoint or claim.

## 1. Run the journey

From the repository root with Java 25 and Maven 3.9.x, run the following commands. The second test is deliberately outside the default Maven test patterns because it launches the first JAR.

```sh
mvn -pl dezhban-resource-server-lab -am package
mvn -pl dezhban-server -am test -Dtest=BankingJourney -Dsurefire.failIfNoSpecifiedTests=false \
  -Dbanking.lab.jar="$PWD/dezhban-resource-server-lab/target/dezhban-resource-server-lab-0.1.0-SNAPSHOT.jar"
```

Open [BankingJourney.exerciseConsent](../../dezhban-server/src/test/java/com/khesam/server/security/browser/BankingJourney.java). The test starts two HTTPS servers with disposable keys. H2 runs the grant queries and selected DDL. Small test beans replace the Oracle client and permission queries. The [review client](../../dezhban-server/src/test/resources/native/consent.sql) is separate from the exempt mobile client. No synthetic registration or test account ships in production data.

| What to inspect | Expected observation |
|---|---|
| First browser signs in and asks for accounts and transactions | The page lists both descriptions. State, challenge and code are absent. An attempt without CSRF fails. |
| Select accounts only and opt into remembering | One decision includes both requested rows. Only accounts is selected. The grant and token response contain only accounts.read. Replaying the form returns 409. |
| Call the API | Accounts returns 200. Transactions returns 403. The token is active but lacks the required scope. |
| Sign in from a second browser and ask for accounts only | The second browser still needs authentication. The same approval supports a new grant without a new prompt. |
| Submit an injected scope, a duplicate, an empty Allow or a forged remember choice on a mixed request | Each returns 400 locally. No redirect releases a code. |
| Deny the broader request | The registered callback receives `error=access_denied` with the original state. Both existing tokens retain their own lifetimes. Automatic reuse stops. |
| Disconnect while a third code and another prompt are outstanding | Both tokens fail online with 401, the pending code cannot be exchanged and the stale prompt returns 409. |
| Approve again without remembering | The new token works, the old token stays inactive and the next request prompts again. |
| Disable the lab API’s introspection credential | The API returns 503. It cannot establish current authorization. |

## 2. Follow the session and the Spring provider

Start at [AuthorizationServerConfiguration](../../dezhban-server/src/main/java/com/khesam/server/config/AuthorizationServerConfiguration.java). Spring Security 7.2.0 pre-validates a GET to `/oauth2/authorize`. [AuthorizationRequestPolicy](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/AuthorizationRequestPolicy.java) keeps Spring’s validator, exact HTTPS callback checks, S256 and the explicit profile gate. The [interaction filter](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/AuthorizationInteractionFilter.java) ends this request before code issuance. A valid existing session can skip interactive sign-in. It cannot prove a user approved any scopes.

[AuthorizationLabController.result](../../dezhban-server/src/main/java/com/khesam/server/web/AuthorizationLabController.java) consumes the login continuation, then [DelegationDecision](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/DelegationDecision.java) checks live account, factor, client and effective permissions for **every requested scope**. A request outside the permitted set fails before the page appears. Accepting one allowed box cannot repair an unauthorized request.

[ConsentService.begin](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/ConsentService.java) obtains a current client snapshot and looks up the subject and internal registration. An explicit exemption continues through ordinary issuance. A matching remembered approval is checked again inside the issuance transaction. Otherwise [LoginFlowStore](../../dezhban-server/src/main/java/com/khesam/server/security/browser/LoginFlowStore.java) retains one prompt per local session. A later prompt replaces the previous one. There is no pending Oracle authorization to recover after logout, session expiry or a server restart. Restart at the client.

```mermaid
sequenceDiagram
    participant App
    participant Browser
    participant Dezhban
    participant SAS as Spring provider
    participant DB as Oracle
    App->>Browser: Open authorization request with S256
    Browser->>Dezhban: GET /oauth2/authorize
    Dezhban->>SAS: Validate request
    Dezhban->>Browser: Authenticate or resume session
    Dezhban->>DB: Check effective permissions and latest decision
    opt Explicit decision required
        Dezhban->>Browser: Show all eligible requested scopes
        Browser->>Dezhban: POST /authorization/consent
        Dezhban->>Dezhban: Spend form and recheck evidence
    end
    alt Approval
        Dezhban->>SAS: Validate selected subset and generate code
        Dezhban->>DB: Lock pair, check decision and commit grant
        Dezhban-->>Browser: Redirect with code and original state
        Browser-->>App: Registered callback
        App->>Dezhban: Exchange code with verifier
        Dezhban->>DB: Lock code then pair and check eligibility
        Dezhban-->>App: Access token with issued scopes
    else Denial
        Dezhban->>DB: Commit denial with zero selected scopes
        Dezhban-->>Browser: Redirect with access_denied and original state
    end
```

Four different values protect this interaction.

| Value | Owner and role |
|---|---|
| Session cookie | Tomcat locates the authenticated context. The session ID rotates at interactive login. |
| OAuth state | The client correlates the final callback with its own request. Dezhban retains the original value server-side. |
| Form reference | A fresh random identifier selects one pending operation for this saved attempt and subject. A different browser cannot redeem it. |
| CSRF token | Spring validates the browser POST before it reaches the handler. A copied form reference alone gives no authority. |

Inspect [BrowserSecurityConfiguration](../../dezhban-server/src/main/java/com/khesam/server/config/BrowserSecurityConfiguration.java), [BrowserEntryFilter](../../dezhban-server/src/main/java/com/khesam/server/security/browser/BrowserEntryFilter.java) and the [Spring CSRF reference](https://docs.spring.io/spring-security/reference/7.2/servlet/exploits/csrf.html). The authenticated POST accepts form data without query parameters. The controller checks Origin and Fetch Metadata when supplied. [BrowserPages](../../dezhban-server/src/main/java/com/khesam/server/web/BrowserPages.java) disables caching and framing. For the consent form only, CSP also permits the validated callback origin because some browsers apply form-action to redirects. The form always posts to Dezhban.

Set a breakpoint at [ConsentController.decide](../../dezhban-server/src/main/java/com/khesam/server/web/ConsentController.java). After identifying the form, Dezhban spends it **before** slow trust and policy checks. A checked box can still arrive with Deny. Dezhban records zero selected scopes in that case. No client ID, subject, redirect URI, description or permission comes from form fields. The notice identifiers `delegation-v1` and `disconnect-v1` refer to the wording in this release. Archive this source and bump the relevant identifier when meaning changes.

### Why there are two scope sets

Inside [CodeIssuer.issue](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/CodeIssuer.java), compare `approval.request().terms().requested()` to `flow.scopes()`. The first is evidence of the original request. The second is the authorized subset. The [narrowed flow](../../dezhban-server/src/main/java/com/khesam/server/security/browser/AuthorizationFlow.java) keeps the original client, deadline, callback, state and PKCE binding.

Spring’s [authorization code request provider](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/authentication/OAuth2AuthorizationCodeRequestAuthenticationProvider.java) asks an [OAuth2AuthorizationConsentService](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/OAuth2AuthorizationConsentService.java) for consent by internal registration ID and principal name. Here the principal name is the subject UUID. [ConsentProjection](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/ConsentProjection.java) can answer only for this pair and selected set. It rejects writes. The registered client still requires consent. Giving Spring the full original scope request would ask the provider to cover scopes the user declined.

[ProtocolAuthorization](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/ProtocolAuthorization.java) stages Spring’s save for this provider call. The redirect leaves Dezhban only after the saved subject, registration, scopes and response fields match, and Oracle commits. Spring’s [separate consent submission provider](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/authentication/OAuth2AuthorizationConsentAuthenticationProvider.java) expects its own pending authorization. Using that provider would require a second continuation mechanism or replacing the existing browser flow. This keeps one owner for pending requests and one for decision history.

At exchange, [CodeLookup.restore](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/CodeLookup.java) reconstructs the exact issued subset. [CodeExchangeProvider](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/CodeExchangeProvider.java) checks client, PKCE evidence, callback, current delegation and returned scopes. See [RFC 6749 scope reporting](https://www.rfc-editor.org/rfc/rfc6749#section-3.3) and [authorization errors](https://www.rfc-editor.org/rfc/rfc6749#section-4.1.2.1).

## 3. What Oracle commits

Use the [Liquibase master](../../dezhban-server/src/main/resources/db/changelog/db.changelog-master.xml) as DEZHBAN before deploying any updated node. Even exempt grants need the new view. The [seven changesets](../../dezhban-grants/src/main/resources/db/changelog/grants/015-consent/changelog.xml) follow 013-lifecycle. The owner needs CREATE VIEW from [Phase 10A](../../db/oracle/phase-10a-grants.sql).

| Step | Purpose |
|---|---|
| [Tables](../../dezhban-grants/src/main/resources/db/changelog/grants/015-consent/sql/01-tables.sql) and [keys](../../dezhban-grants/src/main/resources/db/changelog/grants/015-consent/sql/02-keys.sql) | The subject and registration pair serializes decisions. Immutable children record terms, selections and successful login evidence. |
| [Grant column](../../dezhban-grants/src/main/resources/db/changelog/grants/015-consent/sql/03-link.sql) and [constraints](../../dezhban-grants/src/main/resources/db/changelog/grants/015-consent/sql/04-link-keys.sql) | Existing grants keep a null reference. The composite FK prevents attaching another subject, client or revision’s decision. |
| [Indexes](../../dezhban-grants/src/main/resources/db/changelog/grants/015-consent/sql/05-indexes.sql) | Support the FK joins. Measure index-build time on a representative copy of OAUTH_GRANT. |
| [Views](../../dezhban-grants/src/main/resources/db/changelog/grants/015-consent/sql/06-views.sql) | Limit access to saved login evidence and reject an entire grant if even one issued scope lacks current approval. |
| [Runtime privileges](../../dezhban-grants/src/main/resources/db/changelog/grants/015-consent/sql/07-runtime.sql) | Allow history insertion and only three parent update columns. The application cannot rewrite or delete decisions. |

Trace [OracleConsentStore](../../dezhban-grants/src/main/java/com/khesam/grants/data/OracleConsentStore.java) and the [SQL files](../../dezhban-grants/src/main/resources/grants/consent). For a new pair the unique insert chooses one winner. Later submissions [lock the pair](../../dezhban-grants/src/main/resources/grants/consent/lock.sql) with a three-second wait and read the decision again. A stale page gets 409. Never automatically resubmit an approval. Check client revision, permissions, descriptions and database time after the lock. Remote trust checks take place beforehand. The five-second Spring transaction timeout also bounds the write path.

Approval records the decision, every presented scope, the grant, the issued scope rows and the code digest in one transaction. A failure at the last insert rolls everything back. Denial uses a separate transaction with no grant. A remembered approval can support another grant without moving the deadline. The [policy](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/ConsentPolicy.java) never combines approvals or infers safety from the suffix of a scope.

The [grant writer](../../dezhban-grants/src/main/java/com/khesam/grants/data/OracleGrantStore.java) locks the code before the pair at exchange. Withdrawal takes only the pair lock. If withdrawal commits first, [consumption](../../dezhban-grants/src/main/resources/grants/consume.sql) fails. Otherwise a token can be issued but the next online check rejects it. A disconnect at version 2 excludes approvals at or below 2. A new approval at 3 leaves that boundary in place.

[TokenActivity.inspect](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/TokenActivity.java) checks the eligibility bit from the [status query](../../dezhban-grants/src/main/resources/grants/lifecycle/status.sql) before remote trust checks. The final read must equal the first including this bit. Keeping the record available to authenticated client revocation preserves an independent way to terminate a token. Offline signature verification cannot observe a withdrawal. Requests already authorized may finish.

### Work through a withdrawal

Suppose the first decision approves and remembers accounts.read. Two browser logins use it. A denial of a subsequent request prevents automatic reuse but leaves the earlier grants intact. The management page therefore shows no remembered access and can still show accounts.read under unexpired grants.

| Event | Pair version | Withdrawn through | Result |
|---|---:|---:|---|
| Approve and remember | 1 | 0 | Grant A links to decision 1 |
| Reuse | 1 | 0 | Grant B also links to decision 1 |
| Deny a broader request | 2 | 0 | No new grant. A and B remain eligible |
| Disconnect | 3 | 3 | Both A and B fail online |
| Allow again | 4 | 3 | Only the new approval can support a new grant |

The decision version increases per pair. The registration version tracks publication of the client configuration. Each scope version tracks the meaning of that individual capability. Compare these three values in [the eligibility view](../../dezhban-grants/src/main/resources/db/changelog/grants/015-consent/sql/06-views.sql). Looking up only the newest selected scopes would allow the last approval to revive A and B.

## 4. Enable and verify in isolation

Follow [TLS and signing setup](12-walkthrough.md) and [introspection setup](13-walkthrough.md). Use profiles `authorization-code,token-lifecycle,authorization-consent` together. The non-issuing lab stays closed. Use [ClientPublisher](../../dezhban-clients/src/main/java/com/khesam/clients/provisioning/ClientPublisher.java) with a new first-party browser registration, consent true, native disabled, authorization code, S256, reviewed callback and a self-contained access token lifetime of at most 300 seconds. Each scope needs active permission mappings and a reviewed description. Increment the catalog revision whenever meaning, description or permission requirements change. For confidential Sokan clients also enable the existing hardware profile and use Basic authentication. Keep partner registrations off. Machine clients have no user consent.

By default no automatic reuse is offered. In the banking exercise only, set `dezhban.consent.remember-scopes=accounts.read,transactions.read`. The full requested set must qualify. Sokan and transfers.write never qualify. An unchecked choice authorizes one issuance. The 30-day period limits future reuse, with no change to token lifetime. No refresh token is issued.

Use the account page or `/authorization/consents` to see remembered access separately from unexpired grant scopes. The list shows outstanding evidence. It does not promise that current permissions allow a call. Disconnect also works for retired clients using their stored relationship. The test UI holds at most 64 withdrawal form references per session. Add pagination before broad partner rollout. Logout, device removal, individual token revocation and client disconnection are independent operations.

Run the focused checks against [a disposable PDB](../../README.md#connect-to-oracle-19c) with the documented test account credentials. Never target a production service.

```sh
mvn -pl dezhban-server -am test -Dtest=ConsentPolicyTest,BrowserFlowTest,RegistrationTest -Dsurefire.failIfNoSpecifiedTests=false
mvn -pl dezhban-server -am -Poracle-it -Dit.test=OracleConsentIT verify
```

[Policy tests](../../dezhban-server/src/test/java/com/khesam/server/security/authorization/ConsentPolicyTest.java) check exact coverage, drift and Spring projection isolation. [Session tests](../../dezhban-server/src/test/java/com/khesam/server/security/browser/BrowserFlowTest.java) exercise cross-tab replacement and deadlines. [OracleConsentIT](../../dezhban-server/src/test/java/com/khesam/server/security/browser/OracleConsentIT.java) races first approvals, issuance and withdrawal, tests rollback after a duplicate grant, checks catalog and permission changes and verifies that the application cannot alter history.

**Release boundary.** Drain old issuers and introspection nodes before activation. Disable new prompts to pause consent-required issuance and retain online checks. Quiesce writers before rollback. The [rollback guard](../../dezhban-grants/src/main/resources/db/changelog/grants/015-consent/rollback/guard.sql) refuses rollback with ORA-20150 when consent state exists. Preserve referenced login evidence and historical notice text. Agree retention, rehearse on Oracle 19c, inspect execution plans at production volume and check redirects in the supported browsers before release.
