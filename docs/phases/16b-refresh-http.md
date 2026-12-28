# Phase 16B · Database review for HTTP refresh

**Approved design.** Baseline [Phase 16A](16a-walkthrough.md) on main at `42c539f`. See the [implementation walkthrough](16b-walkthrough.md) for the pilot and tests.

## Decision

**Reuse the DEZHBAN schema as deployed by 16A.** No new tables, columns, sequences, indexes, views, privileges, Liquibase changesets or backfill. SQL reads existing timestamps and checks the live certificate-status deadline against Oracle time. The only proposed configuration data is one disposable, confidential Sokan backend registration for the lab. Keep every existing registration unchanged.

The question this phase answers is whether a client can renew an existing authorization after the browser session has ended. The answer depends on the original authorization, proof, current policy and remaining token lifetime. Creating a second persisted Spring authorization or extending a Tomcat session would give us two places to decide when access ends.

## Where each decision lives

| Question | Existing Oracle evidence | Phase 16B use |
|---|---|---|
| Which backend may renew? | [OAUTH_CLIENT and OAUTH_CLIENT_GRANT_TYPE](../../dezhban-grants/src/main/resources/db/changelog/grants/016a-refresh/sql/06-clients.sql) | Bind the authenticated Basic client to its internal registration ID. Require the current revision, authorization code plus refresh, valid secret, Sokan category, short JWT lifetime and explicit opt-in. Keep the web feature off by default. |
| What did the user authorize? | [OAUTH_GRANT, scopes and code](../../dezhban-grants/src/main/resources/db/changelog/grants/012-authorization-code/sql/01-tables.sql), [login evidence](../../dezhban-grants/src/main/resources/db/changelog/grants/012-authorization-code/sql/04-evidence.sql) | Retain subject, audience, granted scopes, original hardware authentication time and factor. Check S256 and callback on the initial exchange. Renewal has no new code, login attempt or browser session. |
| Did the user approve renewal? | [OAUTH_CONSENT_DECISION and OAUTH_CONSENT_SCOPE](../../dezhban-grants/src/main/resources/db/changelog/grants/015-consent/sql/01-tables.sql), [validity view](../../dezhban-grants/src/main/resources/db/changelog/grants/015-consent/sql/06-views.sql) | Require an explicit, current `renewal-v1` decision for the lab client. Keep the selected scope evidence and the withdrawal boundary. Earlier `delegation-v1` decisions confer no renewal rights. |
| Can this credential be used now? | [OAUTH_REFRESH_FAMILY and OAUTH_REFRESH_TOKEN](../../dezhban-grants/src/main/resources/db/changelog/grants/016a-refresh/sql/01-tables.sql) | Resolve by digest and authenticated owner. Read the presented generation's issue and expiry times and whether it was spent. Recheck the family and current generation under lock. |
| Which JWT can the API accept? | [OAUTH_ACCESS_TOKEN](../../dezhban-grants/src/main/resources/db/changelog/grants/016a-refresh/sql/05-access.sql) and [online status](../../dezhban-grants/src/main/resources/grants/lifecycle/status.sql) | Keep a distinct JTI for each generation. Overlap is bounded by the JWT's own expiry and the family ceiling. A closed family fails online even when the signature remains valid. |
| What ended the grant? | [Family closure](../../dezhban-grants/src/main/resources/grants/refresh/close.sql), [operator audit](../../dezhban-grants/src/main/resources/grants/lifecycle/audit.sql) | Preserve the first terminal cause. An owner may revoke the refresh credential to end the family. Individual access-token revocation still targets just that JTI. |

## One missing read, no missing column

[resolve.sql](../../dezhban-grants/src/main/resources/grants/refresh/resolve.sql) currently returns the grant ID, generation, consumption timestamp and absolute deadline. [RefreshStore.Presentation](../../dezhban-grants/src/main/java/com/khesam/grants/api/RefreshStore.java) exposes the grant, absolute deadline and spent flag. Spring needs the actual presented credential's lifetime when reconstructing its in-memory authorization.

Read **R.CREATED_AT and R.EXPIRES_AT** from the row matching the submitted digest. Keep **F.ABSOLUTE_EXPIRES_AT** separate. A lookup must still find a spent predecessor after its own expiry. Filtering expired rows out of this query would hide a confirmed replay. Never copy the current successor's deadline onto a predecessor.

For example, hardware authentication occurs at 09:00 and the backend receives R0 at 09:10. Its idle expiry is 09:25 and the family ceiling is 10:00.

| At 09:26 | Correct result |
|---|---|
| R0 was never used | R0 expired at 09:25. Reject renewal despite the remaining absolute window. |
| R0 was exchanged at 09:20 for R1, which remains usable until 09:35 | A verified owner presenting spent R0 again triggers replay closure. R1 and all family JWTs fail subsequent online checks. |
| An unrelated authenticated client submits R0 | Leave the owner's state unchanged. |

The initial lookup can become stale. [OracleRefreshStore](../../dezhban-grants/src/main/java/com/khesam/grants/data/OracleRefreshStore.java) locks the code, linked consent pair and family, then reads again. [live.sql](../../dezhban-grants/src/main/resources/grants/refresh/live.sql) and [spend.sql](../../dezhban-grants/src/main/resources/grants/refresh/spend.sql) enforce the exclusive expiry boundary with Oracle time. A valid lookup before a wait cannot override expiry during that wait.

## Consent and historical evidence

Use one reviewed lab policy for `renewal-v1`. The prompt must explain background access, the **15-minute renewal idle limit**, the **one-hour limit from hardware authentication**, and how to disconnect. Show the remaining absolute deadline for a reused login. No Sokan remember option. The access JWT lifetime is at most five minutes and must fit inside the remaining absolute window.

[ClientPublisher](../../dezhban-clients/src/main/java/com/khesam/clients/provisioning/ClientPublisher.java) replaces the grant rows on publication. Consent history retains the revision and notice version. An issued family also retains the idle limit and absolute deadline. A decision made before an abandoned code exchange has no family row. That distinction matters for audit.

**Recommendation for this lab** · Keep the notice text and its two duration values immutable together. Reject a mismatch for this notice. Preserve the reviewed notice with the release. A later registration update cannot rewrite the meaning of an earlier approval. This leaves the general 16A policy bounds intact. If production requires independently variable durations under the same notice, review snapshotting both displayed limits on the decision before enabling that use case. Current client rows alone cannot reconstruct historical terms.

## Spring Security and transaction boundary

I checked the resolved Spring Security 7.2.0 authorization-server JAR. The [refresh provider](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/authentication/OAuth2RefreshTokenAuthenticationProvider.java) looks up the submitted credential, checks ownership, grant type, activity and scopes, generates tokens and calls the authorization service. Selecting rotation in token settings still leaves concurrency and historical replay detection to the persistence layer.

Three requirements follow for the [existing per-request staging adapter](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/ProtocolAuthorization.java).

1. Resolve the submitted value only within the authenticated invocation. Use the original audience and granted scopes. Accept omitted scope or the exact original set. Subsets would require separate evidence of the scopes on each JWT. Require a new authorization for a different scope set.
2. Handle known spent credentials through the locked replay decision before ordinary expiration handling can discard them. For an eligible renewal, check external certificate status outside Oracle locks and require the result to remain fresh after waiting. Recheck local authorization under lock. A dependency outage alone cannot establish replay.
3. Issue exactly one successor secret. The digest committed by Oracle must match the value returned to the backend. [The existing store](../../dezhban-grants/src/main/java/com/khesam/grants/data/OracleRefreshStore.java) generates its own secret, while Spring's provider also requests a replacement when reuse is disabled. Share one request-local candidate across those boundaries. Keep only the digest in Oracle and release the response after commit. A duplicate JTI rolls everything back. A lost response after commit requires a fresh authorization.

No new store for browser sessions, raw refresh tokens, serialized Spring objects or retry responses is proposed. Refer to [RFC 6749 §6](https://www.rfc-editor.org/rfc/rfc6749#section-6), [RFC 9700 §4.14](https://www.rfc-editor.org/rfc/rfc9700#section-4.14) and [RFC 7009](https://www.rfc-editor.org/rfc/rfc7009).

## Compatibility and rollback

- Require the complete [16A migration](../../dezhban-grants/src/main/resources/db/changelog/grants/016a-refresh/changelog.xml). Leave the XML master and the applied checksums unchanged. No seed script may silently enable a production client.
- Keep existing standalone code exchange, mobile and device-bound flows unchanged. Public Sokan panels, application providers and third-party clients remain outside the renewal pilot. No secret belongs in JavaScript or an APK.
- Stop new issuance and rotation independently of online introspection and revocation. Keep withdrawal available for outstanding families. Revoke or drain them before reverting to a 16A binary because its [web registry](../../dezhban-clients/src/main/java/com/khesam/clients/security/DezhbanRegisteredClients.java) hides renewable clients. Preserve evidence and the [retention job](../../db/oracle/phase-12-expired-grants.sql). No reverse DDL is needed for 16B.
- [OracleRefreshIT](../../dezhban-server/src/test/java/com/khesam/server/security/browser/OracleRefreshIT.java) proves the persistence behavior. The [HTTPS test](../../dezhban-server/src/test/java/com/khesam/server/security/browser/OracleRenewalIT.java) covers a real HTTPS exchange, rotation, revocation and online API denial, including exact response-to-digest correspondence, concurrent use and isolation of unrelated grants. The existing [banking journey](../../dezhban-server/src/test/java/com/khesam/server/security/browser/BankingJourney.java) currently exercises standalone JWTs.

**Approved scope** · Reuse the 16A schema, extend the digest lookup with the presented token's existing timestamps, and restrict the HTTP pilot to one consent-required confidential Sokan lab client with the fixed notice terms above. This review does not enable production renewal or mobile proof of possession.
