# Phase 16A · What happens when two requests present R0?

A Sokan backend holds a short-lived access JWT and a longer-lived refresh credential. Two server instances try to renew at the same time. Oracle lets one transaction spend R0 and create R1. The other transaction discovers that R0 has already been used and closes the family. **Even the successful response can contain credentials that are already inactive.** A retry after losing a response has the same risk. Coordinate renewal across backend instances and require fresh authorization after an ambiguous outcome.

This phase implements the database side of the [approved design](16a-refresh-tokens.md). Start with [OracleRefreshIT](../../dezhban-server/src/test/java/com/khesam/server/security/browser/OracleRefreshIT.java). Its synthetic login evidence and JWT metadata let you study the transactions independently of a hardware device, browser and signing key. [OracleHardwareIT](../../dezhban-server/src/test/java/com/khesam/server/security/browser/OracleHardwareIT.java) covers the hardware ceremony separately.

## The four clocks

Assume a hardware login at 09:00 and an authorization code exchange at 09:10 using the same login. The lab registration allows 300 seconds per access JWT, 900 seconds between renewals and 3,600 seconds from authentication.

| Time | Server decision | Reason |
|---|---|---|
| 09:10 | Record A0 until 09:15 and R0 until 09:25 | The absolute ceiling is already fixed at 10:00. |
| 09:14 | Spend R0, issue A1 until 09:19 and R1 until 09:29 | Requests using A0 can finish during its remaining minute. |
| 09:26 | A valid owner presents R0 again | R0's individual deadline has passed. R1 is still live. The retained digest proves reuse and closes the family. |
| 09:58 in a separate run with uninterrupted renewal | A JWT expiring at 10:03 is refused | The signer must cap the proposed expiry at 10:00. Rotation never resets the original authentication time. |

A Tomcat session is the fourth clock. It lets the browser reuse login evidence during authorization. A backend can hold a refresh credential after the browser session expires. Browser logout alone cannot revoke it. The future panel sign-out flow must revoke the family, discard its credentials and close the panel session. Background traffic can extend the renewal idle deadline even when the human is away. Enforce user inactivity separately.

## Where Spring Security fits

The project uses Spring Boot 4.2.0 and Spring Security 7.2.0. Follow one authorization-code exchange through [IssuingConfiguration](../../dezhban-server/src/main/java/com/khesam/server/config/IssuingConfiguration.java), [TokenAdmissionFilter](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/TokenAdmissionFilter.java) and [CodeExchangeProvider](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/CodeExchangeProvider.java). The configuration selects the supported converters and providers. The filter restricts parameters. The exchange provider rejects an unexpected refresh credential. These protections remain in force.

For the next phase, read Spring's [refresh converter](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/web/authentication/OAuth2RefreshTokenAuthenticationConverter.java), [refresh provider](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/authentication/OAuth2RefreshTokenAuthenticationProvider.java) and [generator](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/token/OAuth2RefreshTokenGenerator.java) in that order. The converter reads the request. The provider verifies client ownership, allowed grant type, token state and scopes. Generating a replacement token with reuse disabled still leaves a storage question. How will a later lookup recognize a spent predecessor after several replacements? Our digest history and serialized write answer that question. Compare [RFC 6749 §6](https://www.rfc-editor.org/rfc/rfc6749#section-6) and [RFC 9700 §4.14](https://www.rfc-editor.org/rfc/rfc9700#section-4.14).

**Phase 16A had no HTTP renewal.** The [16B pilot](16b-walkthrough.md) adds an explicit exception. [ClientPublisher.publishRefresh](../../dezhban-clients/src/main/java/com/khesam/clients/provisioning/ClientPublisher.java) replaces the full reviewed configuration and increments its revision. [Registration](../../dezhban-clients/src/main/java/com/khesam/clients/domain/Registration.java) requires confidential Sokan, Basic client authentication, authorization code plus refresh and a short JWT lifetime. [DezhbanRegisteredClients](../../dezhban-clients/src/main/java/com/khesam/clients/security/DezhbanRegisteredClients.java) excludes renewable registrations from both Spring lookups. Publishing this on an existing live client would interrupt its web flow. Use a disposable client only. Android, public panels, partners and application providers receive no renewal capability.

## Follow one transaction in the debugger

Open [RefreshStore](../../dezhban-grants/src/main/java/com/khesam/grants/api/RefreshStore.java) and [OracleRefreshStore](../../dezhban-grants/src/main/java/com/khesam/grants/data/OracleRefreshStore.java) side by side. Set breakpoints in open, locked, rotate, issue and terminate. Inspect IDs, counts and deadlines. Keep secrets, verifier values, raw JWTs and SQL bind logging out of traces.

1. **Establish trust before writing.** Owner carries the internal registration and revision from authenticated client state. The future adapter must verify the client, validate the code callback and S256 proof at the first exchange, and check current external certificate trust. A digest lookup supplies evidence for those checks. It cannot grant access on its own. Stage signed output privately. Bind the candidate to the original grant and exact scopes. Perform no remote calls under row locks.
2. **Open once.** The code lock protects the interval before the family exists. Read back the exact stored grant. [RefreshEligibility](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/RefreshEligibility.java) reloads the client and effective permissions. [policy.sql](../../dezhban-grants/src/main/resources/grants/refresh/policy.sql) checks account, factor, consent, client, JWT lifetime and database time. [consume.sql](../../dezhban-grants/src/main/resources/grants/consume.sql) prevents the standalone writer from spending a renewable code. One commit consumes the code and stores the family, R0 digest and A0 metadata.
3. **Resolve and lock.** [resolve.sql](../../dezhban-grants/src/main/resources/grants/refresh/resolve.sql) limits digest lookup to the authenticated registration. Acquire code, linked consent pair, then family in that order. A disconnect needs only the pair. Read again after waits because another transaction may have committed while this one was blocked. [live.sql](../../dezhban-grants/src/main/resources/grants/refresh/live.sql) checks the current generation's idle deadline and family ceiling using Oracle time.
4. **Rotate once.** [spend.sql](../../dezhban-grants/src/main/resources/grants/refresh/spend.sql) consumes the predecessor conditionally. Create 32 random bytes, encode as unpadded Base64url and hash the exact wire string with SHA-256. [insert.sql](../../dezhban-grants/src/main/resources/grants/refresh/insert.sql) stores the digest. The random input has high entropy, unlike a human password. [access.sql](../../dezhban-grants/src/main/resources/grants/refresh/access.sql) stores a fresh JTI and metadata. [advance.sql](../../dezhban-grants/src/main/resources/grants/refresh/advance.sql) checks the previous version, generation and ceilings. Any failure after spending throws and rolls back the transaction. Only the returned Issued object carries the new secret. Its string representation is redacted.
5. **Commit replay handling.** A spent predecessor on a live family reaches terminate even when no candidate JWT was supplied. The method records REFRESH_REUSE and the generation and returns empty normally. Spring commits the independent transaction before a caller reports an OAuth error. Throwing the OAuth exception inside that transaction could roll back the very revocation we need. See [Spring transaction propagation](https://docs.spring.io/spring-framework/reference/data-access/transaction/declarative/tx-propagation.html) and the [Spring Framework 7.1.0 transaction interceptor](https://github.com/spring-projects/spring-framework/blob/v7.1.0/spring-tx/src/main/java/org/springframework/transaction/interceptor/TransactionAspectSupport.java). Call the injected Spring bean without an enclosing transaction to avoid holding another connection while waiting for one.

## What becomes inactive?

| Event | Consequence |
|---|---|
| A0 expires or the owner revokes its JTI | A1 and a usable R1 remain independent. [OracleTokenLifecycle](../../dezhban-grants/src/main/java/com/khesam/grants/data/OracleTokenLifecycle.java) locks the specific JTI. |
| Owner revokes a refresh credential, verified code reuse occurs or an operator withdraws the grant | All generations fail the next online check. [GrantRevoker](../../dezhban-grants/src/main/java/com/khesam/grants/operations/GrantRevoker.java) records one FAMILY audit row and preserves the first cause. |
| Authorization is withdrawn | The consent validity view blocks renewal and online use. A prior remembered decision cannot authorize background renewal. A consent-required grant needs the renewal-v1 notice and matching scope evidence. |
| The client is republished or authority is lost | The original revision and granted scopes remain fixed. Current client, account, factor and permission checks can deny further use. Adding permissions cannot expand this grant. |

[status.sql](../../dezhban-grants/src/main/resources/grants/lifecycle/status.sql) distinguishes standalone JWTs from family members and rejects mixed evidence. [TokenActivity.inspect](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/TokenActivity.java) checks the first result and rereads it after slow trust checks. An offline verifier could still accept a signed JWT until expiration. A request already accepted by an API cannot be recalled. [The consent screen](../../dezhban-server/src/main/java/com/khesam/server/web/ConsentController.java) displays the latest current renewal deadline separately from the remembered decision, including gaps between JWTs.

## Oracle rollout

Use the [DBA bootstrap](../../README.md) for a dedicated PDB. Inventory external FKs and jobs that assume one access row per grant. Stop writers and old cleanup jobs. Oracle DDL commits implicitly. Rehearse on the target Oracle 19c release and take a recoverable backup before applying the key change.

The [master](../../dezhban-server/src/main/resources/db/changelog/db.changelog-master.xml) includes [016a-refresh/changelog.xml](../../dezhban-grants/src/main/resources/db/changelog/grants/016a-refresh/changelog.xml) after 015. Liquibase runs the separate [Oracle scripts](../../dezhban-grants/src/main/resources/db/changelog/grants/016a-refresh/sql) in order.

| Changesets | Dependency and verification |
|---|---|
| 01–03 | Create family and generation tables, keys, constraints and indexes. The function-based unique index permits one unspent row per grant. Oracle omits the all-null entries for spent rows. |
| 04–05 | Add nullable REFRESH_GENERATION before switching the PK to JTI. Preserve the existing unique index during the switch. Compare pre/post counts, distinct JTIs and standalone rows. A legacy JWT keeps its original identifier and a null generation. The composite FK ties each renewable JWT to its own grant and generation. |
| 06–07 | Permit a refresh grant row with both bounded TTLs and an administrative FAMILY target. No registration is automatically opted in. |
| 08 | Give DEZHBAN_APP select, insert and narrowly scoped update rights. The runtime cannot change digests or delete history. |

For the separate offline operator, apply [Phase 13 privileges](../../db/oracle/phase-13-operator-grants.sql) followed by [the family grant](../../db/oracle/phase-16a-operator-grants.sql). It needs no digest lookup. The [publisher](../../db/oracle/phase-10-publisher-grants.sql) already replaces full grant rows. Its deployment account remains separate from the web process.

Replace the old [maintenance block](../../db/oracle/phase-12-expired-grants.sql) with the version in this branch. It skips locked codes, operator audit and retained native references. It waits at least a day beyond the code, every JWT and the family ceiling. Delete JWTs, refresh generations, family, code, scopes and grant in dependency order. Historical consent decisions survive. This lab retention interval requires an operational review for production holds, replay investigation and volume.

The optional revoker login was checked separately in the lab. Its role allowed a family update that was rolled back and denied a read of OAUTH_REFRESH_TOKEN. The automated test uses the owner for the offline operator fixture. Repeat the role test with deployment-specific accounts before rollout.

**Rollback is for an empty feature only.** Quiesce writers and check [guard.sql](../../dezhban-grants/src/main/resources/db/changelog/grants/016a-refresh/rollback/guard.sql) before making changes. ORA-20160 means preserve evidence, stop issuance and roll forward. Keep introspection and revocation available. For an empty feature remove the [optional operator grant](../../db/oracle/phase-16a-operator-revoke.sql) if applied. Roll back the complete eight-change group only while it is the latest group. Liquibase repeats the guard before the first reverse DDL. Verify the original grant PK and JTI uniqueness before restarting an older binary.

## Run and interpret the tests

Use Java 25, Maven 3.9.x and the isolated Oracle variables described in the [README](../../README.md). These tests write synthetic users, permissions and grants. Never point them at production.

```sh
mvn -pl dezhban-server -am test -Dtest=RegistrationTest,OracleRefreshIT -Dsurefire.failIfNoSpecifiedTests=false
mvn -Poracle-it clean verify
mvn -pl dezhban-server -am test -Dtest=BankingJourney -Dsurefire.failIfNoSpecifiedTests=false \
  -Dbanking.lab.jar="$PWD/dezhban-resource-server-lab/target/dezhban-resource-server-lab-0.1.0-SNAPSHOT.jar"
```

| Breakpoint or test | What to observe |
|---|---|
| [RegistrationTest](../../dezhban-clients/src/test/java/com/khesam/clients/domain/RegistrationTest.java) | Try every client category, both authentication profiles and invalid lifetimes. Only confidential Sokan qualifies. |
| [OracleRefreshIT](../../dezhban-server/src/test/java/com/khesam/server/security/browser/OracleRefreshIT.java) · concurrentPresentationCommitsOneSuccessorThenClosesIt | Two threads race. There are exactly two rows including R0. The winning R1 is already unusable after both calls return. |
| duplicateJtiRollsBackSpendAndNextDigest | The unique constraint fails after the spend. The original secret remains usable. Compare this with a lost response after commit. |
| rotationRechecksIdleDeadlineAfterTheCodeLockWait | Another transaction changes the deadline while the caller waits. The stale read cannot authorize rotation. |
| requiresRenewalNoticeAndShowsOutstandingRightsBetweenJwts | An older notice fails. After A0 expires the user can still see the renewal deadline, disconnect and prevent use of A1 and R1. |
| digestAndOracleUniquenessAndCorruptMixedGrant | Verify the exact digest, one unspent generation, Oracle's partially null composite uniqueness and rejection of inconsistent legacy data. |
| maintenanceKeepsRenewableChainsAndPurgesExpiredChildrenInOrder | Run the actual cleanup block in a rollback-only transaction. Compare the same grant before and after aging the family. |
| [BankingJourney](../../dezhban-server/src/test/java/com/khesam/server/security/browser/BankingJourney.java) | Regression coverage of consent, ordinary issuance and the independent HTTPS API. This journey does not yet request a refresh token. |

The migration rehearsal used Oracle Free 23.26.4 with both a fresh PDB and a Phase 15 database containing three standalone JWTs. The upgrade, empty-feature rollback and reapplication preserved their identifiers. This is compatibility evidence for the lab. Oracle 19c deployment, production key handling and external certificate validation still need environment-specific verification.

## Next review

[Phase 16B](16b-walkthrough.md) owns the HTTP contract, explicit renewal notice, authenticated confidential-client refresh and revocation, response shaping and end-to-end testing against the banking API. Its [database review](16b-refresh-http.md) reuses these tables. Keep Android proof of possession and key recovery for a separate mobile design.
