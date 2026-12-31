# Phase 18A · Rotate an OAuth signing key

Read the [approved design](18-operational-hardening.md), [code exchange](12-walkthrough.md) and [online validation](13-walkthrough.md) first. The opt-in `signing-guard` profile checks the actual issuing keys once during startup. There is no schema change, new HTTP endpoint, automatic key generation or hot reload.

## 1. Follow the JWT

Imagine a mobile customer signs in at 10:00. Dezhban signs a JWT with A and stores its ID, timestamps and `SIGNING_KEY_ID` in Oracle. At 10:02 we restart with B. The mobile app still presents its A token to the API. The API asks Dezhban about that token on each request. Losing A's **public** key makes that check fail even though the token has three minutes left.

| Restart state | What happens |
|---|---|
| Only B loaded, A still needed | Guarded startup fails before serving requests. |
| B private entry plus A certificate, both approved | New JWTs use B. Dezhban can validate A and B against live grants. |
| A token revoked during overlap | Online access stops immediately. The startup check conservatively keeps A through expiry. |
| Binary rollback after issuing with B | An approved A signer needs B's public certificate while B tokens remain unexpired. |
| Restart after the final A expiry and safety interval | A may be removed from both the serving store and the active approval. Keep the historical binding in the release system. |

**Three different lifetimes matter.** A Tomcat restart loses the browser's local session. An access JWT can still work after restart because its evidence is durable. A refresh credential belongs to a grant family and goes through the [renewal checks](16b-walkthrough.md). New JWTs use the current signer. The old signing private key is unnecessary for either verification or renewal. This phase leaves [Android proof binding](16c-walkthrough.md) and refresh rotation unchanged.

### Debugger path

1. Stop in [SigningGuardConfiguration.signingProfiles](../../dezhban-server/src/main/java/com/khesam/server/config/SigningGuardConfiguration.java). A [bean factory post-processor](https://docs.spring.io/spring-framework/reference/core/beans/factory-extension.html) checks the selected profiles before ordinary beans initialize. An invalid migration/profile combination must fail even when the HTTP issuer configuration would otherwise be absent.
2. Follow [IssuingConfiguration.signingMaterial](../../dezhban-server/src/main/java/com/khesam/server/config/IssuingConfiguration.java). The eager singleton loads the PKCS12 once. It checks RSA size, matching modulus, key usage and certificate dates. Prior aliases must be certificate-only. A guarded store must contain exactly the configured entries. The approval is checked against the same certificates used by the signer and verifier.
3. [SigningKeyPolicy](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/SigningKeyPolicy.java) compares the issuer, active ID and exact ID set, then hashes each DER SubjectPublicKeyInfo. Inspect only public information. Avoid capturing secrets or heap dumps. The fingerprint covers the public key, so reissuing a certificate for that key can preserve its pin. Certificate validity is checked separately.
4. [OracleSigningKeyUsage](../../dezhban-grants/src/main/java/com/khesam/grants/data/OracleSigningKeyUsage.java) executes [one SQL statement](../../dezhban-grants/src/main/resources/grants/lifecycle/signing-key-usage.sql) as DEZHBAN_APP. The result crosses the module boundary as [SigningKeyUsage.Snapshot](../../dezhban-grants/src/main/java/com/khesam/grants/api/SigningKeyUsage.java). Try the empty-table case. The outer join still returns a time sample. Then inspect a revoked token and several generations for a grant. All unexpired rows count. The extra binary grouping expression keeps distinct spellings separate under linguistic comparison settings.
5. On a subsequent token request, [CodeExchangeProvider](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/CodeExchangeProvider.java) delegates to the Spring authorization-code provider. Spring Security 7.2.0's [JwtGenerator](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/token/JwtGenerator.java) invokes our customizer before [NimbusJwtEncoder](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-jose/src/main/java/org/springframework/security/oauth2/jwt/NimbusJwtEncoder.java) signs. The active `kid` goes into the protected header and the [issuance row](../../dezhban-grants/src/main/resources/grants/token.sql). Only the transaction winner returns the candidate token.
6. On introspection, [LifecycleConfiguration](../../dezhban-server/src/main/java/com/khesam/server/config/LifecycleConfiguration.java) gives [AccessTokenVerifier](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/AccessTokenVerifier.java) the immutable public-key map. The JWT header can select only an exact local ID. After signature and claim checks, the stored issuance must match. [TokenActivity](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/TokenActivity.java) checks live eligibility. The deployment query never runs on this path. Compare [RFC 9068 §4](https://www.rfc-editor.org/rfc/rfc9068.html#section-4).

## 2. Prepare an independently approved release

Use the existing [direct TLS and secret injection guidance](12-walkthrough.md). Signing keys, server TLS and hardware-login CA trust have separate purposes. Use an immutable release directory on the issuer and restrict access. Keep old private keys off the serving host.

**Trust boundary.** The release system owns the issuer, historical ID-to-public-key bindings, authorization of changes and integrity of the mounted approval. Compare proposed entries with the complete historical register before approval, including retired IDs. Reject ID reuse for a different key or reuse of the same key under a new ID. Require independent review for changes. Preserve the approved artifact and review evidence. Dezhban checks this release against the supplied file. It cannot authenticate an operator, detect a coordinated replacement of both files or infer a historical fingerprint from an Oracle key ID. Enforce these controls in deployment automation. Never derive the trusted file automatically from whatever keystore happens to be deployed.

For each **independently obtained** approved public certificate, calculate the lower-case SHA-256 digest of its public key. In Bash enable pipeline failure detection. Confirm each command succeeded and compare the public key with the release inventory.

```sh
set -eo pipefail
openssl x509 -in approved-B.pem -pubkey -noout |
  openssl pkey -pubin -outform DER |
  openssl dgst -sha256 -r
```

Use only the first 64 hex characters of the digest output. A whole-certificate thumbprint gives a different value. Review the candidate before drain with `keytool -list -v -storetype PKCS12 -keystore /secure/release/signing.p12` using a protected password prompt. Check alias types, RSA size of at least 3072 bits, certificate validity and usage. Export the **public** certificate for each alias with `keytool -exportcert -rfc` and compare its SPKI digest with the independent record. Never export private material for comparison.

Example approval file with illustrative pins. Replace both values with approved digests. The first two lines are ordered. Use single ASCII spaces, one key per line, no comments or blank lines. Maximum file size is 65,536 bytes.

```text
issuer https://auth.example.org
active jwt-B
key jwt-B bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
key jwt-A aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
```

IDs allow ASCII letters, digits, dot, underscore and hyphen, 1–128 characters. Preserve exact JWT case. Aliases differing only by case conflict because PKCS12 providers may fold case. Duplicate IDs, duplicate pins, unexpected entries and missing IDs all fail.

### Activate the guarded issuer

Add these settings to a separately secured deployment with its normal TLS, audit, primary Oracle service and required feature profiles. Preserve the other profiles needed for your grants. Supply `DEZHBAN_AUTHORIZATION_SIGNINGPASSWORD` through protected secret injection. Never put passwords on the command line.

```properties
spring.profiles.active=authorization-code,token-lifecycle,signing-guard
dezhban.authorization.issuer=https://auth.example.org
dezhban.authorization.signing-store=/secure/release/signing.p12
dezhban.authorization.key-id=jwt-B
dezhban.authorization.previous-key-ids=jwt-A
dezhban.authorization.signing-approval=/secure/approved/release.txt
```

For first deployment omit `previous-key-ids` and the old pin. For multiple previous keys use comma-separated IDs without spaces. The guard requires the approval path and both issuance and lifecycle profiles. The approval property alone also fails startup. Lab, migration and hardware provisioning modes are incompatible. Keep the property off those processes. **Enforce both the profile and file in the release pipeline.** Omitting both intentionally preserves the earlier unguarded configuration for local use.

## 3. Cutover and recovery

1. **Prepare.** Verify the candidate and approval as above. Validate against an isolated rehearsal environment. Distribute B's public key to any independent validators before changing signers. The online API lab relies on Dezhban's introspection. Keep old software compatible with the new verification set for rollback.
2. **Drain.** Remove the old instance from service. Stop all token exchanges, including native and refresh. Complete in-flight transactions, resolve uncertain outcomes and confirm termination of every old writer. Prevent an orchestrator from restarting the old signer. This is a deployment operation. A consistent Oracle read cannot fence a writer that commits afterwards.
3. **Start under traffic hold.** Use the primary service in the correct PDB. The SQL checks the database role and runtime username. Confirm the service and schema independently since a different primary could have the same account name. Require synchronized UTC clocks. Check that the selected profiles include the guard. On an error, keep traffic closed and investigate. Do not retry by disabling safety checks.
4. **Verify.** With controlled synthetic identities, check an unexpired A token and a newly issued B token through the intended API. Verify that online revocation takes effect. Never log the compact tokens. Restore traffic when healthy. Record the approved release reference, observed result and timing in the change system.
5. **Retire.** After the former signers have stopped, wait through the last A expiry plus the clock margin. An exact boundary is still included. Deploy a new approved set without A. Guarded startup repeats the conservative check. Archive the change history separately from the active release.

### Time bounds

Oracle includes rows whose expiry is at least the database sample minus two seconds. Application time before and after the call must be monotonic in that sample, no more than two seconds apart and each within two seconds of the Oracle timestamp. The JDBC statement timeout is five seconds. A slow response can fail the uncertainty check even if JDBC returns successfully. Configure connection acquisition, network read and deployment timeouts separately. The statement timeout alone cannot bound a broken network or pool wait.

The active certificate must cover 302 seconds at startup. Each prior certificate must cover the last required expiry for its ID. Guarded startup is a point-in-time check. Retain independent expiry alerts and rehearse renewal well in advance. The existing per-issue ceiling still refuses JWTs that outlive the signing certificate. No additional clock allowance is granted when accepting JWTs.

### Failure decisions

| Symptom | Action |
|---|---|
| Incompatible configuration or missing approval | Verify active profiles and absolute path, file permissions and approval integrity. Use the correct process configuration for migrations. |
| Binding, store or fingerprint mismatch | Quarantine the candidate. Compare exact JWT spelling, public keys and historical bindings independently. Do not regenerate the approval from the failed store. |
| Usage unavailable or clock uncertain | Check primary connectivity, account, time synchronization, statement plan, pool waits and network latency. Never treat a failed read as zero outstanding tokens. |
| Outstanding access tokens require coverage | For routine rotation, restore the approved prior public certificates or wait for expiry with issuance stopped. Preserve the current Oracle state. |
| A key may be compromised | Stop issuance and withdraw trust in the key on all validators. Do not restore it for overlap. Keep service closed until the conservative check passes with clean keys. Investigate refresh families and grant revocation separately under the [incident procedures](13-walkthrough.md). |
| Rollback after B issued | Recheck current usage, prepare an independently approved rollback release with B public-only and a trusted active signer. Do not revert Oracle to a stale backup. |

A single-instance restart briefly interrupts online validation. During a compromise, fail-closed containment may take substantially longer. There is no bypass or zero-downtime guarantee. Multi-writer deployment needs coordinated fencing before it is safe.

## 4. Reproduce the evidence

First run the [policy tests](../../dezhban-server/src/test/java/com/khesam/server/security/authorization/SigningKeyPolicyTest.java), [configuration tests](../../dezhban-server/src/test/java/com/khesam/server/config/SigningGuardConfigurationTest.java) and [verifier tests](../../dezhban-server/src/test/java/com/khesam/server/security/authorization/AccessTokenVerifierTest.java).

```sh
mvn -pl dezhban-server -am test \
  -Dtest=SigningKeyPolicyTest,SigningGuardConfigurationTest,AccessTokenVerifierTest \
  -Dsurefire.failIfNoSpecifiedTests=false
```

For [OracleSigningRotationIT](../../dezhban-server/src/test/java/com/khesam/server/security/browser/OracleSigningRotationIT.java), prepare a **dedicated disposable PDB** with the [existing owner and runtime grants](../../README.md#connect-to-oracle-19c). Supply `DEZHBAN_MIGRATION_PASSWORD` and `DEZHBAN_DB_PASSWORD` securely and set `DEZHBAN_ROTATION_TEST_DB_URL` to its JDBC Thin URL. The test is skipped unless this distinct variable is set. Verify that the report shows one test run and zero skips. Start with no unexpired tokens. Other scenarios create unrelated ephemeral keys. Use a fresh PDB for immediate repeats or wait until every prior token has expired beyond the margin. Never delete retained evidence to make the check pass.

```sh
mvn -pl dezhban-server -am -Poracle-it verify -Dit.test=OracleSigningRotationIT
```

The test launches separate HTTPS contexts on the same origin. It deliberately causes one startup failure by removing A too early. The expected error is `Outstanding access tokens require signing key coverage`. It then demonstrates overlap, renewed login with the old cookie, confirmed code replay revoking A's grant, continued B access and a successful reverse rotation. The fixture uses generated certificates and an in-memory source for synthetic approval data. It cannot certify your production change system.

Before rollout, repeat on the actual Oracle 19c patch level. Inspect the executed cursor with a DBA using representative history, expired-to-live ratios, issuance bursts and remote JDBC latency. Measure buffer gets and elapsed time. A full table scan on an empty test table is not evidence that an extra index is needed. Also exercise the actual load balancer drain, writer termination, clock failure, interrupted database connection and consumer outage handling. Those tests depend on deployment infrastructure outside this repository.

### What the local checks established

On a disposable Oracle Free 23 PDB, we reran the rotation test after all 165 existing changesets. We then added 100,000 synthetic access rows to the two rotation rows, gathered optimizer statistics and ran the same statement with a two-second bind as DEZHBAN_APP. With 95,000 expired rows, the cursor used an index range scan on `OAUTH_ACCESS_TOKEN_EXPIRY_IX` followed by batched table access. It visited 5,002 qualifying entries and reported 208 buffer gets for the statement. Four key groups came back, including two distinct IDs differing only by case with `NLS_COMP=LINGUISTIC` and `NLS_SORT=BINARY_CI`. The earlier tiny table used a full scan. Physical clustering, distribution, driver latency and optimizer version can all change the result. These measurements justify retaining the existing index for now.

We also launched the packaged JAR with `migrate` and `signing-guard` together and lazy initialization enabled. The process rejected the combination before pool startup. The policy tests simulate an unavailable query and uncertain clocks. The actual deployment still owns drain coordination, historical pin comparisons, remote database failure drills and the Oracle 19c execution-plan review.
