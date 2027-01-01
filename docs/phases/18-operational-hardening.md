# Phase 18 · Operational hardening

**Approved Phase 18A design** · Based on [Phase 17D](17d-walkthrough.md) at `7391a00`. See the [implementation and release guide](18a-walkthrough.md). See also the [Phase 18B monitoring guide](18b-walkthrough.md). The remaining milestones require separate reviews.

## 1. Phase 18A database decision

**Keep the single DEZHBAN schema unchanged.** Use the primary Oracle service to answer one question during a planned signing-key change. Which public keys will Dezhban still need to validate access tokens after the restart?

[Phase 12](../../dezhban-grants/src/main/resources/db/changelog/grants/012-authorization-code/sql/01-tables.sql) already records the answer in `OAUTH_ACCESS_TOKEN`. [Phase 16A](../../dezhban-grants/src/main/resources/db/changelog/grants/016a-refresh/sql/05-access.sql) allows multiple JWTs for a grant. Reading only the latest token per grant could miss a still-valid token issued under a previous key.

| Existing data | How the proposed read uses it |
|---|---|
| `SIGNING_KEY_ID` · VARCHAR2(128 CHAR) | Group by exact, case-sensitive JWT key ID. Preserve mixed-case historical IDs. |
| `EXPIRES_AT` · TIMESTAMP(6) WITH TIME ZONE | Return the latest expiry for each ID still inside the safety window. Compare instants in UTC. |
| `JTI`, `GRANT_ID`, `REVOKED_AT` | No identifiers leave Oracle. Conservatively include revoked rows through expiry to keep the check independent of live revocation and grant policy. |
| Oracle database time | Return one database timestamp even when no rows qualify. Distinguish an empty result from a failed read. |

**Read contract.** One consistent, bounded-time statement per guarded startup after draining the former issuer. Use a range predicate on the unmodified expiry column, with a lower bound of database time minus the permitted clock difference. Include equality for safety. Group the qualifying rows by key ID and take the maximum expiry. Do not fetch raw JWTs, grants, user records or client records. No locking, DML, scheduler or per-request query. A failed or timed-out read blocks guarded startup.

Use the [existing runtime SELECT grant](../../dezhban-grants/src/main/resources/db/changelog/grants/012-authorization-code/sql/05-runtime.sql) and [expiry index](../../dezhban-grants/src/main/resources/db/changelog/grants/012-authorization-code/sql/03-indexes.sql). Verify actual Oracle 19c plans and logical reads with representative history and peak issuance. The index leads with expiry and does not cover the key ID. A high token rate may still make table lookups costly. Consider a covering index only after measurement and separate approval because every issuance would pay for maintaining it.

No new tables, grants, sequences, partitions, DDL, XML changeset, ORM entity or data backfill. The [read-only statement](../../dezhban-grants/src/main/resources/grants/lifecycle/signing-key-usage.sql) lives in `dezhban-grants`. Existing retention and audit policies remain unchanged. The five-minute [access lifetime constraint](../../dezhban-grants/src/main/resources/db/changelog/grants/012-authorization-code/sql/02-keys.sql) is a validation limit, never a deletion policy.

## 2. Why start with signing keys?

A user signs in and receives a JWT under key A at 10:00. It expires at 10:05. At 10:02 an operator restarts the issuer with key B. The [banking API](14-resource-server-lab.md) checks the token online on every call. If A is absent, [AccessTokenVerifier](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/AccessTokenVerifier.java) cannot verify the JWT and rejects it before checking its Oracle record. Every user with an otherwise valid A token can lose access early.

The current [issuer](../../dezhban-server/src/main/java/com/khesam/server/config/IssuingConfiguration.java) already accepts one signing key and previous public certificates. The missing check is whether the operator supplied the complete set **and the right public keys**. Oracle stores a key ID, which is only a label. Replacing A's key material under the same label would pass a check based on IDs alone.

| Option | Assessment |
|---|---|
| Drain all issuance for the full token lifetime at each rotation | Simple emergency fallback. It extends an outage in a single-instance deployment, particularly when the issuer also serves introspection. |
| Persist a second signing-key registry in Oracle | Useful if Dezhban later owns distributed activation and key history. It introduces a second source of trust and coordination with the signing service. |
| **Check unexpired Oracle rows against independently approved public-key fingerprints** | Recommended for the current single issuer. Supports overlap with one active private key and a short restart. Requires a controlled deployment record and a reliable drain. |

The browser session, access JWT and refresh credential have different lifetimes. Restarting loses local Tomcat sessions. A valid access JWT can survive the restart once introspection resumes. A refresh exchange still applies the existing grant, proof and rotation rules and signs the next access JWT with B. Keeping A's private key online for the lifetime of a refresh family is unnecessary. Redis would not resolve key selection or the interruption to online introspection.

## 3. Release checks

Apply the checks to an explicitly enabled guarded deployment. Require `authorization-code` and `token-lifecycle`, the approved HTTPS issuer and direct access to the primary. Reject lab, migration and hardware-provisioning modes in that deployment. Keep existing test and local profiles usable. Enforce the guarded mode in the production deployment definition so omission cannot silently downgrade the release.

1. **Approve the public material separately.** Keep an access-controlled, versioned release record outside the PKCS12 file and the application database. Record the canonical issuer, active key ID, each allowed verification ID and its SHA-256 fingerprint of the DER-encoded SubjectPublicKeyInfo. Compare with the last approved release. Never reuse an ID for a different key or bind one key to multiple IDs. Preserve historical bindings in the release system. A record regenerated from the candidate store during startup cannot independently authenticate that store.
2. **Check the candidate before taking the old instance down.** Verify the approved issuer, exact IDs, public fingerprints, certificate dates, key usage and existing RSA requirements. Reject ambiguous aliases and extra private keys. Use one active signing key and certificate-only prior entries. Keep TLS, hardware-login CA trust and OAuth signing material separate. This phase retains the existing PKCS12 reference implementation. Hardware-backed custody and a vendor-specific KMS integration require a separate deployment decision.
3. **Drain and check the final state.** Stop new issuance, including code, native and renewal paths. Finish or resolve in-flight transactions and stop the former process. Start the new process with external traffic held back. Bracket the Oracle read with application UTC readings. Use a two-second maximum clock difference and a five-second query timeout for testing. Reject an uncertain time sample or an excessive difference. These budgets need measurement on the remote Oracle service. Never add this margin to JWT validity.
4. **Before admitting traffic**, require a pinned public key valid through each returned expiry. The active certificate must cover a full 300-second access lifetime plus the time margin. Retain the existing per-issuance certificate ceiling. Fail closed on missing keys, mismatches and unavailable evidence. Report only bounded failure categories to normal logs. Keep detailed release evidence in the restricted change record.
5. **Confirm and retire.** Exercise issuance with B, online validation of unexpired A and B tokens and immediate revocation. Retire A only when all old signers are stopped and the conservative read no longer requires A. Release-record changes require independent review. No automatic trust in a header-supplied key URL, public JWKS endpoint or OIDC dependency.

A read cannot fence concurrent issuers. This plan assumes the agreed single instance, a stable issuer per schema and one coordinated deployment at a time. Do not use the same procedure for rolling upgrades across independent writers. A restart can temporarily deny API calls while introspection is unavailable. The API must fail closed.

### Rollback and incidents

- **Routine rollout failure.** Before B issues, restore the last known-good approved package if A remains trusted. After B issues, even a reverted binary must retain B's public key until its last token expires. Re-run the check against current Oracle state. Never roll the grant database back to match an older binary.
- **Compromised signing key.** Stop issuance immediately. Remove trust in the affected key everywhere, including any independently operated validators. Never restore it to satisfy overlap. For this first version, keep the service closed while the affected rows remain inside the safety window, then restart with independently approved clean keys. Resolve outstanding transactions and verify clock health first. The five-minute JWT ceiling does not bound incident response or total downtime. Separately assess grant, refresh-family and client revocation through the [existing incident controls](13-walkthrough.md).
- **Availability decision.** This conservative compromise response sacrifices online introspection during containment. If the business requires unaffected callers to remain online, design a separately authorized key-denial mechanism and availability model before rollout. Avoid a general bypass flag.

## 4. Code ownership and learning path

No new Maven module, management endpoint or OAuth grant. Follow the [existing module rules](../../dezhban-server/src/test/java/com/khesam/ModuleBoundariesTest.java). The following components live under `com.khesam`.

| Component | Responsibility and dependencies |
|---|---|
| `grants.api.SigningKeyUsage` | Read-only application interface returning Oracle time and last expiry per ID. Keep the aggregate separate from [TokenLifecycle](../../dezhban-grants/src/main/java/com/khesam/grants/api/TokenLifecycle.java), whose online contract requires a verified JWT. |
| `grants.data.OracleSigningKeyUsage` | Spring JDBC adapter for the single read. Knows Oracle timestamp and timeout handling. Has no dependency on issuer configuration or key material. |
| `server.security.authorization.SigningKeyPolicy` | Application policy comparing approved public identities, certificate validity, clock bounds and Oracle usage. Consumes immutable evidence and has no access to private keys. |
| `server.config.SigningGuardConfiguration` | Checks profile compatibility before startup and parses the external approval for the guarded issuer. |
| `server.config.IssuingConfiguration` | Spring wiring and store loading. Validate the same in-memory candidate used to build the signer and verifier before guarded activation. No separate reload between approval checks and use. |

For a debugger exercise, follow [CodeExchangeProvider](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/CodeExchangeProvider.java) into Spring Security 7.2.0's [JwtGenerator](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/token/JwtGenerator.java) and [NimbusJwtEncoder](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-jose/src/main/java/org/springframework/security/oauth2/jwt/NimbusJwtEncoder.java). Spring builds and signs the JWT. Dezhban selects the key, customizes its claims and commits the [access record](../../dezhban-grants/src/main/resources/grants/token.sql). Then follow the verification map through [LifecycleConfiguration](../../dezhban-server/src/main/java/com/khesam/server/config/LifecycleConfiguration.java) to [TokenActivity](../../dezhban-server/src/main/java/com/khesam/server/security/authorization/TokenActivity.java). A matching signature is one input to the live authorization decision. See [RFC 9068 §4](https://www.rfc-editor.org/rfc/rfc9068.html#section-4) for the JWT validation requirements.

## 5. Acceptance criteria for 18A

| Exercise | Required result |
|---|---|
| Start with no tokens, several keys, multiple JWTs per grant and previously revoked rows | Correct database time and conservative last expiry per exact ID. Test equality, fractional seconds and both clock directions. |
| Rotate A to B using the [HTTPS lab](../../dezhban-server/src/test/java/com/khesam/server/security/browser/HttpsCodeLab.java) and an isolated Oracle PDB | A remains usable until expiry or revocation, new tokens use B and expired A is rejected. Confirm the old browser cookie cannot restore the session. |
| Omit A, substitute a different public key under A, change issuer, include a duplicate alias or leave an old private key in the candidate | Guarded startup refuses traffic. Check redacted errors and unchanged Oracle rows. Extend [verifier tests](../../dezhban-server/src/test/java/com/khesam/server/security/authorization/AccessTokenVerifierTest.java). |
| Race the final exchange with drain, interrupt the Oracle read or exceed time bounds | No post-snapshot issuance by the old process. Fail closed on uncertain evidence. Verify consumer behavior during downtime. |
| Roll back after B issues, revoke during overlap, exercise [Sokan renewal](16b-walkthrough.md) and [Android DPoP](16c-walkthrough.md) | Both key generations remain verifiable as needed. Revocation, proof binding and family limits continue to apply. |
| Inspect Oracle 19c execution plans and runtime permissions | Read succeeds as DEZHBAN_APP with no extra grants. No new read on normal token exchange or introspection. |

## 6. Remaining operational roadmap

| Review point | Focus | Database implications to review separately |
|---|---|---|
| [18B · Service health and observability](18b-walkthrough.md) | Separate process liveness from dependency readiness. Keep probes private, expose bounded metrics, verify redaction and test audit-storage failure. | Uses existing runtime grants. No schema change. |
| 18C · Capacity and recovery | Measure Tomcat sessions, password hashing cost, Oracle pool waits, introspection throughput, timeouts and rate limits. Exercise dependency outages, restart and restore. | Use representative query plans before proposing indexes. Validate that restoring a backup cannot silently reactivate revoked credentials or grants. |
| 18D · Retention and production review | Decide evidence retention, legal holds, deletion ownership and recovery objectives. Verify production adapters for every feature selected for launch. | Review linked grant, proof, login and admin history together before scheduling any purge or proposing partitioning. |
| 19 · OpenID Connect | Separate review of identity claims, discovery, keys and logout. | Depends on the approved issuer and key lifecycle. |

For 18C, model **5,000 concurrent API users** separately from **5,000 concurrent browser sessions**. Both are test scenarios. Neither the three-million-account population nor the concurrency estimate establishes a measured login rate. Retain the single-instance Tomcat decision until measurements or availability requirements justify shared sessions.
