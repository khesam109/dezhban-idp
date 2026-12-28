# Foundation decisions · Oracle 19c and Java 25

## Module ownership

The authorization server has one deployable, one persistence unit and one local transaction manager to keep changes such as code consumption and token creation atomic. The [Phase 14 API lab](../phases/14-resource-server-lab.md) runs in a separate process and communicates with the server over HTTPS. It has no database or feature module dependencies. Since [Phase 16C](../phases/16c-walkthrough.md) both processes use the same [proof verification library](../../dezhban-dpop). Each owns its nonce state. Only the issuer reserves replay IDs in Oracle. The module graph below points from consumer to provider.

```text
server               →  identity, authentication, access, clients, grants, dpop
resource-server-lab  →  dpop
authentication       →  identity.api
clients              →  access.api
```

Feature APIs carry immutable facts and use cases. Keep repositories and JPA entities internal. Use scalar IDs for cross-feature references and foreign keys in Oracle. This trades implicit lazy navigation for explicit lookups. The runtime account is shared, so the module graph is an engineering boundary. Database security separates migration privileges from runtime privileges.

## Identifier policy

Prefer a stable textual code for a closed vocabulary such as PASSWORD, WEBAUTHN and HARDWARE_TOKEN. These are credential types. Individual user authenticators are numerous and need independently generated identifiers. If method names require localization, retirement, configuration or references of their own, consider a lookup table with an immutable code and optional small numeric ID.

| Domain | Oracle | Java | Reason |
|---|---|---|---|
| Fixed method vocabulary | VARCHAR2 with a code constraint | Stable string-backed enum | No join or numeric translation for three stable codes |
| Genuinely bounded numeric lookup | NUMBER(4,0) for up to 9,999 positive IDs, plus a positive check | Integer | The database rejects out-of-domain values and null denotes an unassigned generated key |
| Growing internal row set | NUMBER(19,0) with a positive sequence bounded by Long.MAX_VALUE | Long | Long-lived account, authenticator and token history |
| Public subject | Immutable random UUID | UUID | Independent of account renames and internal sequences |

Oracle NUMBER is variable length. Precision restricts valid digits. Oracle SQL INT maps to NUMBER(38) and does not enforce Java's 32-bit range. NUMBER(9,0) fits a signed Java Integer. NUMBER(10,0) needs an explicit range check if all values must fit. Similarly NUMBER(19,0) alone admits values above Long.MAX_VALUE. For generated JPA IDs the nullable wrapper makes the transient state explicit. In Java arithmetic a primitive remains fine when null has no meaning.

A local Oracle Free 23.26.4 check using VSIZE returned two bytes for 42 cast to either NUMBER(4,0) or NUMBER(19,0). This illustrates value-dependent storage. It is not a benchmark for 19c, Java heap use or index density. Choose a smaller key for a genuine bound. The cost of widening all referencing FKs later usually dominates speculative savings.

Use dedicated sequences for high-volume numeric keys. Match the increment to the chosen Hibernate optimizer. Oracle sequence caching is an independent choice. Neither sequence allocation nor caching promises contiguous IDs.

## Column order and lifecycle

For application tables, declare shared columns **first** in the SQL DDL and **last** in the Java entity. Keep common fields in the same relative order on each side. Include only fields that have a documented purpose.

| SQL declaration order | Entity field order |
|---|---|
| ID, CREATED_AT, CREATED_BY, MODIFIED_AT, MODIFIED_BY, PARTITION_KEY if used, VERSION | Business fields and relationships |
| Business columns and foreign keys | ID, createdAt, createdBy, modifiedAt, modifiedBy, partitionKey if used, version |

These are source conventions. Oracle appends columns added later. Avoid table rebuilds solely for display order. Use explicit SELECT lists for operational views. A mapped superclass also cannot control physical order. Liquibase owns the DDL. The two Liquibase metadata tables retain the tool's own definitions.

Use uppercase unquoted names, singular tables, descriptive foreign keys, and suffixes _PK, _FK, _UK, _CHK, _IX and _SEQ. Respect the target PDB's COMPATIBLE setting and byte limits. Do not duplicate primary or unique key indexes. Evaluate child FK indexes and real query plans. Store instants as TIMESTAMP(6) WITH TIME ZONE, normalize to UTC and test microsecond boundary behavior. Use NUMBER(1,0) with an explicit binary check for booleans on Oracle 19c. Ordinary lifecycle timestamps, business audit and security audit solve different problems.

## Partitioning decision for the challenge phase

The proposed PartitionedEntity populates a value in a JPA callback. Oracle's partition definition in DDL determines where a row is stored. Both can coexist, but the timestamp assignment alone has no partitioning effect. A separate LocalDateTime.now(UTC) in a callback has three risks. It can disagree with the business timestamp across midnight, it only covers ORM inserts and it uses a different clock from deterministic expiry tests.

**Starting design.** For short-lived authentication challenges start with one table, a unique random challenge identifier, a mandatory expiration instant and an expiry index. Claim by unique ID and validate purpose, binding, expiry and prior consumption atomically. Cleanup deletes expired rows in bounded batches. Do not add a partition column to unrelated entities. Record insertion rate, steady-state row count, cleanup time, redo, undo and latency before introducing partition maintenance.

**When retention warrants partitioning.** Prefer time-based range partitions for retention. For an expiry-driven purge, derive an immutable UTC day from EXPIRES_AT. For audit retention, the correct source may be CREATED_AT. A separate PARTITION_KEY is justified when Oracle's supported partition key type or desired bucket differs from the business timestamp. A physical Oracle DATE at UTC midnight is a conservative candidate for daily interval partitions on 19c. Oracle DATE contains time to the second and has no timezone. Retain the full authoritative security instant separately. Calendar day is a storage bucket, never the expiration decision.

Use one trusted source instant for both values. When the key is a DATE bucket, expose it as a calendar date with explicit UTC conversion. Enforce the derivation on every write path, including native SQL. Verify the exact DDL, JDBC mapping and partition pruning on the target 19c patch level. Keep the field immutable after insertion. Introduce a narrow mapped superclass only if several entities require the same derivation and lifecycle. Prefer composition or an explicit property for the first table.

| Strategy | Good fit | Cost |
|---|---|---|
| Indexed unpartitioned table | Small live set, point lookups, modest purge load | Deletes generate redo and undo |
| Explicit range | Predictable retention windows and named operational partitions | Must provision future bounds and monitor capacity |
| Range with interval | Automatic creation of regular time buckets | Needs a suitable key, initial bound, maintenance procedures and controls on invalid future dates |
| Hash | Distribution under measured contention | Rows of one age span many partitions, so retention still needs deletes |

A partitioned table with a globally unique challenge ID may need a global unique index. A local unique index must include the partition key. Replacing uniqueness on ID with uniqueness on (ID, PARTITION_KEY) changes the invariant and can complicate JPA identity, foreign keys and point lookups. Preserve ID-only uniqueness unless the protocol and schema are redesigned together. Plan global index maintenance when dropping partitions. Test the cleanup plan with concurrent claims. Drop only whole partitions past the retention cutoff. Partition maintenance is DDL and can implicitly commit.

Confirm that the actual Oracle edition, deployment and license permit partitioning before committing to it. A Free database experiment cannot establish production entitlement. Reopen this decision at the challenge schema review with workload and retention estimates.

## Migration policy

The server owns one XML master. Each feature owns release-specific changelogs and separate Oracle SQL and rollback files under a unique classpath path. Append explicit includes in dependency order. Preserve changeset ID, author and logical path. Never silently edit an applied change to defeat a checksum.

Create sequences, parent tables, dependents, constraints, necessary indexes and runtime grants in dependency order. Oracle DDL can implicitly commit. Keep changesets recoverable and supply explicit rollback only where safe. Prefer forward correction when reversal destroys production data. Owner privileges are provisioned separately by the DBA. Grant future object access explicitly and leave the migration ledger private.
