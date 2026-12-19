# Phase 04 · Authenticator registry and lifecycle

**Database proposal for review** · Oracle 19c · DEZHBAN · [Authentication module](../../dezhban-authentication/pom.xml)

An account answers “who?” An authenticator records one way that account may prove its identity. A credential holds the method-specific verification data. A successful authentication is an event that requires fresh proof. These distinctions explain why a database row marked ACTIVE can never establish a Spring Security principal on its own.

## Scope and relationships

Add one table, AUTHENTICATOR, owned by dezhban-authentication. Keep the [Phase 02 account schema](../../dezhban-identity/src/main/resources/db/changelog/identity/002-accounts/sql/03-end-user.sql) intact. A newly provisioned account can have zero authenticators. Each authenticator belongs to exactly one account, even if the same person owns accounts in both populations.

```mermaid
erDiagram
    END_USER ||--o{ AUTHENTICATOR : owns
    END_USER {
        NUMBER ID PK
        VARCHAR2 USER_TYPE
        NUMBER ENABLED
        TIMESTAMP NOT_BEFORE
    }
    AUTHENTICATOR {
        NUMBER ID PK
        TIMESTAMP CREATED_AT
        TIMESTAMP MODIFIED_AT
        NUMBER VERSION
        NUMBER USER_ID FK
        VARCHAR2 USER_TYPE FK
        VARCHAR2 METHOD
        VARCHAR2 STATUS
        TIMESTAMP REVOKED_AT
    }
```

The diagram abbreviates timestamps. The following table defines the exact Oracle types and proposed column order. Use UTC instants at microsecond precision. Keep the common properties at the end of the eventual entity as agreed in [the foundation conventions](../decisions/001-foundation.md).

| Column | Oracle type | Required | Meaning |
|---|---|---|---|
| ID | NUMBER(19,0) | Yes | Internal sequence key, positive and bounded by Long.MAX_VALUE |
| CREATED_AT | TIMESTAMP(6) WITH TIME ZONE | Yes | Immutable registration time |
| MODIFIED_AT | TIMESTAMP(6) WITH TIME ZONE | No | Most recent lifecycle change, empty on creation |
| VERSION | NUMBER(19,0) | Yes | Optimistic lock, starts at zero and stays within the nonnegative Java long range |
| USER_ID | NUMBER(19,0) | Yes | Immutable account ID |
| USER_TYPE | VARCHAR2(30 CHAR) | Yes | Immutable account population, validated against the owner |
| METHOD | VARCHAR2(30 CHAR) | Yes | Immutable PASSWORD, WEBAUTHN or HARDWARE_TOKEN |
| STATUS | VARCHAR2(16 CHAR) | Yes | Explicit ACTIVE, DISABLED or REVOKED, with no implicit activation |
| REVOKED_AT | TIMESTAMP(6) WITH TIME ZONE | Conditional | Present exactly when revoked |

**Why store USER_TYPE twice?** Oracle can validate the pair (USER_ID, USER_TYPE) against the existing [END_USER_ID_TYPE_UK](../../dezhban-identity/src/main/resources/db/changelog/identity/002-accounts/sql/06-account-constraints.sql). A second constraint checks the method against that population on the same row. This mirrors the [profile foreign key](../../dezhban-identity/src/main/resources/db/changelog/identity/002-accounts/sql/07-profile-constraints.sql) and covers direct Sokan provisioning scripts. Without the composite key, a caller could label a Sokan account as mobile to register a password. Keep only scalar ownership values across the module boundary.

**Why no method table?** The three codes select distinct verification mechanisms. Adding a method requires a verifier and a policy change. A lookup row alone cannot implement one. A new bounded lookup would justify a small numeric key if methods later acquire independently managed data. Authenticator instances grow with users, devices and replacements, so their own IDs need the existing long-key convention.

## Eligibility and uniqueness

| Account | Password | WebAuthn | Hardware token |
|---|---|---|---|
| MOBILE_USER | At most one non-revoked registration | Zero or more passkeys | Forbidden |
| SOKAN_USER | Forbidden | Forbidden | Zero or more registered tokens |

A mobile user can use either enrolled method. Zero registered methods means there is no way to sign in. Multiple Sokan tokens allow a backup or a controlled replacement. Each individual login still requires an approved hardware token. Possession of a role never changes the table above.

| Database object | Proposed rule and reason |
|---|---|
| AUTHENTICATOR_SEQ and primary key | Follow the [existing sequence policy](../../dezhban-identity/src/main/resources/db/changelog/identity/002-accounts/sql/01-end-user-seq.sql) with increment 50, matching allocation, cache 100, no cycle and a bounded key. |
| Owner foreign key | Reference the account pair with no cascading delete. Preserve revocation history and require deliberate account retirement. |
| Checks | Constrain account and method combinations, status, numeric bounds and revocation consistency. Modification and revocation times cannot predate creation. |
| Owner index | Start with (USER_ID, USER_TYPE, METHOD, STATUS). The leading pair covers the foreign key. A user's small set can also be read by USER_ID alone. |
| Conditional unique index | Index USER_ID only for PASSWORD rows whose status is ACTIVE or DISABLED. Every other row contributes a null key. Oracle omits these entries, following the [existing conditional uniqueness pattern](../../dezhban-identity/src/main/resources/db/changelog/identity/002-accounts/sql/09-primary-contact-index.sql). |

A disabled password keeps its slot. Allowing a second password during suspension creates ambiguity when the old one is re-enabled. During an authorized replacement, revoke and flush the old row before inserting its successor in the same transaction. A failure must roll back both writes. Two concurrent registrations compete at the unique index even when both initial reads see no password. A simple unique key on (USER_ID, METHOD, STATUS) would also forbid multiple revoked passwords and multiple live passkeys.

## Lifecycle and evidence

| Current state | Permitted change | Consequence |
|---|---|---|
| New enrollment | Create ACTIVE only with completed registration and its credential in the same transaction | An unfinished enrollment stays outside this registry. |
| ACTIVE | Disable or revoke | Stop new use immediately upon commit. |
| DISABLED | Re-enable following an authorized review, or revoke | Re-enable only if the credential is still valid. |
| REVOKED | None | Preserve metadata. Replacement receives a new ID. |

A check constraint can validate a stored state. It cannot compare old and new states. The lifecycle service must reject attempts to restore revoked rows and check VERSION for conflicting updates. This design assumes trusted database writers for transitions. Column grants limit mutable fields but cannot enforce the transition graph. If independent writers require database-enforced terminal revocation, we should review a trigger or controlled procedure before granting them write access.

**Security cutoff proposal.** When disabling or revoking a credential, also advance the account's NOT_BEFORE through [Accounts.invalidateEvidence](../../dezhban-identity/src/main/java/com/khesam/identity/api/Accounts.java) in the same transaction. Update the account first, then the authenticator, with version checks on both. Roll back both on conflict. This conservative policy invalidates earlier evidence from every method, including a healthy passkey when a password is replaced. Re-enabling a method never moves the cutoff back. Account suspension remains separate and leaves individual registration states intact.

The cutoff only takes effect where consumers check it. Later session and token guards must check [current account eligibility](../../dezhban-identity/src/main/java/com/khesam/identity/api/AccountView.java) against the original proof time. A refresh cannot manufacture a newer authentication time. Self-contained tokens checked offline will need their own lifetime and revocation policy. No login or session invalidation endpoint exists in this phase.

## What belongs in other phases?

| Concern | Decision |
|---|---|
| Phase 05 password, 07 WebAuthn, 08 hardware | Review the corresponding credential table with its method. Use a shared authenticator ID for one-to-one ownership and enforce method consistency when adding each child. A child foreign key alone cannot require a parent to have a child. An absent or mismatched credential must always fail authentication. |
| Enrollment and challenges | Keep incomplete proofs, expiry and one-time use separate. A Mofatesh correlation ID cannot activate an authenticator. Enrollment remains subject to its own trust and deadline checks. |
| Last successful use | Leave LAST_USED_AT out of the versioned registry. Updating it on each login would cause needless contention with revocation. Decide how to record successful use when real authentication exists. |
| Partitioning | The registry is long-lived and queried by account or ID. It has no time-based purge boundary. Revisit time partitioning for challenge and event data. |

## Migration boundary and review cases

The [server XML master](../../dezhban-server/src/main/resources/db/changelog/db.changelog-master.xml) would include the authentication changelog after identity. The sequence, table, constraints, indexes and grants would each have separate Oracle SQL and corresponding XML changesets. Grant DEZHBAN_APP sequence access, SELECT and INSERT on the table and UPDATE only on MODIFIED_AT, VERSION, STATUS and REVOKED_AT. Withhold DELETE and ownership changes. Reverse dependencies for rollback on an empty installation. Preserve live credential history on a populated system.

Approval should settle these cases before implementation.

- A Sokan password must fail even if the insert falsely declares MOBILE_USER.
- Two concurrent mobile password registrations yield one winner. A disabled password still prevents replacement until revoked.
- Several passkeys or hardware tokens can coexist on the appropriate account. A separate account for the same person cannot inherit them.
- A stale re-enable racing revocation cannot restore a revoked credential. A failed replacement leaves both the previous registration and the account cutoff unchanged.
- A registry row by itself grants no access. The [production denial policy](../../dezhban-server/src/main/java/com/khesam/server/config/SecurityConfiguration.java) stays in effect.
