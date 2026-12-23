# Phase 10 · OAuth client registration and permitted scopes

**Oracle 19c database proposal for review.** Phase 10 owns the client registry in [dezhban-clients](../../dezhban-clients). [Phase 09](09-access.md) owns the scope catalog and the user's scope eligibility. Phase 11 will validate protocol requests against both. This proposal adds no clients, credentials, endpoints, DDL or Java code.

## 1. What the registry must tell us

Imagine a Sokan operator who can approve payments signs into a panel that can only read them. Even a valid hardware proof and the operator's approval permission cannot authorize the panel to request `payments.approve`. Conversely, adding `payments.approve` to the panel's permitted scopes cannot give a read-only operator approval powers.

| Concept | Stored or checked by |
|---|---|
| Which software is requesting delegation? | An immutable public client ID selects a registration. Anyone can send this identifier. |
| Can that software safely keep a credential? | Its deployment topology determines the client authentication method. |
| Who signed in and how? | A current [browser proof](../../dezhban-authentication/src/main/java/com/khesam/authentication/api/BrowserPrincipal.java) and the account policy required by this registration. |
| What could the client request? | Active scopes associated with this registration. |
| What could the user delegate? | [Phase 09's effective access](../../dezhban-access/src/main/java/com/khesam/access/api/EffectiveAccess.java), recalculated for this decision. |
| What was actually granted? | A later authorization record after request validation and applicable consent. Never persist that answer on the client. |

### Recommended initial profiles

| Registration | Account and browser proof | OAuth client authentication | Callback and grant |
|---|---|---|---|
| First-party native mobile app | MOBILE_USER with password **or** approved WebAuthn | Public, `none`, no shared secret | System browser, app-claimed HTTPS callback, `authorization_code` with S256 PKCE |
| Sokan panel with a server-side backend | SOKAN_USER with a registered hardware token | Confidential, `client_secret_basic` over TLS, secret held only by the backend | Backend HTTPS callback, `authorization_code` with S256 PKCE |

**Sokan deployment assumption for review.** I recommend a backend for frontend (BFF) that redeems the code and keeps OAuth tokens out of browser JavaScript. If the panel instead redeems codes entirely in the browser, it must use a separate public registration with `none` and no secret. Its hardware-only user policy remains the same. The schema supports either topology. The topology remains open for review.

Use distinct registrations for independently deployed clients and environments. A secret embedded in an app package or browser bundle is recoverable. A Sokan operator signs a challenge to prove possession of the USB key. It cannot authenticate the OAuth client. A valid mobile session must never satisfy a Sokan authorization request or vice versa, including when a browser reuses a session.

## 2. Four new tables

| Parent | Child | Cardinality and key |
|---|---|---|
| OAUTH_CLIENT | OAUTH_CLIENT_GRANT_TYPE | One to many. Unique pair of registration ID and grant type. |
| OAUTH_CLIENT | OAUTH_CLIENT_REDIRECT_URI | One to many. Unique pair of registration ID and exact callback string. |
| OAUTH_CLIENT and existing OAUTH_SCOPE | OAUTH_CLIENT_SCOPE | Many to many. Unique pair of registration ID and scope code. |

Each child has two mandatory columns in primary key order. All three reference the internal OAUTH_CLIENT.ID. Keep the public identifier out of foreign keys. Use the existing [DEZHBAN schema and naming conventions](../decisions/001-foundation.md). Shared columns lead the Oracle definition and follow the business fields in any future entity. All instants are TIMESTAMP(6) WITH TIME ZONE normalized to UTC.

### OAUTH_CLIENT

One row holds the client identity, display name and scalar policy. Every column below is mandatory except those marked optional. No JSON settings bag, extra profile table or per-client sequence is needed.

| Column in declaration order | Oracle type | Meaning and rule |
|---|---|---|
| ID | VARCHAR2(36 CHAR) | Primary key. Immutable canonical UUID assigned on registration. Spring's internal registration ID. |
| CREATED_AT | Instant | Creation and public client ID issuance coincide. Preserve this value through secret changes. |
| MODIFIED_AT | Instant, optional | When present, at or after creation. Include changes to child sets. |
| NOT_BEFORE | Instant, optional | Reject codes and grants issued for this client before this instant. Advance only. The user account has an independent cutoff. |
| VERSION | NUMBER(19,0) | Start at zero, fit a nonnegative Java Long. One revision for the entire registration. |
| CLIENT_ID | VARCHAR2(100 CHAR) | Unique, immutable, case-sensitive public identifier. Restrict to ASCII letters, digits, dot, underscore and hyphen. Start with a letter or digit. Never reuse. |
| CLIENT_NAME | VARCHAR2(200 CHAR) | Nonblank display name for operations and future consent. Neither unique nor trusted for decisions. |
| STATUS | VARCHAR2(20 CHAR) | DISABLED by default, ACTIVE or RETIRED. Retirement is terminal. |
| USER_TYPE | VARCHAR2(30 CHAR) | Exactly one of MOBILE_USER or SOKAN_USER. Required account population, independent of how the software authenticates. |
| CLIENT_AUTH_METHOD | VARCHAR2(64 CHAR) | Exactly one token endpoint method, using the wire values `none` or `client_secret_basic`. No implicit default. |
| SECRET_HASH | VARCHAR2(255 CHAR), optional | Encoded verifier with algorithm identifier. Required for non-retired `client_secret_basic` registrations. Otherwise null. |
| SECRET_EXPIRES_AT | Instant, optional | Required with a verifier, strictly after creation. Otherwise null. |
| REQUIRE_AUTHORIZATION_CONSENT | NUMBER(1,0) | Only 0 or 1. Default 1. Skipping the prompt requires an explicit first-party policy decision. |
| AUTHORIZATION_CODE_TTL_SECONDS | NUMBER(3,0) | Proposed range 1–300 seconds, default 90. |
| ACCESS_TOKEN_TTL_SECONDS | NUMBER(4,0) | Proposed range 1–3600 seconds, default 300. |
| ACCESS_TOKEN_FORMAT | VARCHAR2(20 CHAR) | Explicit choice of self-contained or reference. Recommend self-contained JWTs for the mobile API. |

The lifetimes are reviewable policy choices. They do not determine browser session lifetime. A five-minute JWT can still be accepted by an offline resource server after the client is disabled. Plan online checks, shorter lifetimes or reference tokens for resources that require faster revocation. A format setting alone supplies neither a signing key nor an introspection service.

**Why one authentication method?** With the initial methods, `none` identifies a public registration and `client_secret_basic` identifies a confidential one. Storing both CLIENT_TYPE and this method would allow contradictory facts. A single column also prevents accidentally accepting `none` alongside a secret method. If simultaneous authentication methods become necessary, introduce a reviewed method table with explicit compatibility rules. A deployment that changes trust boundaries should receive a new registration.

**Why one credential?** Spring's standard client model exposes one secret verifier and expiry. Generate a high-entropy secret for a confidential backend, deliver it once over a controlled channel and store only a vetted, versioned one-way encoding. Keep it separate from user passwords and Keycloak migration encoders. Exclude the verifier from administrative responses, object dumps, audit data and logs. A single verifier requires coordinated rotation. If rotation without downtime is mandatory, resolve that requirement before approval. Overlapping verifiers would change both storage and client authentication.

**Secret lifecycle.** Enforce the method and secret pair with a database check, including explicit null checks and nonblank hash validation. Reject expired secrets at or after their expiry. Never fall back to `none`. A trusted operator must rotate or disable the registration. Retirement clears both credential columns in the same transaction. Destroy the distributed secret in the client’s secret store. Preserve the ID and audit history.

### Child tables and indexes

| Table | Columns and types | Integrity |
|---|---|---|
| OAUTH_CLIENT_GRANT_TYPE | CLIENT_REGISTRATION_ID VARCHAR2(36 CHAR), GRANT_TYPE VARCHAR2(128 CHAR) | Allow `authorization_code` only in this release. A separate set accommodates later combinations without turning a single string into a list. A future migration must explicitly enable additional grants. |
| OAUTH_CLIENT_REDIRECT_URI | CLIENT_REGISTRATION_ID VARCHAR2(36 CHAR), REDIRECT_URI VARCHAR2(1000 CHAR) | Nonblank, case-sensitive exact strings. Proposed production policy limits entries to ASCII HTTPS callbacks under verified control. |
| OAUTH_CLIENT_SCOPE | CLIENT_REGISTRATION_ID VARCHAR2(36 CHAR), SCOPE_CODE VARCHAR2(128 CHAR) | Second foreign key to [OAUTH_SCOPE.SCOPE_CODE](../../dezhban-access/src/main/resources/db/changelog/access/009-access/sql/05-oauth-scope.sql). Preserve exact case and referential integrity. |

- Use the pair as each table's primary key. Omit surrogate link IDs and duplicated policy timestamps. Client references are leading columns. Add a reverse index on (SCOPE_CODE, CLIENT_REGISTRATION_ID) for the scope FK and impact queries. Do not copy scope descriptions, status or permission mappings into the clients module.
- Use binary comparison semantics for identifiers, callbacks and scopes. Verify byte limits for the callback key on the target PDB with its actual character set and block size. The proposed ASCII restriction bounds a 1,000-character URI to 1,000 bytes in AL32UTF8. No prefix uniqueness or truncation. Use no cascading deletes and no partitioning for these small configuration sets.
- Model grants and callbacks as owned value collections. The scope link is a set of scalar codes across modules. This avoids lazy navigation to an access entity. Introduce a link entity only if the relationship acquires a lifecycle such as a future activation schedule.

## 3. Invariants beyond individual rows

| Concern | Decision |
|---|---|
| Activation | Stage as DISABLED. Require a supported method, a usable secret if confidential, `authorization_code`, a verified callback and at least one active, mapped business scope. Reject invalid configurations at publication and lookup. A foreign key cannot ensure that a parent has children. |
| Redirect safety | Require an explicit registered URI on every authorization request. Compare the entire string. Reject fragments, userinfo, wildcards, loopback and open redirectors. Use claimed HTTPS links for native apps and verify platform associations. No prefix matching, runtime URL rewriting or arbitrary return URLs. |
| Proof Key for Code Exchange | Require S256 for every authorization code client. Omit a per-client REQUIRE_PROOF_KEY switch because there is no approved exception. PKCE binds code redemption to the initiating client instance. It cannot establish the user's identity. |
| Scopes | Reject omitted or empty scopes initially. Reject any request outside the active client list or the current user's eligible set. Do not silently substitute all allowed scopes. Consent may narrow the result further. Recheck changes before issuing tokens. |
| Disabled policy | A disabled scope stays linked for historical configuration, but cannot be granted. A client with no usable scopes is ineligible. Re-enabling a scope restores the link unless removed deliberately. |
| Updates | Publish the parent and all child changes in one transaction. Check the expected parent VERSION and advance it even on child-only edits. A reader must see one coherent revision, using a single snapshot or a revision check and retry. Never combine an old redirect list with a new permission set. |
| Suspension | Disable new authorizations and exchanges. Advance NOT_BEFORE on compromise or suspension, preserve it across reactivation, and reject evidence issued before the cutoff. Disabled and retired registrations remain available to trusted historical and revocation lookups. |
| Login history | Keep [LOGIN_ATTEMPT.OAUTH_CLIENT_ID](../../dezhban-authentication/src/main/resources/db/changelog/authentication/005-passwords/sql/06-attempt.sql) as an exact snapshot of the public ID, up to 100 characters. No FK. Only a validated authorization transaction can populate [LoginContext](../../dezhban-authentication/src/main/java/com/khesam/authentication/api/LoginContext.java). Direct sign-ins stay unattributed. |

Allowing a UI to create arbitrary clients, change callbacks or suppress consent would be a privilege escalation path. Keep application access read-only. Initially use reviewed, versioned provisioning under a separate trusted identity with change records. Preserve retired IDs, forbid identity changes and record the actor and revision for each change. A unique constraint protects live rows. It cannot prevent reuse after physical deletion, so do not grant routine deletes of the parent.

## 4. Spring Security 7.2.0 findings that affect the schema

Checked the [published 7.2.0 source archive](https://repo.maven.apache.org/maven2/org/springframework/security/spring-security-oauth2-authorization-server/7.2.0/spring-security-oauth2-authorization-server-7.2.0-sources.jar) against the tagged framework sources. Spring Boot 4.2.0 manages this version. Authorization endpoints and grant persistence remain outside this database review.

- **Two identifiers.** [RegisteredClientRepository](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/client/RegisteredClientRepository.java#L40) distinguishes public client ID lookup from internal registration ID lookup. Spring's [JDBC authorization reader](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/JdbcOAuth2AuthorizationService.java#L562) resolves the internal ID when reconstructing a grant. Removing disabled clients from every lookup could prevent investigation or revocation. Keep historical resolution separate from permission to initiate or redeem a grant.
- **Defaults matter.** [RegisteredClient.Builder](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/client/RegisteredClient.java#L530) can default a missing method to `client_secret_basic`. Its implicit public-client settings enable consent, while the standalone [ClientSettings builder](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/settings/ClientSettings.java#L107) defaults consent off. Specify both method and policy explicitly. A client requiring consent stays unavailable until a consent flow exists. Record the [token lifetimes](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/settings/TokenSettings.java#L138) and [format](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/settings/OAuth2TokenFormat.java#L40) explicitly too.
- **A read-only registry needs a deliberate secret policy.** [ClientSecretAuthenticationProvider](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/authentication/ClientSecretAuthenticationProvider.java#L118) can call the repository's save operation if the encoder requests an upgrade. Configure client secret rotation through trusted provisioning with no automatic login-time rehash. Keep the web account read-only. Verify this interaction before enabling the token endpoint. User password upgrades remain independent.
- **Client scope validation covers one side.** The [request validator](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/authentication/OAuth2AuthorizationCodeRequestAuthenticationValidator.java#L199) checks requested scopes against the client's set and validates the S256 challenge. The user's entitlement and factor checks remain Dezhban's responsibility. The proposed explicit redirect and scope requirements tighten the framework's single-callback and empty-scope behavior.
- **Mobile renewal.** The default [refresh token generator](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/token/OAuth2RefreshTokenGenerator.java#L51) skips public clients in the authorization code flow. Adding a `refresh_token` row would not enable mobile renewal. With a five-minute JWT and the proposed direct public flow, the app may need to reopen the system browser every five minutes. A valid Dezhban session can reduce prompts, but cannot eliminate that round trip. If uninterrupted mobile use is required, review a confidential backend or a separate standards-based public-client renewal design before choosing production lifetimes. Do not embed a shared secret in the app or extend JWT lifetimes solely to hide this trade-off.

For the protocol rationale see [native app redirects and the external browser](https://www.rfc-editor.org/rfc/rfc8252#section-7.2), [PKCE](https://www.rfc-editor.org/rfc/rfc7636#section-4.2) and [OAuth security best current practice](https://www.rfc-editor.org/rfc/rfc9700#section-2.1).

## 5. Migration and scope of approval

The [server's XML master](../../dezhban-server/src/main/resources/db/changelog/db.changelog-master.xml) will include a clients-owned release after Phase 09. The proposed order is parent table and key, child tables, constraints and foreign keys, reverse scope index, then SELECT grants for DEZHBAN_APP. Pair XML changesets with separate Oracle SQL and rollback files. The approved scope catalog and historical login tables stay unchanged.

Rollback must stop before any DDL if any registration data or later grant dependencies exist. On an empty independent installation, reverse grants and indexes, remove child dependencies and tables, then remove the parent. Oracle DDL can commit implicitly. Prefer forward correction after provisioning real clients.

**Deferred deliberately.** No post-logout URI table or ID-token algorithms until OIDC, no device-code settings, no refresh settings until renewal policy, and no JWK or X.509 client fields until such client authentication is supported. Preserve the distinction between an operator's signing certificate and a client application's credentials. The initial display name covers the known profile requirement. Additional owner contacts or branding need a concrete administration use case.

**Review requested.** Approve the four-table design, one method and one account population per registration, mandatory S256, explicit assignments of active business scopes, and a single confidential verifier with coordinated rotation. The Sokan topology and token lifetimes above are recommendations. No registration will be provisioned by this migration.
