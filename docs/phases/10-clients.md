# Phase 10 · OAuth client registration and permitted scopes

**Approved Oracle 19c design.** See the [walkthrough](10-walkthrough.md) for the implementation and release checks. Dezhban has four business categories. The earlier proposal assumed every registration served a signed-in user. An application provider can act independently of any user, so the registry and scope catalog need to distinguish those two paths. This revision adds four tables and amends two [Phase 09 tables](09-access.md).

## 1. Four client categories

Keep three questions separate. CLIENT_CATEGORY describes the business relationship. The grant describes whose authority the client uses. CLIENT_AUTH_METHOD describes how the software authenticates at the token endpoint. OAuth's public and confidential classifications describe credential custody. They do not identify which business has access.

| CLIENT_CATEGORY | Whose authority | Grant and proof | Token endpoint authentication | Consent and callback |
|---|---|---|---|---|
| FIRST_PARTY_MOBILE | MOBILE_USER | `authorization_code`, S256 PKCE, password **or** approved WebAuthn | Public native app, `none`, no embedded secret | System browser and verified app-claimed HTTPS callback. Prompt unless an explicit first-party policy permits skipping it. |
| SOKAN | SOKAN_USER | `authorization_code`, S256 PKCE, hardware token only | Prefer confidential backend, `client_secret_basic`. Browser-only deployment requires `none`. | Exact HTTPS callback to the code redeemer. Same explicit first-party consent policy. |
| APPLICATION_PROVIDER | The service itself | `client_credentials` only | Confidential server, initially `client_secret_basic` over TLS | No human login, consent, redirect URI, authorization code, PKCE or browser session. |
| THIRD_PARTY_MOBILE | MOBILE_USER delegating access to a partner bank, subject to confirmation before launch | `authorization_code`, S256 PKCE, Dezhban authenticates the customer | Public native app, `none`, no embedded secret | System browser, verified partner-specific HTTPS callback, mandatory consent policy. Reserved for a future release. |

**Sokan assumption.** A backend for frontend (BFF) can redeem the code and keep tokens outside browser JavaScript. If the panel redeems the code in JavaScript, register it as public. The operator's hardware signature authenticates the operator in either deployment. It cannot protect a client secret sent to the browser.

**Partner assumption.** The future bank app lets a customer authorize access to their own data. Keep this category inactive until partner onboarding, callback ownership verification, consent and revocation are operational. The bank must never collect a Dezhban password. If the bank also sends its own server jobs, register its backend separately as APPLICATION_PROVIDER. If it redeems customer codes through a confidential backend, review that topology separately before enabling it. An institution can own several registrations.

### When client credentials is the right grant

Use [RFC 6749 §4.4](https://www.rfc-editor.org/rfc/rfc6749#section-4.4) for a confidential application provider calling an API under its own prearranged authority. For example, a settlement service can submit its own reconciliation batch. A user ID in the payload cannot authorize a withdrawal on the user's behalf. An operation requiring a customer's delegated authority needs a user grant, even when a server sends the HTTP request.

1. Provision a separate registration per independently revocable service and environment. Authenticate the service at the token endpoint. Sending a client ID alone proves nothing.
2. Require an explicit nonempty scope request. Reject the entire request if any scope falls outside the active machine scopes assigned to this registration. Do not look up END_USER, create a synthetic service user or evaluate human roles.
3. Issue a short-lived access token for the registered backend API. The service reuses it until near expiry and authenticates again for a new one. Do not issue a refresh token. Persist the authorization and audit the client decision separately from human login attempts.
4. The backend verifies the token's issuer, target audience, validity, principal kind and scopes. It independently enforces the provider's contractual data boundaries. A batch permission alone cannot authorize another provider's batch.

**Illustrative provider registration** · These values explain the policy. They are neither production IDs nor seed data.

| Setting | Proposed example |
|---|---|
| Public client ID and category | `settlement-provider-prod` · APPLICATION_PROVIDER |
| Access mode and permitted grant | MACHINE · `client_credentials` |
| Authentication | `client_secret_basic` with an expiring verifier. Keep the actual high-entropy secret in the provider's secret manager. |
| Audience and allowed scopes | `urn:dezhban:settlement-api` · `settlement.batch.submit` and `settlement.batch.status` |
| Request for only `settlement.batch.submit` | Issue only that scope. Reject a mixed request that also asks for a customer scope. |
| Token policy | Proposed 300-second self-contained JWT. Use a reference token if the API requires online revocation checks. |
| Interactive settings | Zero callbacks. Code lifetime and consent are null. No user type. |

A shared secret is the simplest initial method supported by the proposed verifier model. For externally managed or high-value integrations, prefer [asymmetric client authentication](https://www.rfc-editor.org/rfc/rfc9700#section-2.5) such as `private_key_jwt` or mutual TLS where the provider supports it. That requires an explicit key or certificate lifecycle. The initial schema accepts neither method silently. Never distribute a provider credential in a mobile application.

**Who enforces what?** The client registry defines what a service may request. The token endpoint authenticates the service and issues the approved subset. The backend checks that the token targets its API and permits the requested operation. For example, a token for the settlement API must fail at the customer API even if both use Dezhban as issuer. One audience per registration keeps that check simple. A service that calls two independently protected APIs needs separate registrations under this proposal.

## 2. Four new tables and two existing tables

[dezhban-clients](../../dezhban-clients) owns the registrations. [dezhban-access](../../dezhban-access) continues to own the shared scope catalog and permission requirements. A registration can use one mode only. Mixing both grants on the same registration would make it too easy to grant a service everything a human might delegate.

| Parent | Child | Relationship |
|---|---|---|
| OAUTH_CLIENT | OAUTH_CLIENT_GRANT_TYPE | One permitted grant at activation today. Separate collection for future compatible grants. |
| OAUTH_CLIENT | OAUTH_CLIENT_REDIRECT_URI | One or more verified callbacks for delegated clients, zero for machine clients. |
| OAUTH_CLIENT and OAUTH_SCOPE | OAUTH_CLIENT_SCOPE | Many to many. The client and scope must have the same ACCESS_MODE. |
| OAUTH_SCOPE and ACCESS_PERMISSION | Existing SCOPE_REQUIRED_PERMISSION | Only a DELEGATED scope may have human permission requirements. |

### OAUTH_CLIENT

One row holds the client identity, display name and scalar policy. Follow the [DEZHBAN conventions](../decisions/001-foundation.md). Shared columns lead the Oracle definition and follow the business fields in any future entity. Instants are TIMESTAMP(6) WITH TIME ZONE normalized to UTC. Columns are mandatory unless marked optional or conditional. No JSON settings bag, extra profile table or per-client sequence is needed.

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
| CLIENT_CATEGORY | VARCHAR2(30 CHAR) | One of the four immutable business categories above. Derive the permitted user type from this category for delegated requests. This replaces the proposed USER_TYPE field. |
| ACCESS_MODE | VARCHAR2(12 CHAR) | Immutable. MACHINE for APPLICATION_PROVIDER and DELEGATED for the other three. Enforce the category and mode pair with a check. |
| RESOURCE_AUDIENCE | VARCHAR2(255 CHAR) | One exact, approved API identifier per registration. Validate its allowed scopes at publication. No caller-supplied audience override. |
| CLIENT_AUTH_METHOD | VARCHAR2(64 CHAR) | Exactly one token endpoint method, using the wire values `none` or `client_secret_basic`. No implicit default. |
| SECRET_HASH | VARCHAR2(255 CHAR), optional | Encoded verifier with algorithm identifier. Required for non-retired `client_secret_basic` registrations. Otherwise null. |
| SECRET_EXPIRES_AT | Instant, optional | Required with a verifier, strictly after creation. Otherwise null. |
| REQUIRE_AUTHORIZATION_CONSENT | NUMBER(1,0), conditional | Null for MACHINE. Mandatory 0 or 1 for DELEGATED, always 1 for THIRD_PARTY_MOBILE. Default to requiring consent when provisioning interactive clients. |
| AUTHORIZATION_CODE_TTL_SECONDS | NUMBER(3,0), conditional | Null for MACHINE. Required for DELEGATED, 1–300 seconds. Recommend 90. |
| ACCESS_TOKEN_TTL_SECONDS | NUMBER(4,0) | Proposed range 1–3600 seconds, default 300. |
| ACCESS_TOKEN_FORMAT | VARCHAR2(20 CHAR) | Explicit choice of `self-contained` or `reference`. Recommend self-contained JWTs for the mobile API. |

Use explicit null and non-null checks for conditional fields. Oracle accepts an unknown check result. The lifetimes are reviewable policy choices. They do not determine browser session lifetime. A five-minute JWT can still be accepted by an offline resource server after the client is disabled. Plan online checks, shorter lifetimes or reference tokens for resources that require faster revocation. A format setting alone supplies neither a signing key nor an introspection service.

**Why one authentication method?** Check the category against the method matrix in Oracle. Both native app categories require `none`, the provider requires `client_secret_basic`, and Sokan permits either according to topology. A single registration cannot accept both. Derive public or confidential status from this method. If simultaneous authentication methods become necessary, introduce a reviewed method table with explicit compatibility rules. A deployment that changes trust boundaries should receive a new registration.

**Why one confidential verifier?** Spring's standard client model exposes one secret verifier and expiry. Generate a high-entropy secret for a confidential backend, deliver it once over a controlled channel and store only a vetted, versioned one-way encoding. Keep it separate from user passwords and Keycloak migration encoders. Exclude the verifier from administrative responses, object dumps, audit data and logs. A single verifier requires coordinated rotation. If rotation without downtime is mandatory, resolve that requirement before approval. Overlapping verifiers would change both storage and client authentication.

**Secret lifecycle.** Enforce the method and secret pair with a database check, including explicit null checks and nonblank hash validation. Reject expired secrets at or after their expiry. Never fall back to `none`. A trusted operator must rotate or disable the registration. Retirement clears both credential columns in the same transaction. Destroy the distributed secret in the client’s secret store. Preserve the ID and audit history.

### Child tables and indexes

Each child has three mandatory columns. The first two form its primary key. CLIENT_REGISTRATION_ID is VARCHAR2(36 CHAR) and ACCESS_MODE is VARCHAR2(12 CHAR) throughout.

| Table | Ordered columns | Constraints |
|---|---|---|
| OAUTH_CLIENT_GRANT_TYPE | CLIENT_REGISTRATION_ID, GRANT_TYPE VARCHAR2(128 CHAR), ACCESS_MODE | Permit only the pairs DELEGATED with `authorization_code` or MACHINE with `client_credentials`. A later migration can add compatible grants. |
| OAUTH_CLIENT_REDIRECT_URI | CLIENT_REGISTRATION_ID, REDIRECT_URI VARCHAR2(1000 CHAR), ACCESS_MODE | Require DELEGATED. Store nonblank exact ASCII HTTPS callbacks under verified control. |
| OAUTH_CLIENT_SCOPE | CLIENT_REGISTRATION_ID, SCOPE_CODE VARCHAR2(128 CHAR), ACCESS_MODE | A second composite FK targets OAUTH_SCOPE(SCOPE_CODE, ACCESS_MODE). Use the existing scope code's exact case. |

- Add a unique parent key on OAUTH_CLIENT(ID, ACCESS_MODE). Every child references it through (CLIENT_REGISTRATION_ID, ACCESS_MODE). A forged mode therefore cannot enable a callback or a code grant for a service. This follows the [typed account assignment pattern](../../dezhban-access/src/main/resources/db/changelog/access/009-access/sql/12-user-role-assignment-constraints.sql).
- The mode column enforces agreement between tables. The business category fixes its value. The primary keys already support lookup by registration ID. Add a reverse index on (SCOPE_CODE, ACCESS_MODE, CLIENT_REGISTRATION_ID) for the scope FK and impact queries. Assess composite FK indexes against actual parent maintenance plans. Keep IDs and modes immutable and prohibit cascading deletes.
- Use binary comparison semantics for identifiers, callbacks and scopes. Check callback key byte limits on the target PDB with its actual character set and block size. The proposed ASCII restriction bounds a 1,000-character URI to 1,000 bytes in AL32UTF8. No prefix uniqueness, truncation or partitioning.
- Grants and callbacks are owned value collections. The scope link carries scalar codes across modules. No lazy navigation to an access entity or duplicate status and description fields.

### Approved Phase 09 amendment

Today [the user eligibility query](../../dezhban-access/src/main/resources/access/effective-access.sql) excludes scopes with zero required permissions. Preserve that fail-closed rule. **An empty permission mapping must never mean that a service may use the scope.** It might simply be an unfinished customer scope.

| Existing table | Additive change |
|---|---|
| [OAUTH_SCOPE](../../dezhban-access/src/main/resources/db/changelog/access/009-access/sql/05-oauth-scope.sql) | Append ACCESS_MODE VARCHAR2(12 CHAR), mandatory, checked DELEGATED or MACHINE. Backfill existing rows as DELEGATED. Keep SCOPE_CODE as the primary key and add a unique (SCOPE_CODE, ACCESS_MODE) pair for the new FKs. Require an explicit mode for new scopes. |
| [SCOPE_REQUIRED_PERMISSION](../../dezhban-access/src/main/resources/db/changelog/access/009-access/sql/08-scope-required-permission.sql) | Append mandatory ACCESS_MODE VARCHAR2(12 CHAR), default and check DELEGATED. Backfill existing rows. Replace the single-column scope FK with a validated composite scope FK. Keep the primary key and permission FK. |

This preserves all existing delegated mappings. The existing inner join continues to exclude machine scopes because the database prevents human permission links to them. Keep the [Phase 09 API](../../dezhban-access/src/main/java/com/khesam/access/api/EffectiveAccess.java) unchanged. Explicitly test the isolation in both directions. Use separate immutable codes for similar machine and customer actions. Never convert a scope in place. A naming convention alone would permit an accidental cross-assignment.

## 3. Invariants beyond individual rows

| Concern | Decision |
|---|---|
| Activation | Stage as DISABLED. Validate the entire registration before publishing and on use. Require the exact permitted grant, method, usable credential where applicable, a verified audience and at least one usable scope. Deny partner registrations until the release supports them, regardless of row status. A foreign key cannot guarantee a parent has children. |
| Delegated clients | Require one or more verified callbacks, S256 PKCE and the account type and proof from the category matrix. Reject cross-population session reuse. A client requiring consent stays unavailable until consent is implemented. |
| Machine clients | No account, consent, code lifetime, callbacks or PKCE. Require confidential client authentication. Deny browser authorization requests for these registrations. |
| Redirect safety | Require an explicit registered URI on every authorization request. Compare the entire string. Reject fragments, userinfo, wildcards, loopback and open redirectors. Verify platform associations for mobile callbacks. No arbitrary return URLs. |
| Delegated scopes | Require explicit nonempty scopes. Each must be an active assigned DELEGATED scope and eligible under the user's [current permissions](09-access.md). Reject excess requests. Consent can narrow the result further. Recheck before exchange. |
| Machine scopes | Require explicit nonempty scopes. Each must be an active assigned MACHINE scope for this service's API. Never inherit privileges from the caller's supplied user ID, an existing session, or another registration owned by the same institution. |
| Disabled policy | A disabled scope stays linked but cannot be granted. A client with no usable scopes is ineligible. Re-enabling a scope restores the link unless removed deliberately. |
| Updates | Publish the parent and all child changes in one transaction. Check the expected parent VERSION and advance it even on child-only edits. Read one coherent revision using a single snapshot or a revision check and retry. Never combine an old redirect list with a new permission set. |
| Suspension | Disable new authorizations and exchanges. Advance NOT_BEFORE on compromise or suspension, preserve it across reactivation, and reject evidence issued before the cutoff. Preserve trusted historical and revocation lookups. |
| Audit | Keep [LOGIN_ATTEMPT.OAUTH_CLIENT_ID](../../dezhban-authentication/src/main/resources/db/changelog/authentication/005-passwords/sql/06-attempt.sql) as a human login snapshot without a FK. Only a validated browser transaction populates [LoginContext](../../dezhban-authentication/src/main/java/com/khesam/authentication/api/LoginContext.java). Audit machine decisions in the token phase with client, grant, audience, scopes, time, outcome and correlation ID. Never log credentials or bearer tokens. |

Keep registry access read-only for the web process. Initially use reviewed, versioned provisioning under a separate trusted identity with change records. Preserve retired IDs, forbid identity changes and record the actor and revision for each change. A unique constraint protects live rows. It cannot prevent reuse after physical deletion, so do not grant routine deletes of the parent.

## 4. Spring Security 7.2.0 findings that affect the schema

Checked the [published 7.2.0 source archive](https://repo.maven.apache.org/maven2/org/springframework/security/spring-security-oauth2-authorization-server/7.2.0/spring-security-oauth2-authorization-server-7.2.0-sources.jar) against the tagged framework sources. Spring Boot 4.2.0 manages this version. Authorization endpoints and grant persistence remain outside this database review.

- **System access.** The [client credentials provider](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/authentication/OAuth2ClientCredentialsAuthenticationProvider.java#L95) checks the authenticated client and permitted grant, uses the client principal, persists an authorization and returns an access token without a refresh token. The [scope validator](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/authentication/OAuth2ClientCredentialsAuthenticationValidator.java#L67) checks a nonempty request against registered scopes. Dezhban must additionally reject empty requests and expose only active, mode-compatible assigned scopes. A machine grant still needs a durable authorization record.
- **Principal and audience.** The [authenticated client](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/authentication/OAuth2ClientAuthenticationToken.java#L103) supplies the client ID. The [JWT generator](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/token/JwtGenerator.java#L119) defaults the subject to the principal name and the audience to the client ID. At token issuance set the access token audience to the intended API. Use distinct human and machine subject namespaces, for example user UUIDs and a machine subject prefixed with `client:` plus the internal registration UUID. Carry the public client ID separately and require equivalent identity and audience checks on introspection. A machine token must never pass a human-only operation just because a client ID matches a user's identifier. Keep ID token semantics separate.
- **Two identifiers.** [RegisteredClientRepository](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/client/RegisteredClientRepository.java#L40) distinguishes public client ID lookup from internal registration ID lookup. Spring's [JDBC authorization reader](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/JdbcOAuth2AuthorizationService.java#L562) resolves the internal ID when reconstructing a grant. Removing disabled clients from every lookup could prevent investigation or revocation. Keep historical resolution separate from permission to initiate or redeem a grant.
- **Defaults matter.** [RegisteredClient.Builder](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/client/RegisteredClient.java#L530) can default a missing method to `client_secret_basic`. Its implicit public-client settings enable consent, while the standalone [ClientSettings builder](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/settings/ClientSettings.java#L107) defaults consent off. Specify both method and policy explicitly. A client requiring consent stays unavailable until a consent flow exists. Record the [token lifetimes](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/settings/TokenSettings.java#L138) and [format](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/settings/OAuth2TokenFormat.java#L40) explicitly too.
- **A read-only registry needs a deliberate secret policy.** [ClientSecretAuthenticationProvider](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/authentication/ClientSecretAuthenticationProvider.java#L118) can call the repository's save operation if the encoder requests an upgrade. Configure client secret rotation through trusted provisioning with no automatic login-time rehash. Keep the web account read-only. Verify this interaction before enabling the token endpoint. User password upgrades remain independent.
- **Client scope validation covers one side.** The [request validator](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/authentication/OAuth2AuthorizationCodeRequestAuthenticationValidator.java#L199) checks requested scopes against the client's set and validates the S256 challenge. The user's entitlement and factor checks remain Dezhban's responsibility. The proposed explicit redirect and scope requirements tighten the framework's single-callback and empty-scope behavior.
- **Mobile renewal.** The default [refresh token generator](https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/token/OAuth2RefreshTokenGenerator.java#L51) skips public clients in the authorization code flow. Adding a `refresh_token` row would not enable mobile renewal. With a five-minute JWT and the proposed direct public flow, the app may need to reopen the system browser every five minutes. A valid Dezhban session can reduce prompts, but cannot eliminate that round trip. If uninterrupted mobile use is required, review a confidential backend or a separate standards-based public-client renewal design before choosing production lifetimes. Do not embed a shared secret in the app or extend JWT lifetimes solely to hide this trade-off.

For the protocol rationale see [native app redirects and the external browser](https://www.rfc-editor.org/rfc/rfc8252#section-7.2), [PKCE](https://www.rfc-editor.org/rfc/rfc7636#section-4.2) and [OAuth security best current practice](https://www.rfc-editor.org/rfc/rfc9700#section-2.1).

## 5. Migration and approved scope

Append two release-specific XML includes to the [server master](../../dezhban-server/src/main/resources/db/changelog/db.changelog-master.xml) after Phase 09. Preserve applied changesets and checksums. Pair each changeset with separate Oracle SQL and safe rollback definitions.

1. **Access module.** Pause policy writes. Add and backfill the two ACCESS_MODE columns. Validate the existing catalog as delegated, add the unique pair and checks, validate the composite permission link before removing its old FK. Update provisioning and test fixtures that create scopes to specify a mode.
2. **Clients module.** Create the parent and keys, child tables, constraints and reverse index, then grant SELECT on the four new tables to DEZHBAN_APP. No registrations or business scopes are seeded. Grant processing and token issuance stay in the protocol phases.

Before any rollback DDL, check for client data, later grant dependencies and machine scopes. Stop if reversing would discard registrations or turn machine authority into delegated access. On an empty independent installation, reverse client grants and dependencies first, then restore the original permission FK and remove the additional keys and columns. Oracle DDL can commit implicitly. Prefer forward correction after provisioning real clients.

**Review cases.** A provider requesting a customer scope fails even if that scope has no permissions. A mobile client cannot use `client_credentials`. A provider cannot register a callback. A Sokan session cannot authorize a mobile client. A partner cannot bypass consent. Disabling a provider blocks new tokens without changing customer accounts. All existing Phase 09 user grants retain their meaning.

**Approved scope.** Four client categories, separate delegated and machine registrations, one API audience per registration, a shared typed scope catalog and the two Phase 09 amendments. The reference configuration supports a Sokan backend, a secret-authenticated provider and a future consent-based partner app. No client management UI, OIDC, device authorization or refresh settings enter this database phase.


## 6. First-party device authentication boundary

[The native device decision](../decisions/002-native-device-enrollment.md) adds a future authentication option to FIRST_PARTY_MOBILE only. Password sign-in remains in Dezhban's browser journey. A fresh password is sufficient to verify the account for a second enrollment. The new key must prove its own possession and satisfy device policy. No other client category inherits this feature. Phase 10 enables no new device grant. A future browserless grant would require explicit registry, protocol and threat-model review.
