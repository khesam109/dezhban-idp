package com.khesam.server.security.browser;

import com.khesam.DezhbanApplication;
import com.khesam.access.api.*;
import com.khesam.authentication.api.Passwords;
import com.khesam.clients.api.*;
import com.khesam.clients.provisioning.IntrospectorPublisher;
import com.khesam.clients.security.DezhbanRegisteredClients;
import com.khesam.grants.api.GrantStore;
import com.khesam.grants.api.TokenLifecycle;
import com.khesam.grants.operations.GrantRevoker;
import com.khesam.server.security.authorization.TokenActivity;
import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jwt.*;

import org.junit.jupiter.api.Test;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.*;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.oauth2.core.*;
import org.springframework.security.oauth2.server.authorization.client.*;
import org.springframework.security.oauth2.server.authorization.settings.*;

import java.net.ServerSocket;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.time.*;
import java.util.*;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;

class NativeHttpsTest extends NativeLab {
    private static final String PANEL = "12345678-2000-4000-8000-012345678902";
    private static final String PANEL_SECRET = UUID.randomUUID().toString();
    private static final UUID CLIENT = UUID.fromString("12345678-2000-4000-8000-012345678901");
    private static final UUID SUBJECT = UUID.fromString("12345678-1000-4000-8000-012345678901");
    private static final String CALLBACK = AuthorizationFixture.CALLBACK;

    // Oracle-specific collation and access queries are covered by OracleNativeIT.
    @TestConfiguration(proxyBeanMethods = false)
    static class Local {
        boolean allowed = true;
        long revision = 1;
        Instant cutoff;

        @Bean @Primary AccessPolicy permissions() {
            return (id, subject, at) -> allowed && id == 1 && subject.equals(SUBJECT)
                    ? new EffectiveAccess(Set.of("READ"), Set.of("read")) : EffectiveAccess.NONE;
        }
        @Bean @Primary ClientRegistry policy() {
            return new ClientRegistry() {
                public Optional<ClientPolicy> active(String id) {
                    if (!"mobile".equals(id)) return Optional.empty();
                    return Optional.of(new ClientPolicy(CLIENT, id, ClientCategory.FIRST_PARTY_MOBILE,
                            "urn:test:api", cutoff, revision, Set.of(CALLBACK), Set.of("read"), true));
                }
                public Optional<Identity> identify(UUID id) { return Optional.empty(); }
            };
        }
        @Bean @Primary RegisteredClientRepository registrations() {
            var panel = RegisteredClient.withId(PANEL).clientId("panel")
                    .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                    .clientSecret("{bcrypt}" + new org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder(12)
                            .encode(PANEL_SECRET)).clientSecretExpiresAt(Instant.now().plusSeconds(600))
                    .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE).scope("read").redirectUri(CALLBACK)
                    .clientSettings(ClientSettings.builder().requireProofKey(true)
                            .setting(DezhbanRegisteredClients.REVISION, 1L)
                            .setting(DezhbanRegisteredClients.CATEGORY, "SOKAN").build()).build();
            return new InMemoryRegisteredClientRepository(panel, RegisteredClient.withId(CLIENT.toString()).clientId("mobile")
                    .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
                    .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                    .authorizationGrantType(new AuthorizationGrantType(ClientPolicy.NATIVE_GRANT))
                    .scope("read").redirectUri(CALLBACK)
                    .clientSettings(ClientSettings.builder().requireProofKey(true)
                            .setting(DezhbanRegisteredClients.REVISION, 1L)
                            .setting(DezhbanRegisteredClients.CATEGORY, "FIRST_PARTY_MOBILE").build())
                    .tokenSettings(TokenSettings.builder().accessTokenTimeToLive(Duration.ofMinutes(5)).build()).build());
        }
    }

    static void schema(JdbcTemplate jdbc) throws Exception {
        for (String file : List.of("identity/002-accounts/sql/03-end-user", "authentication/004-authenticators/sql/01-authenticator-seq",
                "authentication/004-authenticators/sql/02-authenticator", "authentication/005-passwords/sql/02-password",
                "authentication/005-passwords/sql/04-guard", "authentication/005-passwords/sql/06-attempt",
                "authentication/006-browser/sql/01-result", "clients/010-clients/sql/01-client",
                "authentication/010a-device/sql/01-tables", "authentication/010a-device/sql/05-password-view",
                "grants/012-authorization-code/sql/01-tables", "grants/012-authorization-code/sql/04-evidence",
                "grants/012a-native/sql/02-table", "clients/013-introspectors/sql/01-table",
                "clients/013-introspectors/sql/03-client-ids", "grants/013-lifecycle/sql/01-table", "grants/015-consent/sql/01-tables",
                "grants/015-consent/sql/03-link", "grants/016a-refresh/sql/01-tables",
                "grants/016a-refresh/sql/04-generation", "grants/016c-dpop/sql/01-columns", "clients/010-clients/sql/03-grant", "access/009-access/sql/05-oauth-scope", "native/local",
                "grants/012a-native/sql/05-evidence", "grants/015-consent/sql/06-views")) {
            var path = (file.startsWith("native/") ? "" : "db/changelog/") + file + ".sql";
            var sql = new ClassPathResource(path).getContentAsString(UTF_8).replace("WITH READ ONLY", "");
            for (String statement : sql.split(";")) if (!statement.isBlank()) jdbc.execute(statement);
        }
    }

    @Test void passwordToEnrollmentToBrowserlessJwt() throws Exception {
        certificate();
        int port;
        try (var socket = new ServerSocket(0)) { port = socket.getLocalPort(); }
        base = "https://127.0.0.1:" + port;
        try (var app = new SpringApplicationBuilder(DezhbanApplication.class, Android.class, Local.class).properties(signing())
                .run("--server.address=127.0.0.1", "--server.port=" + port, "--server.ssl.enabled=true",
                        "--server.ssl.key-store=" + temp.resolve("https.p12").toUri(),
                        "--spring.profiles.active=authorization-code,native-oauth,token-lifecycle",
                        "--dezhban.lifecycle.client-revocation=true", "--dezhban.authorization.issuer=" + base,
                        "--spring.datasource.url=jdbc:h2:mem:native;MODE=Oracle;INIT=CREATE SCHEMA IF NOT EXISTS DEZHBAN",
                        "--spring.datasource.password=", "--spring.datasource.hikari.connection-init-sql=",
                        "--spring.jpa.hibernate.ddl-auto=none")) {
            var jdbc = app.getBean(JdbcTemplate.class);
            schema(jdbc);
            app.getBean(Passwords.class).enroll(1, 0, PASSWORD);
            var tokens = exercise("0123456789", SUBJECT, "mobile", "read");
            var counts = jdbc.queryForMap(new ClassPathResource("native/counts.sql").getContentAsString(UTF_8));
            assertThat(counts).containsEntry("NATIVE_GRANTS", 1L).containsEntry("BROWSER_CODES", 1L)
                    .containsEntry("SAVED_SESSIONS", 1L).containsEntry("TOKENS", 2L)
                    .containsEntry("DEVICE_FAILURES", 1L).containsEntry("DEVICE_SUCCESSES", 1L);
            var store = app.getBean(GrantStore.class);
            jdbc.execute(new ClassPathResource("native/block-audit.sql").getContentAsString(UTF_8));
            raceRedemption(jdbc, store, app.getBean(TokenLifecycle.class), tokens, true);
            currentPolicy(jdbc, app.getBean(Local.class), app.getBean(TokenActivity.class), tokens);
            confidentialWithdrawal(jdbc, store, tokens);
            lifecycle(jdbc, tokens, "mobile", "read", SUBJECT);
            var pending = pending("0123456789", SUBJECT, "mobile", "read");
            var jti = verify(pending.browserToken(), "mobile", "read", SUBJECT);
            var grant = jdbc.queryForObject(sql("grants/by-jti"), String.class, jti);
            assertThat(jdbc.update(new ClassPathResource("native/expire-token.sql").getContentAsString(UTF_8), grant)).isOne();
            assertThat(new GrantRevoker(jdbc.getDataSource()).revoke(UUID.fromString(grant), UUID.randomUUID(),
                    GrantRevoker.Reason.USER_REQUEST)).isEqualTo(GrantRevoker.Result.REVOKED);
            assertThat(nativePost("confirm", pending.confirmation()).statusCode()).isEqualTo(400);
        }
    }

    private void currentPolicy(JdbcTemplate jdbc, Local policy, TokenActivity activity, Tokens tokens) throws Exception {
        var jwt = new tools.jackson.databind.json.JsonMapper().readTree(tokens.device().body()).get("access_token").asString();
        var original = activity.inspect(jwt, "urn:test:api").orElseThrow();
        policy.allowed = false;
        assertThat(activity.inspect(jwt, "urn:test:api")).isEmpty();
        policy.allowed = true;
        policy.revision++;
        assertThat(activity.inspect(jwt, "urn:test:api")).isEmpty();
        policy.revision--;
        policy.cutoff = original.proof().authenticatedAt().plusNanos(1);
        assertThat(activity.inspect(jwt, "urn:test:api")).isEmpty();
        policy.cutoff = original.proof().authenticatedAt();
        assertThat(activity.inspect(jwt, "urn:test:api")).contains(original);
        policy.cutoff = null;
        var version = new ClassPathResource("native/device-version.sql").getContentAsString(UTF_8);
        assertThat(jdbc.update(version, 1)).isOne();
        assertThat(activity.inspect(jwt, "urn:test:api")).isEmpty();
        assertThat(jdbc.update(version, -1)).isOne();
    }

    private void confidentialWithdrawal(JdbcTemplate jdbc, GrantStore store, Tokens tokens) throws Exception {
        var basic = "panel:" + PANEL_SECRET;
        var mobile = new tools.jackson.databind.json.JsonMapper().readTree(tokens.browser().body());
        assertThat(postOAuth("revoke", "token=" + mobile.get("access_token").asString(), basic).statusCode()).isEqualTo(401);
        assertThat(postOAuth("revoke", "token=unknown", basic).statusCode()).isEqualTo(200);
        for (var statement : new ClassPathResource("native/sokan.sql").getContentAsString(UTF_8).split(";"))
            if (!statement.isBlank()) jdbc.execute(statement);
        var now = Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS);
        var user = UUID.fromString("12345678-1000-4000-8000-012345678902");
        var proof = new GrantStore.Proof(user, 2, 5000, "HARDWARE_TOKEN",
                UUID.fromString("12345678-3000-4000-8000-012345678902"),
                UUID.fromString("12345678-4000-4000-8000-012345678902"), now, false);
        var id = UUID.randomUUID();
        var code = UUID.randomUUID().toString();
        store.issue(new GrantStore.Grant(id, UUID.fromString(PANEL), "panel", 1, "urn:test:api", proof,
                Set.of("read"), CALLBACK, "A".repeat(43), now, now.plusSeconds(90)), code);
        var token = new GrantStore.Access(UUID.randomUUID(), "jwt-test", now, now.plusSeconds(300));
        assertThat(store.redeem(id, code, token)).isTrue();
        var jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(token.keyId())
                .type(new JOSEObjectType("at+jwt")).build(), new JWTClaimsSet.Builder()
                .issuer(base).subject(user.toString()).audience("urn:test:api").jwtID(token.jti().toString())
                .issueTime(Date.from(now)).expirationTime(Date.from(token.expires()))
                .claim("client_id", "panel").claim("scope", "read").build());
        var keyStore = KeyStore.getInstance(temp.resolve("signing.p12").toFile(), secret.toCharArray());
        jwt.sign(new RSASSASigner((PrivateKey) keyStore.getKey(token.keyId(), secret.toCharArray())));
        // This profile deliberately has no certificate status provider. Never turn its absence
        // into a successful introspection response or block the issuing client's withdrawal.
        var publisher = new IntrospectorPublisher(jdbc.getDataSource());
        var basicApi = "rs-panel:" + publisher.provision("rs-panel", "urn:test:api", now.plusSeconds(600));
        var unavailable = postOAuth("introspect", "token=" + jwt.serialize(), basicApi);
        assertThat(unavailable.statusCode()).isEqualTo(503);
        assertThat(unavailable.body()).isEqualTo("{\"error\":\"temporarily_unavailable\"}");
        for (int retry = 0; retry < 2; retry++) {
            var response = postOAuth("revoke", "token=" + jwt.serialize(), basic);
            assertThat(response.statusCode()).isEqualTo(200);
            assertThat(response.body()).isEmpty();
        }
        assertThat(postOAuth("introspect", "token=" + jwt.serialize(), basicApi).body()).isEqualTo("{\"active\":false}");
        assertThat(publisher.disable("rs-panel")).isTrue();
        assertThat(jdbc.queryForObject(new ClassPathResource("native/client-reason.sql").getContentAsString(UTF_8),
                String.class, id.toString())).isEqualTo("CLIENT_REQUEST");
    }
}
