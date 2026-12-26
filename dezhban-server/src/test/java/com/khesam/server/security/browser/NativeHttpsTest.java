package com.khesam.server.security.browser;

import com.khesam.DezhbanApplication;
import com.khesam.access.api.*;
import com.khesam.authentication.api.Passwords;
import com.khesam.clients.api.*;
import com.khesam.clients.security.DezhbanRegisteredClients;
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
import java.time.Duration;
import java.util.*;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;

class NativeHttpsTest extends NativeLab {
    private static final UUID CLIENT = UUID.fromString("12345678-2000-4000-8000-012345678901");
    private static final UUID SUBJECT = UUID.fromString("12345678-1000-4000-8000-012345678901");
    private static final String CALLBACK = AuthorizationFixture.CALLBACK;

    // Oracle-specific collation and access queries are covered by OracleNativeIT.
    @TestConfiguration(proxyBeanMethods = false)
    static class Local {
        @Bean @Primary AccessPolicy permissions() {
            return (id, subject, at) -> id == 1 && subject.equals(SUBJECT)
                    ? new EffectiveAccess(Set.of("READ"), Set.of("read")) : EffectiveAccess.NONE;
        }
        @Bean @Primary ClientRegistry policy() {
            return new ClientRegistry() {
                public Optional<ClientPolicy> active(String id) {
                    if (!"mobile".equals(id)) return Optional.empty();
                    return Optional.of(new ClientPolicy(CLIENT, id, ClientCategory.FIRST_PARTY_MOBILE,
                            "urn:test:api", null, 1, Set.of(CALLBACK), Set.of("read"), true));
                }
                public Optional<Identity> identify(UUID id) { return Optional.empty(); }
            };
        }
        @Bean @Primary RegisteredClientRepository registrations() {
            return new InMemoryRegisteredClientRepository(RegisteredClient.withId(CLIENT.toString()).clientId("mobile")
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

    private void schema(JdbcTemplate jdbc) throws Exception {
        for (String file : List.of("identity/002-accounts/sql/03-end-user", "authentication/004-authenticators/sql/01-authenticator-seq",
                "authentication/004-authenticators/sql/02-authenticator", "authentication/005-passwords/sql/02-password",
                "authentication/005-passwords/sql/04-guard", "authentication/005-passwords/sql/06-attempt",
                "authentication/006-browser/sql/01-result", "clients/010-clients/sql/01-client",
                "authentication/010a-device/sql/01-tables", "authentication/010a-device/sql/05-password-view",
                "grants/012-authorization-code/sql/01-tables", "grants/012-authorization-code/sql/04-evidence",
                "grants/012a-native/sql/02-table", "native/local", "grants/012a-native/sql/05-evidence")) {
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
                        "--spring.profiles.active=authorization-code,native-oauth", "--dezhban.authorization.issuer=" + base,
                        "--spring.datasource.url=jdbc:h2:mem:native;MODE=Oracle;INIT=CREATE SCHEMA IF NOT EXISTS DEZHBAN",
                        "--spring.datasource.password=", "--spring.datasource.hikari.connection-init-sql=",
                        "--spring.jpa.hibernate.ddl-auto=none")) {
            var jdbc = app.getBean(JdbcTemplate.class);
            schema(jdbc);
            app.getBean(Passwords.class).enroll(1, 0, PASSWORD);
            exercise("0123456789", SUBJECT, "mobile", "read");
            var counts = jdbc.queryForMap(new ClassPathResource("native/counts.sql").getContentAsString(UTF_8));
            assertThat(counts).containsEntry("NATIVE_GRANTS", 1L).containsEntry("BROWSER_CODES", 1L)
                    .containsEntry("SAVED_SESSIONS", 1L).containsEntry("TOKENS", 2L)
                    .containsEntry("DEVICE_FAILURES", 1L).containsEntry("DEVICE_SUCCESSES", 1L);
        }
    }
}
