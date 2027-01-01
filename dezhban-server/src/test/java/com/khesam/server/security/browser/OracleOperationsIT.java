package com.khesam.server.security.browser;

import com.khesam.DezhbanApplication;
import com.khesam.authentication.api.Passwords;
import com.khesam.clients.provisioning.IntrospectorPublisher;
import com.khesam.identity.api.*;
import org.junit.jupiter.api.Test;
import org.springframework.boot.availability.*;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.jdbc.core.JdbcTemplate;
import tools.jackson.databind.json.JsonMapper;

import javax.net.ssl.*;
import javax.sql.DataSource;
import java.io.IOException;
import java.net.URI;
import java.net.http.*;
import java.nio.file.*;
import java.security.KeyStore;
import java.time.*;
import java.util.*;
import java.util.concurrent.ThreadLocalRandom;

import static com.khesam.clients.api.ClientCategory.FIRST_PARTY_MOBILE;
import static org.assertj.core.api.Assertions.*;

class OracleOperationsIT extends HttpsCodeLab {
    private static final String LIVE = "/actuator/health/liveness";
    private static final String READY = "/actuator/health/readiness";
    private static final String METRICS = "/actuator/prometheus";
    private String management;

    private KeyStore certificate(String alias) throws Exception {
        var path = temp.resolve(alias + ".p12");
        var builder = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "keytool").toString(),
                "-genkeypair", "-keystore", path.toString(), "-storetype", "PKCS12", "-storepass:env", "TEST_SECRET",
                "-alias", alias, "-keyalg", "EC", "-dname", "CN=" + alias, "-ext", "SAN=IP:127.0.0.1", "-validity", "2");
        builder.environment().put("TEST_SECRET", secret);
        assertThat(builder.inheritIO().start().waitFor()).isZero();
        return KeyStore.getInstance(path.toFile(), secret.toCharArray());
    }

    private HttpClient agent(KeyStore server, KeyStore credential) throws Exception {
        var trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        trust.init(server);
        var keys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        if (credential != null) keys.init(credential, secret.toCharArray());
        var context = SSLContext.getInstance("TLS");
        context.init(credential == null ? null : keys.getKeyManagers(), trust.getTrustManagers(), null);
        return HttpClient.newBuilder().sslContext(context).build();
    }

    private ConfigurableApplicationContext start() throws Exception {
        int port = freePort();
        base = "https://127.0.0.1:" + port;
        int local;
        do { local = freePort(); } while (local == port);
        management = "https://127.0.0.1:" + local;
        var properties = new HashMap<>(signing());
        properties.put("management.server.ssl.key-store-password", secret);
        properties.put("management.server.ssl.trust-store-password", secret);
        return new SpringApplicationBuilder(DezhbanApplication.class).properties(properties)
                .run("--spring.datasource.url=" + url, "--server.address=127.0.0.1", "--server.port=" + port,
                        "--spring.datasource.hikari.maximum-pool-size=2", "--spring.datasource.hikari.connection-timeout=2000",
                        "--server.ssl.enabled=true", "--server.ssl.key-store=" + temp.resolve("https.p12").toUri(),
                        "--management.server.port=" + local,
                        "--management.server.ssl.key-store=" + temp.resolve("ops.p12").toUri(),
                        "--management.server.ssl.trust-store=" + temp.resolve("trusted.p12").toUri(),
                        "--dezhban.audit.emergency-directory=" + Files.createDirectory(temp.resolve("emergency")),
                        "--dezhban.audit.restricted-directory=" + Files.createDirectory(temp.resolve("restricted")),
                        "--spring.profiles.active=authorization-code,token-lifecycle,operations",
                        "--dezhban.authorization.issuer=" + base);
    }

    private HttpResponse<String> send(HttpClient agent, String method, String path, String... headers) throws Exception {
        var builder = HttpRequest.newBuilder(URI.create(management + path)).timeout(Duration.ofSeconds(5))
                .method(method, HttpRequest.BodyPublishers.noBody());
        if (headers.length > 0) builder.headers(headers);
        var response = agent.send(builder.build(), HttpResponse.BodyHandlers.ofString());
        assertThat(response.headers().firstValue("set-cookie")).isEmpty();
        assertThat(response.headers().firstValue("location")).isEmpty();
        return response;
    }

    private void awaitReady(HttpClient agent, int status) throws Exception {
        Instant until = Instant.now().plusSeconds(24);
        do {
            var response = send(agent, "GET", READY);
            if (response.statusCode() == status) {
                assertThat(response.body()).matches("\\{\"status\":\"(UP|DOWN|OUT_OF_SERVICE)\"\\}");
                return;
            }
            assertThat(response.statusCode()).isIn(200, 503);
            Thread.sleep(200);
        } while (Instant.now().isBefore(until));
        fail("Readiness did not transition to " + status);
    }

    @Test void privateListenerAndOracleRecovery() throws Exception {
        assertThat(url).startsWith("jdbc:oracle:thin:");
        certificate();
        var ops = certificate("ops");
        var keys = certificate("agent");
        var trust = KeyStore.getInstance("PKCS12");
        trust.load(null, null);
        trust.setCertificateEntry("agent", keys.getCertificate("agent"));
        try (var file = Files.newOutputStream(temp.resolve("trusted.p12"))) { trust.store(file, secret.toCharArray()); }
        try (var owner = new SpringApplicationBuilder(DezhbanApplication.class)
                .run("--spring.profiles.active=migrate", "--spring.datasource.url=" + url);
             var app = start(); var browser = new Browser(); var agent = agent(ops, keys);
             var none = agent(ops, null); var other = agent(ops, certificate("other"))) {
            for (var denied : List.of(none, other))
                assertThatThrownBy(() -> send(denied, "GET", LIVE)).isInstanceOf(IOException.class);
            for (String path : List.of(LIVE, READY, METRICS, "/actuator/health", "/actuator")) {
                var response = browser.send(path, null);
                assertThat(response.statusCode()).isEqualTo(403);
                assertThat(response.headers().firstValue("set-cookie")).isEmpty();
            }
            var live = send(agent, "GET", LIVE);
            assertThat(live.statusCode()).isEqualTo(200);
            assertThat(live.body()).isEqualTo("{\"status\":\"UP\"}");
            assertThat(live.headers().firstValue("cache-control")).hasValueSatisfying(v -> assertThat(v).contains("no-store"));
            awaitReady(agent, 200);
            AvailabilityChangeEvent.publish(app, ReadinessState.REFUSING_TRAFFIC);
            awaitReady(agent, 503);
            assertThat(send(agent, "GET", LIVE).statusCode()).isEqualTo(200);
            AvailabilityChangeEvent.publish(app, ReadinessState.ACCEPTING_TRAFFIC);
            awaitReady(agent, 200);
            for (String path : List.of("/login", "/oauth2/token", "/admin/clients", "/actuator", "/actuator/health",
                    "/actuator/health/readiness/oracleReadiness", "/actuator/env", "/actuator/metrics", "/actuator/loggers",
                    "/actuator/heapdump", READY + "?showDetails=always", "/actuator/%68ealth/liveness")) {
                assertThat(send(agent, "GET", path, "X-Forwarded-Port", "443").statusCode()).as(path).isIn(400, 403, 404);
            }
            for (String method : List.of("HEAD", "POST", "PUT"))
                assertThat(send(agent, method, LIVE).statusCode()).isEqualTo(403);
            for (String header : List.of("Cookie", "Authorization"))
                assertThat(send(agent, "GET", METRICS, header, "secret-canary").statusCode()).isEqualTo(403);

            var audit = owner.getBean(JdbcTemplate.class);
            var id = "rs-" + UUID.randomUUID();
            var api = id + ":" + new IntrospectorPublisher(audit.getDataSource())
                    .provision(id, "urn:test:api", Instant.now().plusSeconds(600));
            String username = "0" + ThreadLocalRandom.current().nextInt(100000000, 1000000000);
            var accounts = app.getBean(Accounts.class);
            var verified = Instant.parse("2025-01-01T00:00:00Z");
            var initial = accounts.provisionMobile(new VerifiedMobileIdentity(username,
                    new PersonalDetails("Synthetic", "Person", LocalDate.of(1990, 1, 1)), "+12025550120", verified, verified));
            var user = accounts.activate(initial.id(), initial.version());
            app.getBean(Passwords.class).enroll(user.id(), user.version(), PASSWORD);
            var client = new AuthorizationFixture(audit, user.id(), FIRST_PARTY_MOBILE);
            var page = client.open(browser);
            var login = browser.send("/login", form(page, username, PASSWORD));
            var code = code(browser.send(AuthorizationFixture.destination(login, "result"), null));
            var issued = postToken(exchange(client, code), null);
            var jwt = new JsonMapper().readTree(issued.body()).get("access_token").asString();
            assertThat(postOAuth("introspect", "token=" + jwt, api).body()).contains("\"active\":true");
            assertThat(postOAuth("introspect", "token=invalid-canary", api).body()).contains("\"active\":false");
            assertThat(postOAuth("introspect", "token=invalid-canary", null).statusCode()).isEqualTo(401);
            var scrape = send(agent, "GET", METRICS);
            assertThat(scrape.statusCode()).isEqualTo(200);
            assertThat(scrape.headers().firstValue("cache-control")).hasValueSatisfying(v -> assertThat(v).contains("no-store"));
            assertThat(scrape.body()).contains("dezhban_issuer_ready 1", "dezhban_audit_failures_total",
                    "dezhban_sessions_active", "dezhban_sessions_limit", "dezhban_heap_bytes",
                    "dezhban_connections_active", "dezhban_signing_remaining_seconds", "dezhban_oracle_ready 1",
                    "decision=\"active\"", "decision=\"inactive\"", "operation=\"LOGIN\"", "operation=\"TOKEN\"",
                    "outcome=\"REJECTED\"", "dezhban_requests_seconds_bucket")
                    .containsPattern("dezhban_requests_seconds_count\\{operation=\"LOGIN\",outcome=\"SUCCESS\"[,]?\\} 1")
                    .doesNotContain("http_server_requests", "secret-canary", "invalid-canary", username, client.client,
                            id, jwt, user.subject().toString(), browser.cookie(), "/oauth2", "jdbc:");
            for (String line : scrape.body().lines().toList()) {
                if (!line.isBlank() && !line.startsWith("#")) {
                    assertThat(line).containsPattern("^(dezhban_|jvm_gc_pause_)");
                }
            }
            var pool = app.getBean(DataSource.class);
            try (var first = pool.getConnection(); var second = pool.getConnection()) {
                awaitReady(agent, 503);
                assertThat(send(agent, "GET", LIVE).statusCode()).isEqualTo(200);
                assertThat(postOAuth("introspect", "token=" + jwt, api).statusCode()).isEqualTo(503);
            }
            awaitReady(agent, 200);
            assertThat(postOAuth("introspect", "token=" + jwt, api).body()).contains("\"active\":true");
        }
    }
}
