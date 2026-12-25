package com.khesam.server.security.browser;

import com.khesam.DezhbanApplication;
import com.khesam.authentication.api.Passwords;
import com.khesam.clients.api.ClientRegistry;
import com.khesam.grants.api.GrantStore;
import com.khesam.identity.api.*;
import org.junit.jupiter.api.Test;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.core.io.ClassPathResource;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;

import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static com.khesam.clients.api.ClientCategory.FIRST_PARTY_MOBILE;
import static com.khesam.server.security.browser.AuthorizationFixture.destination;
import static org.assertj.core.api.Assertions.assertThat;

class OracleCodeIT extends HttpsCodeLab {
    private int port;

    private ConfigurableApplicationContext start() {
        return new SpringApplicationBuilder(DezhbanApplication.class).properties(signing())
                .run("--spring.datasource.url=" + url, "--server.address=127.0.0.1", "--server.port=" + port,
                        "--server.ssl.enabled=true", "--server.ssl.key-store=" + temp.resolve("https.p12").toUri(),
                        "--spring.profiles.active=authorization-code", "--dezhban.authorization.issuer=" + base);
    }

    private String reuse(Browser browser, AuthorizationFixture client) throws Exception {
        return code(browser.send(destination(browser.send(client.request(), null), "result"), null));
    }

    private void denied(String body) throws Exception {
        var result = postToken(body, null);
        assertThat(result.statusCode()).isEqualTo(400);
        assertThat(result.body()).contains("invalid_grant").doesNotContain("access_token");
    }

    @Test void passwordGrant() throws Exception {
        assertThat(url).startsWith("jdbc:oracle:thin:");
        certificate();
        try (var socket = new ServerSocket(0)) { port = socket.getLocalPort(); }
        base = "https://127.0.0.1:" + port;
        AuthorizationFixture one;
        String afterRestart;
        UUID subject;
        try (var owner = new SpringApplicationBuilder(DezhbanApplication.class)
                .run("--spring.profiles.active=migrate", "--spring.datasource.url=" + url);
             var app = start(); var browser = new Browser()) {
            var audit = owner.getBean(JdbcTemplate.class);
            var accounts = app.getBean(Accounts.class);
            String name = "0" + ThreadLocalRandom.current().nextInt(100000000, 1000000000);
            var verified = Instant.parse("2025-01-01T00:00:00Z");
            var initial = accounts.provisionMobile(new VerifiedMobileIdentity(name,
                    new PersonalDetails("Synthetic", "Person", LocalDate.of(1990, 1, 1)), "+12025550120", verified, verified));
            var user = accounts.activate(initial.id(), initial.version());
            var passwords = app.getBean(Passwords.class);
            passwords.enroll(user.id(), user.version(), PASSWORD);
            subject = user.subject();
            one = new AuthorizationFixture(audit, user.id(), FIRST_PARTY_MOBILE);
            var first = one.open(browser);
            var login = browser.send("/login", form(first, name, PASSWORD));
            String path = destination(login, "result");
            var value = code(browser.send(path, null));
            assertThat(browser.send(path, null).statusCode()).isEqualTo(409);
            var body = exchange(one, value);
            var store = app.getBean(GrantStore.class);
            var grant = store.find(value).orElseThrow().grant();
            var id = grant.id().toString();
            var status = sql("grants/status");
            // A successful login for this user cannot be relabeled as an interactive
            // login for a different client. The read-only view rejects the association.
            var unrelated = new AuthorizationFixture(audit, user.id(), FIRST_PARTY_MOBILE);
            var wrongId = app.getBean(ClientRegistry.class).active(unrelated.client).orElseThrow().id();
            var invalid = new GrantStore.Grant(UUID.randomUUID(), wrongId, unrelated.client, 1, grant.audience(),
                    grant.proof(), Set.of(unrelated.scope), grant.redirect(), grant.challenge(), grant.issued(), grant.expires());
            assertThatThrownBy(() -> store.issue(invalid, UUID.randomUUID().toString()))
                    .hasRootCauseInstanceOf(IllegalStateException.class).hasMessageContaining("Missing grant evidence");
            assertThat(audit.queryForObject(sql("grants/count"), Integer.class, invalid.id().toString())).isZero();
            var runtime = app.getBean(JdbcTemplate.class);
            var other = new AuthorizationFixture(audit, user.id(), FIRST_PARTY_MOBILE);
            for (var operation : List.of("no-delete", "no-audit", "no-change", "no-token-change")) {
                assertThatThrownBy(() -> runtime.execute(sql("grants/" + operation))).isInstanceOf(DataAccessException.class);
            }
            var guard = new ClassPathResource("db/changelog/grants/012-authorization-code/rollback/guard.sql")
                    .getContentAsString(StandardCharsets.UTF_8);
            assertThatThrownBy(() -> audit.execute(guard)).hasStackTraceContaining("ORA-20112");

            for (String malformed : List.of(body + "&code=" + value, body + "&scope=more",
                    body.replace("authorization_code", "client_credentials"), body.replace(VERIFIER, "short"),
                    body.substring(0, body.indexOf("&code_verifier")))) {
                assertThat(postToken(malformed, null).body()).contains("invalid_request");
            }
            denied(body.replace(VERIFIER, "f".repeat(43)));
            denied(body.replace(one.client, other.client));
            denied(body.replace("callback", "elsewhere"));
            assertThat(store.find(value).orElseThrow().consumed()).isFalse();
            var jti = verify(postToken(body, null), one, subject);
            assertThat(audit.queryForMap(status, id)).containsEntry("LOGIN_MODE", "INTERACTIVE")
                    .containsEntry("JTI", jti).containsEntry("SIGNING_KEY_ID", "jwt-test")
                    .containsEntry("METHOD", "PASSWORD").containsEntry("RESOURCE_AUDIENCE", "urn:test:api");
            // Invalid proofs may not revoke another client's JWT, even when the code is known.
            denied(body.replace(VERIFIER, "z".repeat(43)));
            denied(body.replace(one.client, other.client));
            denied(body.replace("callback", "elsewhere"));
            assertThat(audit.queryForMap(status, id).get("REVOCATION_REASON")).isNull();
            denied(body);
            assertThat(audit.queryForMap(status, id)).containsEntry("REVOCATION_REASON", "CODE_REUSE");

            var next = reuse(browser, one);
            var pending = store.find(next).orElseThrow().grant();
            assertThat(pending.proof().reused()).isTrue();
            assertThat(pending.proof().attempt()).isEqualTo(grant.proof().attempt());
            // Force a unique JTI collision after the conditional UPDATE. Consumption must roll back.
            Instant now = Instant.now();
            var duplicate = new GrantStore.Access(UUID.fromString(jti), "jwt-test", now, now.plusSeconds(60));
            assertThatThrownBy(() -> store.redeem(pending.id(), next, duplicate)).isInstanceOf(DataAccessException.class);
            assertThat(store.find(next).orElseThrow().consumed()).isFalse();

            var barrier = new CyclicBarrier(2);
            try (var pool = Executors.newFixedThreadPool(2)) {
                Callable<Integer> redeem = () -> {
                    barrier.await(10, TimeUnit.SECONDS);
                    var response = postToken(exchange(one, next), null);
                    if (response.statusCode() == 200) verify(response, one, subject);
                    else assertThat(response.body()).contains("invalid_grant");
                    return response.statusCode();
                };
                var a = pool.submit(redeem);
                var b = pool.submit(redeem);
                assertThat(List.of(a.get(20, TimeUnit.SECONDS), b.get(20, TimeUnit.SECONDS))).containsExactlyInAnyOrder(200, 400);
            }
            assertThat(audit.queryForMap(status, pending.id().toString())).containsEntry("LOGIN_MODE", "REUSED")
                    .containsEntry("REVOCATION_REASON", "CODE_REUSE");
            var old = reuse(browser, one);
            var oldId = store.find(old).orElseThrow().grant().id();
            // The HTTPS request still sees the original deadline until the owner releases the row.
            try (var connection = audit.getDataSource().getConnection();
                 var statement = connection.prepareStatement(sql("grants/expire"));
                 var pool = Executors.newSingleThreadExecutor()) {
                connection.setAutoCommit(false);
                statement.setString(1, oldId.toString());
                assertThat(statement.executeUpdate()).isOne();
                var waiting = pool.submit(() -> postToken(exchange(one, old), null));
                Thread.sleep(700);
                assertThat(waiting.isDone()).isFalse();
                connection.commit();
                assertThat(waiting.get(10, TimeUnit.SECONDS).body()).contains("invalid_grant");
            }
            assertThat(store.find(old).orElseThrow().consumed()).isFalse();
            cleanupRehearsal(audit, oldId.toString(), id);
            var disabled = reuse(browser, unrelated);
            unrelated.disable();
            assertThat(postToken(exchange(unrelated, disabled), null).body()).contains("invalid_client");
            var revision = reuse(browser, other);
            other.publish(1);
            denied(exchange(other, revision));
            var lost = reuse(browser, other);
            other.loseRole();
            denied(exchange(other, lost));
            afterRestart = reuse(browser, one);
        }
        try (var restarted = start()) {
            verify(postToken(exchange(one, afterRestart), null), one, subject);
            assertThat(restarted.getBean(GrantStore.class).find(afterRestart).orElseThrow().consumed()).isTrue();
        }
    }

    private void cleanupRehearsal(JdbcTemplate owner, String abandoned, String withLiveToken) throws Exception {
        // Execute the actual maintenance block in a rollback-only transaction. Never run its COMMIT here.
        var script = Files.readString(Path.of("..", "db", "oracle", "phase-12-expired-grants.sql"));
        var block = script.substring(script.indexOf("BEGIN"), script.indexOf("\n/"));
        try (var connection = owner.getDataSource().getConnection()) {
            connection.setAutoCommit(false);
            try (var age = connection.prepareStatement(sql("grants/age"));
                 var purge = connection.prepareStatement(block);
                 var count = connection.prepareStatement(sql("grants/count"))) {
                age.setString(1, abandoned);
                age.setString(2, withLiveToken);
                assertThat(age.executeUpdate()).isEqualTo(2);
                purge.execute();
                for (String id : List.of(abandoned, withLiveToken)) {
                    count.setString(1, id);
                    try (var rows = count.executeQuery()) {
                        assertThat(rows.next()).isTrue();
                        assertThat(rows.getInt(1)).isEqualTo(id.equals(abandoned) ? 0 : 1);
                    }
                }
            } finally {
                connection.rollback();
            }
        }
    }
}
