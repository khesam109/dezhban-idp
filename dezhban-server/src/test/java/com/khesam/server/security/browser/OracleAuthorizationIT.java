package com.khesam.server.security.browser;

import com.khesam.DezhbanApplication;
import com.khesam.authentication.api.Passwords;
import com.khesam.identity.api.*;
import org.junit.jupiter.api.Test;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.jdbc.core.JdbcTemplate;

import java.net.ServerSocket;
import java.time.*;
import java.util.Map;
import java.util.concurrent.ThreadLocalRandom;

import static com.khesam.clients.api.ClientCategory.FIRST_PARTY_MOBILE;
import static com.khesam.server.security.browser.AuthorizationFixture.destination;
import static org.assertj.core.api.Assertions.assertThat;

class OracleAuthorizationIT extends HttpsBrowserLab {
    @Test void delegatedBrowserJourney() throws Exception {
        assertThat(url).startsWith("jdbc:oracle:thin:");
        certificate();
        int port;
        try (var socket = new ServerSocket(0)) { port = socket.getLocalPort(); }
        base = "https://127.0.0.1:" + port;
        String target = "--spring.datasource.url=" + url;
        try (var owner = new SpringApplicationBuilder(DezhbanApplication.class)
                     .run("--spring.profiles.active=migrate", target);
             var app = new SpringApplicationBuilder(DezhbanApplication.class)
                     .properties(Map.of("server.ssl.key-store-password", secret))
                     .run(target, "--server.address=127.0.0.1", "--server.port=" + port,
                             "--server.ssl.enabled=true", "--server.ssl.key-store=" + temp.resolve("https.p12").toUri(),
                             "--spring.profiles.active=authorization-lab", "--dezhban.authorization.issuer=" + base,
                             "--dezhban.browser.max-sessions=2");
             var browser = new Browser(); var other = new Browser()) {
            var audit = owner.getBean(JdbcTemplate.class);
            var accounts = app.getBean(Accounts.class);
            String name = "0" + ThreadLocalRandom.current().nextInt(100000000, 1000000000);
            var verified = Instant.parse("2025-01-01T00:00:00Z");
            var initial = accounts.provisionMobile(new VerifiedMobileIdentity(name,
                    new PersonalDetails("Synthetic", "Person", LocalDate.of(1990, 1, 1)), "+12025550120", verified, verified));
            var user = accounts.activate(initial.id(), initial.version());
            var passwords = app.getBean(Passwords.class);
            var registration = passwords.enroll(user.id(), user.version(), PASSWORD);
            var one = new AuthorizationFixture(audit, user.id(), FIRST_PARTY_MOBILE);
            var two = new AuthorizationFixture(audit, user.id(), FIRST_PARTY_MOBILE);
            String history = sql("browser/history");

            var first = one.open(browser);
            String before = browser.cookie();
            var second = two.open(browser);
            var unrelated = one.open(other);
            assertThat(other.send("/authorization/login?flow=" + field(first, "flow"), null).statusCode()).isEqualTo(409);
            try (var excess = new Browser()) {
                assertThat(excess.send(one.request(), null).statusCode()).isEqualTo(503);
            }
            var cancel = "_csrf=" + field(unrelated, "_csrf") + "&flow=" + field(unrelated, "flow");
            assertThat(other.send("/authorization/cancel", cancel).statusCode()).isEqualTo(200);
            assertThat(other.send("/login", form(unrelated, name, PASSWORD)).statusCode()).isEqualTo(409);
            var changed = two.open(other);
            two.publish(1);
            assertThat(other.send("/login", form(changed, name, PASSWORD)).statusCode()).isEqualTo(409);
            assertThat(other.send("/login", form(second, name, PASSWORD)).statusCode()).isEqualTo(403);
            assertThat(audit.queryForList(history, user.id())).isEmpty();

            // The common form helper deliberately supplies client_id=untrusted.
            var retry = browser.send("/login", form(first, name, "wrong"));
            assertThat(retry.statusCode()).isEqualTo(401);
            assertThat(retry.body()).contains(one.client).doesNotContain(two.client, "untrusted");
            assertThat(field(retry, "flow")).isEqualTo(field(first, "flow"));
            var login = browser.send("/login", form(retry, name, PASSWORD));
            String path = destination(login, "result");
            assertThat(browser.cookie()).isNotEqualTo(before);
            assertThat(browser.send("/authorization/result?flow=" + field(second, "flow"), null).statusCode()).isEqualTo(409);
            var result = browser.send(path, null);
            assertThat(result.statusCode()).isEqualTo(200);
            assertThat(result.body()).contains("Delegation checks passed", one.client, "No code or token");
            assertThat(browser.send(path, null).statusCode()).isEqualTo(409);
            var rows = audit.queryForList(history, user.id());
            assertThat(rows).hasSize(2).allSatisfy(row -> assertThat(row.get("OAUTH_CLIENT_ID")).isEqualTo(one.client));
            assertThat(rows.getFirst().get("CORRELATION_ID")).isEqualTo(rows.getLast().get("CORRELATION_ID"));
            assertThat(rows.getFirst().get("ID")).isNotEqualTo(rows.getLast().get("ID"));
            assertThat(rows.getFirst().get("REASON_CODE")).isEqualTo("WRONG_PASSWORD");
            assertThat(rows.getLast().get("SESSION_REASON")).isEqualTo("CONTEXT_SAVED");

            // Existing evidence can satisfy a different client. No fictitious password attempt.
            String reused = destination(browser.send(two.request(), null), "result");
            assertThat(browser.send(reused, null).body()).contains("Delegation checks passed", two.client);
            String lost = destination(browser.send(two.request(), null), "result");
            two.loseRole();
            assertThat(browser.send(lost, null).statusCode()).isEqualTo(403);
            assertThat(browser.send(lost, null).statusCode()).isEqualTo(409);
            String withdrawn = destination(browser.send(one.request(), null), "result");
            one.disable();
            assertThat(browser.send(withdrawn, null).statusCode()).isEqualTo(403);
            var disabled = browser.send(one.request(), null);
            assertThat(disabled.statusCode()).isEqualTo(400);
            assertThat(disabled.headers().firstValue("location")).isEmpty();
            assertThat(audit.queryForList(history, user.id())).hasSize(2);

            var direct = other.send("/login", null);
            assertThat(other.send("/login", form(direct, name, PASSWORD)).headers().firstValue("location")).contains("/account");
            assertThat(audit.queryForList(history, user.id()).getLast().get("OAUTH_CLIENT_ID")).isNull();
            String stale = destination(browser.send(two.request(), null), "result");
            passwords.replace(user.id(), user.version(), registration.id(), registration.version(), "synthetic replacement");
            assertThat(browser.send(stale, null).statusCode()).isEqualTo(403);
        }
    }
}
