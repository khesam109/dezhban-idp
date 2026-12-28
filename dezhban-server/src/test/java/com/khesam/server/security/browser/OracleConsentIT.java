package com.khesam.server.security.browser;

import com.khesam.DezhbanApplication;
import com.khesam.authentication.api.Passwords;
import com.khesam.clients.api.ClientRegistry;
import com.khesam.grants.api.*;
import com.khesam.identity.api.*;
import org.junit.jupiter.api.Test;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.core.io.ClassPathResource;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;

import java.net.ServerSocket;
import java.net.http.HttpResponse;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;

import static com.khesam.clients.api.ClientCategory.FIRST_PARTY_MOBILE;
import static com.khesam.server.security.browser.AuthorizationFixture.destination;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.*;

class OracleConsentIT extends HttpsCodeLab {
    private String login(Browser browser, AuthorizationFixture client, String username) throws Exception {
        var login = browser.send("/login", form(client.open(browser), username, PASSWORD));
        return approval(browser.send(destination(login, "result"), null), client);
    }

    private String approval(HttpResponse<String> page, AuthorizationFixture client) {
        assertThat(page.statusCode()).as("consent page").isEqualTo(200);
        assertThat(page.body()).doesNotContain("Remember selected access");
        return reference(page) + "&decision=allow&scope=" + client.scope;
    }

    private String reference(HttpResponse<String> page) {
        return "_csrf=" + field(page, "_csrf") + "&flow=" + field(page, "flow");
    }

    private String next(Browser browser, AuthorizationFixture client) throws Exception {
        return approval(browser.send(destination(browser.send(client.request(), null), "result"), null), client);
    }

    @Test void competingDecisionsAndWithdrawal() throws Exception {
        assertThat(url).startsWith("jdbc:oracle:thin:");
        certificate();
        int port;
        try (var socket = new ServerSocket(0)) { port = socket.getLocalPort(); }
        base = "https://127.0.0.1:" + port;
        try (var owner = new SpringApplicationBuilder(DezhbanApplication.class)
                    .run("--spring.profiles.active=migrate", "--spring.datasource.url=" + url);
             var app = new SpringApplicationBuilder(DezhbanApplication.class).properties(signing())
                    .run("--spring.datasource.url=" + url, "--server.address=127.0.0.1", "--server.port=" + port,
                            "--server.ssl.enabled=true", "--server.ssl.key-store=" + temp.resolve("https.p12").toUri(),
                            "--spring.profiles.active=authorization-code,token-lifecycle,authorization-consent",
                            "--dezhban.authorization.issuer=" + base);
             var a = new Browser(); var b = new Browser(); var pool = Executors.newFixedThreadPool(2)) {
            var audit = owner.getBean(JdbcTemplate.class);
            var accounts = app.getBean(Accounts.class);
            String name = "0" + ThreadLocalRandom.current().nextInt(100000000, 1000000000);
            var verified = Instant.parse("2025-01-01T00:00:00Z");
            var initial = accounts.provisionMobile(new VerifiedMobileIdentity(name,
                    new PersonalDetails("Synthetic", "Person", LocalDate.of(1990, 1, 1)), "+12025550120", verified, verified));
            var user = accounts.activate(initial.id(), initial.version());
            app.getBean(Passwords.class).enroll(user.id(), user.version(), PASSWORD);
            var client = new AuthorizationFixture(audit, user.id(), FIRST_PARTY_MOBILE);
            client.requireConsent();
            var registry = app.getBean(ClientRegistry.class);
            var registration = registry.active(client.client).orElseThrow();
            var pair = new ConsentStore.Pair(user.subject(), registration.id());
            var consents = app.getBean(ConsentStore.class);
            var grants = app.getBean(GrantStore.class);
            String one = login(a, client, name), two = login(b, client, name);
            assertThat(consents.latest(pair)).isEmpty();
            var start = new CyclicBarrier(2);
            var left = pool.submit(() -> { start.await(10, TimeUnit.SECONDS); return a.send("/authorization/consent", one); });
            var right = pool.submit(() -> { start.await(10, TimeUnit.SECONDS); return b.send("/authorization/consent", two); });
            var responses = List.of(left.get(), right.get());
            assertThat(responses).extracting(HttpResponse::statusCode).containsExactlyInAnyOrder(303, 409);
            var value = code(responses.stream().filter(r -> r.statusCode() == 303).findFirst().orElseThrow());
            var grant = grants.find(value).orElseThrow().grant();
            var last = consents.latest(pair).orElseThrow();
            assertThat(last.version()).isOne();
            assertThat(last.rememberUntil()).isNull();

            // Force a duplicate grant after appending a decision. Neither row nor version may survive.
            var request = new ConsentStore.Request(pair, grant.proof().attempt(), 1, last.terms(), Instant.now().plusSeconds(60));
            var approval = new ConsentStore.Approval(request, grant.scopes(), false, null);
            assertThatThrownBy(() -> consents.issue(approval, grant, value, () -> true)).isInstanceOf(DataAccessException.class);
            assertThat(consents.latest(pair)).contains(last);
            var jti = verify(postToken(exchange(client, value), null), client, user.subject());
            var tokens = app.getBean(TokenLifecycle.class);
            assertThat(tokens.find(UUID.fromString(jti)).orElseThrow().consentValid()).isTrue();

            String old = reference(a.send("/authorization/consents", null));
            var pending = code(b.send("/authorization/consent", next(b, client)));
            assertThat(a.send("/authorization/disconnect", old).statusCode()).isEqualTo(409);
            String disconnect = reference(a.send("/authorization/consents", null));
            var race = new CyclicBarrier(2);
            var revoke = pool.submit(() -> {
                race.await(10, TimeUnit.SECONDS);
                return a.send("/authorization/disconnect", disconnect);
            });
            var exchange = pool.submit(() -> {
                race.await(10, TimeUnit.SECONDS);
                return postToken(exchange(client, pending), null);
            });
            assertThat(revoke.get().statusCode()).isEqualTo(303);
            var result = exchange.get();
            if (result.statusCode() == 200) {
                var raced = verify(result, client, user.subject());
                assertThat(tokens.find(UUID.fromString(raced)).orElseThrow().consentValid()).isFalse();
            } else assertThat(result.body()).contains("invalid_grant");
            assertThat(tokens.find(UUID.fromString(jti)).orElseThrow().consentValid()).isFalse();
            consents.disconnect(pair, grant.proof().attempt(), 2, "disconnect-v1");
            assertThat(consents.latest(pair).orElseThrow().version()).isEqualTo(3);
            var stale = next(a, client);
            audit.update(sql("grants/change-scope"), client.scope);
            assertThat(a.send("/authorization/consent", stale).statusCode()).isEqualTo(409);
            var changed = code(a.send("/authorization/consent", next(a, client)));
            audit.update(sql("grants/change-scope"), client.scope);
            assertThat(postToken(exchange(client, changed), null).body()).contains("invalid_grant");

            // Two different browser sessions present the same pair version. Either ordering is
            // legitimate, but a stale withdrawal must never invalidate a newer approval.
            String approveAgain = next(b, client);
            String withdrawAgain = reference(a.send("/authorization/consents", null));
            var competing = new CyclicBarrier(2);
            var allow = pool.submit(() -> {
                competing.await(10, TimeUnit.SECONDS);
                return b.send("/authorization/consent", approveAgain).statusCode();
            });
            var remove = pool.submit(() -> {
                competing.await(10, TimeUnit.SECONDS);
                return a.send("/authorization/disconnect", withdrawAgain).statusCode();
            });
            assertThat(List.of(allow.get(), remove.get())).containsExactlyInAnyOrder(303, 409);
            assertThat(consents.latest(pair).orElseThrow().version()).isEqualTo(5);
            code(a.send("/authorization/consent", next(a, client)));
            var revokedPermission = next(b, client);
            client.loseRole();
            assertThat(b.send("/authorization/consent", revokedPermission).statusCode()).isEqualTo(409);
            new com.khesam.clients.provisioning.ClientPublisher(audit.getDataSource(), Clock.systemUTC())
                    .withdraw(registration.id(), registration.version(),
                            com.khesam.clients.provisioning.ClientPublisher.Withdrawal.RETIRED);
            assertThat(registry.active(client.client)).isEmpty();
            String retired = reference(a.send("/authorization/consents", null));
            assertThat(a.send("/authorization/disconnect", retired).statusCode()).isEqualTo(303);
            assertThat(consents.latest(pair).orElseThrow().connected()).isFalse();

            var runtime = app.getBean(JdbcTemplate.class);
            for (String action : List.of("no-consent-delete", "no-consent-edit"))
                assertThatThrownBy(() -> runtime.execute(sql("grants/" + action))).isInstanceOf(DataAccessException.class);
            var guard = new ClassPathResource("db/changelog/grants/015-consent/rollback/guard.sql").getContentAsString(UTF_8);
            assertThatThrownBy(() -> audit.execute(guard)).hasStackTraceContaining("ORA-20150");
        }
    }
}
