package com.khesam.server.security.browser;

import com.khesam.DezhbanApplication;
import com.khesam.authentication.api.*;
import com.khesam.clients.api.ClientCategory;
import com.khesam.identity.api.*;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.jdbc.core.JdbcTemplate;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.net.ServerSocket;
import java.net.http.HttpResponse;
import java.time.*;
import java.util.*;
import java.util.concurrent.ThreadLocalRandom;

import static org.assertj.core.api.Assertions.assertThat;

class OracleWebAuthnIT extends HttpsCodeLab {
    private static final JsonMapper JSON = new JsonMapper();
    private static final int VERIFIED = 5;

    private JsonNode options(Browser browser, String path, String form) throws Exception {
        var result = browser.send("/webauthn/" + path, form);
        assertThat(result.statusCode()).as(path).isEqualTo(200);
        return JSON.readTree(result.body());
    }

    private String loginFields(HttpResponse<String> page) {
        return "_csrf=" + field(page, "_csrf") + "&flow=" + field(page, "flow");
    }

    private int enroll(Browser browser, String csrf, TestAuthenticator.Device device) throws Exception {
        var creation = options(browser, "register", csrf);
        var confirmation = options(browser, "verify", csrf + device.create(creation, VERIFIED));
        assertThat(confirmation.get("allowId").asString()).isEqualTo(TestAuthenticator.enc(device.id));
        return browser.send("/webauthn/confirm", csrf + device.assertion(confirmation, VERIFIED, 1)).statusCode();
    }

    @ParameterizedTest @ValueSource(booleans = {false, true})
    void deviceLifecycleOverHttps(boolean issuing) throws Exception {
        assertThat(url).startsWith("jdbc:oracle:thin:");
        certificate();
        int port;
        try (var socket = new ServerSocket(0)) { port = socket.getLocalPort(); }
        base = "https://127.0.0.1:" + port;
        var issuer = new TestAuthenticator(temp, base);
        var first = issuer.new Device();
        var second = issuer.new Device();
        String batch = HexFormat.of().formatHex(TestAuthenticator.hash(issuer.batch));
        try (var owner = new SpringApplicationBuilder(DezhbanApplication.class)
                .run("--spring.profiles.active=migrate", "--spring.datasource.url=" + url);
             var app = new SpringApplicationBuilder(DezhbanApplication.class)
                .properties(signing())
                .run("--spring.datasource.url=" + url, "--server.address=127.0.0.1", "--server.port=" + port,
                        "--spring.profiles.active=webauthn," + (issuing ? "authorization-code" : "authorization-lab"), "--dezhban.authorization.issuer=" + base, "--server.ssl.enabled=true",
                        "--server.ssl.key-store=" + temp.resolve("https.p12").toUri(),
                        "--dezhban.webauthn.origin=" + base, "--dezhban.webauthn.rp-id=127.0.0.1",
                        "--dezhban.webauthn.profile=synthetic", "--dezhban.webauthn.version=1",
                        "--dezhban.webauthn.metadata=fixture", "--dezhban.webauthn.model=" + issuer.model,
                        "--dezhban.webauthn.valid-until=" + Instant.now().plusSeconds(1200),
                        "--dezhban.webauthn.batch-sha256=" + batch,
                        "--dezhban.webauthn.root=" + temp.resolve("root.der"),
                        "--dezhban.webauthn.crl=" + temp.resolve("list.crl"));
             var browser = new Browser(); var other = new Browser()) {
            var audit = owner.getBean(JdbcTemplate.class);
            var accounts = app.getBean(Accounts.class);
            var name = "0" + ThreadLocalRandom.current().nextInt(100000000, 1000000000);
            var details = new PersonalDetails("Example", "Person", LocalDate.of(1990, 1, 1));
            var at = Instant.parse("2025-01-01T00:00:00Z");
            var initial = accounts.provisionMobile(new VerifiedMobileIdentity(name, details, "+12025550120", at, at));
            var user = accounts.activate(initial.id(), initial.version());
            app.getBean(Passwords.class).enroll(user.id(), user.version(), PASSWORD);
            var login = browser.send("/login", null);
            assertThat(login.body()).contains("navigator.credentials.get");
            assertThat(browser.send("/webauthn/register", loginFields(login)).statusCode()).isEqualTo(403);
            assertThat(browser.send("/login", form(login, name, PASSWORD)).statusCode()).isEqualTo(303);
            var account = browser.send("/account", null);
            assertThat(account.body()).contains("Enable quicker").doesNotContain(name);
            var csrf = "_csrf=" + field(account, "_csrf");
            assertThat(browser.send("/webauthn/register", "").statusCode()).isEqualTo(403);
            var creation = options(browser, "register", csrf);
            var rejected = first.create(creation, VERIFIED | 8);
            assertThat(browser.send("/webauthn/verify", csrf + rejected).statusCode()).isEqualTo(403);
            assertThat(browser.send("/webauthn/verify", csrf + first.create(creation, VERIFIED)).statusCode()).isEqualTo(403);
            var initialOptions = options(browser, "register", csrf);
            var proposed = options(browser, "verify", csrf + first.create(initialOptions, VERIFIED));
            assertThat(app.getBean(Authenticators.class).list(user.id())).hasSize(1);
            assertThat(browser.send("/webauthn/confirm", csrf + first.assertion(proposed, VERIFIED | 8, 1))
                    .statusCode()).isEqualTo(403);
            assertThat(browser.send("/webauthn/confirm", csrf + first.assertion(proposed, VERIFIED, 1))
                    .statusCode()).isEqualTo(403);
            assertThat(enroll(browser, csrf, first)).isEqualTo(204);
            assertThat(enroll(browser, csrf, second)).isEqualTo(204);
            var original = second.id;
            second.id = WebAuthn.handle(UUID.randomUUID());
            assertThat(enroll(browser, csrf, second)).isEqualTo(403); // Same key under a new ID.
            second.id = original;
            var keys = app.getBean(Authenticators.class).list(user.id()).stream()
                    .filter(r -> r.method() == AuthenticatorMethod.WEBAUTHN).toList();
            assertThat(keys).hasSize(2);

            var client = new AuthorizationFixture(audit, user.id(), ClientCategory.FIRST_PARTY_MOBILE);
            var fields = loginFields(client.open(other));
            var anonymous = other.cookie();
            for (int flags : List.of(1, 4, 13, 21, 29)) {
                var challenge = options(other, "options", fields);
                assertThat(other.send("/webauthn/login", fields + first.assertion(challenge, flags, 2))
                        .statusCode()).as("flags %s", flags).isEqualTo(401);
            }
            first.site = "https://another.invalid";
            var wrongOrigin = options(other, "options", fields);
            assertThat(other.send("/webauthn/login", fields + first.assertion(wrongOrigin, VERIFIED, 2))
                    .statusCode()).isEqualTo(401);
            first.site = base;
            var challenge = options(other, "options", fields);
            var signed = first.assertion(challenge, VERIFIED, 2);
            assertThat(other.send("/webauthn/login", fields + signed + "AA").statusCode()).isEqualTo(401);
            assertThat(other.send("/webauthn/login", fields + signed).statusCode()).isEqualTo(401);
            var valid = options(other, "options", fields);
            var signedRequest = other.send("/webauthn/login", fields + first.assertion(valid, VERIFIED, 2));
            var destination = AuthorizationFixture.destination(signedRequest, "result");
            String pending = null;
            if (issuing) {
                var value = code(other.send(destination, null));
                verify(postToken(exchange(client, value), null), client, user.subject());
                pending = code(other.send(AuthorizationFixture.destination(other.send(client.request(), null), "result"), null));
            } else {
                assertThat(other.send(destination, null).body()).contains("Delegation checks passed", client.client);
            }
            assertThat(audit.queryForList(sql("browser/history"), user.id()).getLast().get("OAUTH_CLIENT_ID"))
                    .isEqualTo(client.client);
            assertThat(other.cookie()).isNotEqualTo(anonymous);
            var signedIn = other.send("/account", null);
            assertThat(signedIn.body()).contains("Revoke and sign out").doesNotContain("Enable quicker");
            assertThat(other.send("/webauthn/register", "_csrf=" + field(signedIn, "_csrf")).statusCode()).isEqualTo(403);
            assertThat(audit.queryForMap(sql("webauthn/history"), user.id()).get("REASON_CODE")).isEqualTo("CONTEXT_SAVED");
            assertThat(browser.send("/webauthn/revoke", csrf + "&device=" + keys.getFirst().id()).statusCode()).isEqualTo(204);
            if (issuing) assertThat(postToken(exchange(client, pending), null).body()).contains("invalid_grant");
            assertThat(other.send("/account", null).statusCode()).isEqualTo(303);
            assertThat(audit.queryForList(sql("webauthn/events"), String.class, user.id()))
                    .contains("ISSUED", "DENIED", "CONFIRMED", "REVOKED");
            fields = loginFields(other.send("/login", null));
            challenge = options(other, "options", fields);
            assertThat(other.send("/webauthn/login", fields + first.assertion(challenge, VERIFIED, 3)).statusCode()).isEqualTo(401);
            challenge = options(other, "options", fields);
            assertThat(other.send("/webauthn/login", fields + second.assertion(challenge, VERIFIED, 1)).statusCode()).isEqualTo(401);
            challenge = options(other, "options", fields);
            assertThat(other.send("/webauthn/login", fields + second.assertion(challenge, VERIFIED, 2)).statusCode()).isEqualTo(303);
        }
    }
}
