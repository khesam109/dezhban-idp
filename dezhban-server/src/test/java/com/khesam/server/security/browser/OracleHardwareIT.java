package com.khesam.server.security.browser;

import com.khesam.DezhbanApplication;
import com.khesam.authentication.api.*;
import com.khesam.authentication.api.HardwareTokens.*;
import com.khesam.authentication.application.HardwareProvisioner;
import com.khesam.authentication.domain.HardwareDenial;
import com.khesam.clients.api.ClientCategory;
import com.khesam.clients.provisioning.IntrospectorPublisher;
import com.khesam.identity.api.*;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;

import java.net.*;
import java.nio.file.Files;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;
import javax.net.ssl.*;

import static org.assertj.core.api.Assertions.*;

class OracleHardwareIT extends HttpsHardwareLab {
    @ParameterizedTest @EnumSource(Format.class)
    void signInReplayOutageRevocationAndReplacement(Format format) throws Exception {
        this.format = format;
        assertThat(url).startsWith("jdbc:oracle:thin:");
        certificate();
        company = new TestCompanyToken();
        Files.write(temp.resolve("root.der"), company.root.getEncoded());
        var original = SSLContext.getDefault();
        var validator = validator();
        try (var socket = new ServerSocket(0)) { port = socket.getLocalPort(); }
        SSLContext.setDefault(tls);
        try (var owner = new SpringApplicationBuilder(DezhbanApplication.class)
                .run("--spring.profiles.active=migrate", "--spring.datasource.url=" + url);
             var operator = start(true); var app = start(false); var browser = new Browser(); var other = new Browser()) {
            base = "https://127.0.0.1:" + app.getEnvironment().getRequiredProperty("local.server.port");
            var audit = owner.getBean(JdbcTemplate.class);
            var runtime = app.getBean(JdbcTemplate.class);
            var accounts = app.getBean(Accounts.class);
            var registry = app.getBean(Authenticators.class);
            var provisioner = operator.getBean(HardwareProvisioner.class);
            assertThat(app.getBeansOfType(HardwareProvisioner.class)).isEmpty();
            for (var operation : List.of("no-write", "no-insert", "no-reset")) {
                assertThatThrownBy(() -> runtime.execute(sql("hardware/" + operation))).isInstanceOf(DataAccessException.class);
            }
            var user = audit.queryForObject(sql("identity/next-user-id"), Long.class);
            var subject = UUID.randomUUID();
            var nationalId = "0" + ThreadLocalRandom.current().nextInt(100000000, 1000000000);
            audit.update(sql("identity/insert-account"), user, subject.toString(), "sokan" + user, "SOKAN_USER");
            audit.update(sql("identity/insert-profile"), user, "SOKAN_USER", nationalId);
            audit.update(sql("identity/insert-primary-mobile"), user);
            accounts.activate(user, accounts.findById(user).orElseThrow().version());
            var id = enroll(provisioner, subject, company.token, company.leaf);

            // The same person has a distinct mobile identity. Neither proof can cross into the other area.
            var verified = Instant.parse("2025-01-01T00:00:00Z");
            var mobileUser = accounts.provisionMobile(new VerifiedMobileIdentity(nationalId,
                    new PersonalDetails("Test", "Person", java.time.LocalDate.of(1991, 5, 1)),
                    "+12025550103", verified, verified));
            var enabled = accounts.activate(mobileUser.id(), mobileUser.version());
            app.getBean(Passwords.class).enroll(enabled.id(), enabled.version(), PASSWORD);
            assertThatThrownBy(() -> enroll(provisioner, enabled.subject(), company.token, company.leaf))
                    .isInstanceOf(IllegalArgumentException.class);
            var panelSecret = UUID.randomUUID().toString();
            var panel = new AuthorizationFixture(audit, user, ClientCategory.SOKAN,
                    format == Format.RAW_RSA ? panelSecret : null);
            try (var customer = new Browser()) {
                var form = customer.send("/login", null);
                assertThat(customer.send("/login", form(form, nationalId, PASSWORD)).statusCode()).isEqualTo(303);
                assertThat(customer.send("/sokan/account", null).statusCode()).isEqualTo(403);
                assertThat(customer.send(panel.request(), null).statusCode()).isEqualTo(403);
                assertThat(customer.send("/account", null).statusCode()).isEqualTo(200);
            }
            var page = panel.open(browser);
            assertThat(page.body()).contains("dezhbanHardware.sign");
            var input = fields(page);
            var mobile = fields(browser.send("/login", null));
            assertThat(browser.send("/sokan/challenge", mobile).statusCode()).isEqualTo(409);
            assertThat(browser.send("/sokan/challenge", "flow=bad").statusCode()).isEqualTo(403);
            var challenge = issue(browser, input);
            assertThat(challenge.format()).isEqualTo(format);
            var proof = company.sign(challenge);
            var otherFields = fields(other.send("/sokan/login", null));
            assertThat(other.send("/sokan/login", otherFields + signed(proof)).statusCode()).isEqualTo(401);
            var count = calls.get();
            assertThat(browser.send("/sokan/login", input + signed(proof) + "AA").statusCode()).isEqualTo(401);
            assertThat(browser.send("/sokan/login", input + signed(proof)).statusCode()).isEqualTo(401);
            assertThat(calls.get()).isEqualTo(count);
            assertThat(audit.queryForObject(sql("hardware/consumed"), Integer.class, proof.id())).isOne();

            state = "DOWN";
            assertThat(browser.send("/sokan/login", input + signed(company.sign(issue(browser, input)))).statusCode()).isEqualTo(401);
            assertThat(registry.list(user).getFirst().status()).isEqualTo(AuthenticatorStatus.ACTIVE);
            state = "GOOD";
            var before = browser.cookie();
            var login = browser.send("/sokan/login", input + signed(company.sign(issue(browser, input))));
            assertThat(login.statusCode()).isEqualTo(303);
            String destination = AuthorizationFixture.destination(login, "result");
            if (format == Format.RAW_RSA) {
                var value = code(browser.send(destination, null));
                var basic = panel.client + ":" + panelSecret;
                var body = exchange(panel, value).replace("&client_id=" + panel.client, "");
                assertThat(postToken(body, panel.client + ":wrong").statusCode()).isEqualTo(401);
                assertThat(postToken(body.replace(VERIFIER, "x".repeat(43)), basic).body()).contains("invalid_grant");
                var issued = postToken(body, basic);
                verify(issued, panel, subject);
                var token = "token=" + JSON.readTree(issued.body()).get("access_token").asString();
                var publisher = new IntrospectorPublisher(audit.getDataSource());
                var apiId = "rs-" + UUID.randomUUID();
                var api = apiId + ":" + publisher.provision(apiId, "urn:test:api", Instant.now().plusSeconds(600));
                assertThat(postOAuth("introspect", token, basic).statusCode()).isEqualTo(401);
                assertThat(postOAuth("introspect", token, api).body()).contains("\"active\":true");
                state = "DOWN";
                assertThat(postOAuth("introspect", token, api).statusCode()).isEqualTo(503);
                state = "GOOD";
                assertThat(postOAuth("revoke", token, panel.client + ":wrong").statusCode()).isEqualTo(401);
                assertThat(postOAuth("introspect", token, api).body()).contains("\"active\":true");
                for (int retry = 0; retry < 2; retry++) {
                    var revoked = postOAuth("revoke", token, basic);
                    assertThat(revoked.statusCode()).isEqualTo(200);
                    assertThat(revoked.body()).isEmpty();
                    assertThat(postOAuth("introspect", token, api).body()).isEqualTo("{\"active\":false}");
                }
                assertThat(publisher.disable(apiId)).isTrue();
                var pending = code(browser.send(AuthorizationFixture.destination(browser.send(panel.request(), null), "result"), null));
                state = "DOWN";
                assertThat(postToken(body.replace(value, pending), basic).statusCode()).isNotEqualTo(200);
                state = "GOOD";
            } else {
                assertThat(browser.send(destination, null).body()).contains("Delegation checks passed", panel.client);
            }
            assertThat(audit.queryForList(sql("browser/history"), user).getLast().get("OAUTH_CLIENT_ID"))
                    .isEqualTo(panel.client);
            assertThat(browser.cookie()).isNotEqualTo(before);
            assertThat(browser.send("/sokan/account", null).body()).contains("Sokan hardware sign-in verified");
            assertThat(browser.send("/account", null).statusCode()).isEqualTo(403);
            var history = audit.queryForList(sql("hardware/history"), user);
            assertThat(history.getFirst().get("REASON_CODE")).isEqualTo("STATUS_UNAVAILABLE");
            assertThat(history.getLast().get("SESSION_REASON")).isEqualTo("CONTEXT_SAVED");
            assertThat(((Number) history.getLast().get("AUTHENTICATOR_ID")).longValue()).isEqualTo(id);

            var tokens = app.getBean(HardwareTokens.class);
            var context = LoginContext.direct();
            var binding = new byte[32];
            var answer = company.sign(tokens.issue(context.correlationId(), binding));
            try (var executor = Executors.newFixedThreadPool(2)) {
                Callable<Boolean> replay = () -> {
                    try { tokens.verify(context, binding, answer); return true; }
                    catch (HardwareDenial denied) { return false; }
                };
                var outcomes = executor.invokeAll(List.of(replay, replay));
                assertThat(List.of(outcomes.get(0).get(), outcomes.get(1).get())).containsExactlyInAnyOrder(true, false);
            }
            state = "REVOKED";
            assertThat(browser.send("/sokan/account", null).statusCode()).isEqualTo(303);
            assertThat(registry.list(user).getFirst().status()).isEqualTo(AuthenticatorStatus.REVOKED);
            state = "GOOD";
            var reused = company.issue(company.token, false, Instant.now().plusSeconds(7200));
            assertThatThrownBy(() -> enroll(provisioner, subject, company.token, reused))
                    .isInstanceOf(DataAccessException.class);
            assertThat(registry.list(user)).hasSize(1);
            var fresh = TestCompanyToken.generate();
            var replacement = company.issue(fresh, false, Instant.now().plusSeconds(7200));
            assertThat(enroll(provisioner, subject, fresh, replacement)).isNotEqualTo(id);
            var later = fields(browser.send("/sokan/login", null));
            var next = company.sign(issue(browser, later), fresh, replacement);
            assertThat(browser.send("/sokan/login", later + signed(next)).statusCode()).isEqualTo(303);
            var pageAfter = browser.send("/sokan/account", null);
            state = "DOWN";
            var logout = browser.send("/logout", "_csrf=" + field(pageAfter, "_csrf"));
            assertThat(logout.statusCode()).isEqualTo(303);
            assertThat(logout.headers().firstValue("Location")).contains("/sokan/login");
        } finally {
            SSLContext.setDefault(original);
            validator.stop(0);
        }
    }
}
