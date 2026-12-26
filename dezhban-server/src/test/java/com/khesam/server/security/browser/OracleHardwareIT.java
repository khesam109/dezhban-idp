package com.khesam.server.security.browser;

import com.khesam.DezhbanApplication;
import com.khesam.authentication.api.*;
import com.khesam.authentication.api.HardwareTokens.*;
import com.khesam.authentication.application.HardwareProvisioner;
import com.khesam.authentication.domain.HardwareDenial;
import com.khesam.clients.api.ClientCategory;
import com.khesam.clients.provisioning.IntrospectorPublisher;
import com.khesam.identity.api.*;
import com.sun.net.httpserver.*;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import tools.jackson.databind.json.JsonMapper;

import java.net.*;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.security.*;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.*;

import static org.assertj.core.api.Assertions.*;

class OracleHardwareIT extends HttpsCodeLab {
    private static final JsonMapper JSON = new JsonMapper();
    private final String bearer = UUID.randomUUID().toString();
    private volatile String state = "GOOD";
    private final AtomicInteger calls = new AtomicInteger();
    private TestCompanyToken company;
    private String endpoint;
    private Format format;
    private int port;

    /** Only the TLS transport is synthetic. Use the real HTTP client and response correlation logic. */
    private HttpsServer validator() throws Exception {
        var keys = KeyStore.getInstance(temp.resolve("https.p12").toFile(), secret.toCharArray());
        var managers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        managers.init(keys, secret.toCharArray());
        var context = SSLContext.getInstance("TLS");
        context.init(managers.getKeyManagers(), null, null);
        var server = HttpsServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setHttpsConfigurator(new HttpsConfigurator(context));
        server.createContext("/validate", exchange -> {
            try (exchange) {
                if (!("Bearer " + bearer).equals(exchange.getRequestHeaders().getFirst("Authorization"))) {
                    exchange.sendResponseHeaders(401, -1);
                    return;
                }
                calls.incrementAndGet();
                var input = JSON.readTree(exchange.getRequestBody());
                if (state.equals("DOWN")) {
                    exchange.sendResponseHeaders(503, -1);
                    return;
                }
                var answer = JSON.writeValueAsBytes(Map.of("requestId", input.get("requestId"),
                        "certificateSha256", input.get("certificateSha256"), "profile", input.get("profile"),
                        "checkedAt", Instant.now().toString(), "validUntil", Instant.now().plusSeconds(30).toString(),
                        "status", state));
                exchange.getResponseHeaders().set("Content-Type", "application/json");
                exchange.sendResponseHeaders(200, answer.length);
                exchange.getResponseBody().write(answer);
            }
        });
        server.start();
        endpoint = "https://127.0.0.1:" + server.getAddress().getPort() + "/validate";
        return server;
    }

    private ConfigurableApplicationContext start(boolean offline) {
        var properties = new HashMap<String, Object>();
        properties.putAll(signing());
        properties.put("dezhban.hardware.validator-token", bearer);
        var app = new SpringApplicationBuilder(DezhbanApplication.class).properties(properties);
        // Existing test PDBs may have no dedicated operator account. Only the test fixture may use the owner.
        if (offline && System.getenv("DEZHBAN_PROVISION_PASSWORD") == null) {
            app.initializers(ctx -> ctx.getEnvironment().getPropertySources().addFirst(
                    new org.springframework.core.env.MapPropertySource("testProvisioning", Map.of(
                            "spring.datasource.username", "DEZHBAN",
                            "spring.datasource.password", System.getenv("DEZHBAN_MIGRATION_PASSWORD")))));
        }
        String web = format == Format.RAW_RSA ? "hardware,authorization-code,token-lifecycle" : "hardware,authorization-lab";
        return app.run("--spring.profiles.active=" + (offline ? "hardware-provision" : web),
                "--spring.datasource.url=" + url, "--server.address=127.0.0.1", "--server.port=" + (offline ? 0 : port),
                "--dezhban.authorization.issuer=https://127.0.0.1:" + port,
                "--server.ssl.enabled=true", "--server.ssl.key-store=" + temp.resolve("https.p12").toUri(),
                "--dezhban.lifecycle.client-revocation=true", "--dezhban.hardware.trust-profile=synthetic", "--dezhban.hardware.revision=1",
                "--dezhban.hardware.audience=https://sokan.example.org", "--dezhban.hardware.format=" + format,
                "--dezhban.hardware.scheme=PSS_SHA256", "--dezhban.hardware.validator-url=" + endpoint,
                "--dezhban.hardware.policy-oid=" + TestCompanyToken.POLICY,
                "--dezhban.hardware.ca-chain=" + temp.resolve("root.der"));
    }

    private String fields(HttpResponse<String> page) {
        return "_csrf=" + field(page, "_csrf") + "&flow=" + field(page, "flow");
    }

    private Challenge issue(Browser browser, String fields) throws Exception {
        var result = browser.send("/sokan/challenge", fields);
        assertThat(result.statusCode()).isEqualTo(200);
        return JSON.readValue(result.body(), Challenge.class);
    }

    private String signed(Submission proof) {
        return "&id=" + proof.id() + "&format=" + proof.format() + "&certificateSha256="
                + proof.certificateSha256() + "&signature=" + proof.signature();
    }

    private long enroll(HardwareProvisioner service, UUID subject, KeyPair pair, X509Certificate leaf) throws Exception {
        return service.bind(subject, "test-operator", leaf.getEncoded(), request -> {
            try { return company.sign(request, pair, leaf).signature(); }
            catch (Exception failure) { throw new AssertionError(failure); }
        });
    }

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
