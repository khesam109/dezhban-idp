package com.khesam.server.security.browser;

import com.khesam.DezhbanApplication;
import com.khesam.authentication.api.HardwareTokens.Format;
import com.khesam.authentication.application.HardwareProvisioner;
import com.khesam.clients.api.ClientCategory;
import com.khesam.clients.provisioning.IntrospectorPublisher;
import com.khesam.grants.api.GrantStore;
import com.khesam.identity.api.Accounts;
import org.junit.jupiter.api.Test;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.jdbc.core.JdbcTemplate;

import javax.net.ssl.SSLContext;
import java.net.URI;
import java.net.http.*;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;

/** Real Sokan login, consent, SAS filters, Oracle and (when packaged) the independent banking API. */
class OracleRenewalIT extends HttpsHardwareLab {
    private final UUID subject = UUID.randomUUID();
    private final String clientSecret = UUID.randomUUID().toString();
    private String basic;
    private String api;
    private JdbcTemplate audit;
    private GrantStore grants;
    private AuthorizationFixture client;
    private int bankingPort;

    private record Pair(String jwt, String secret) {
        String form() { return "grant_type=refresh_token&refresh_token=" + secret; }
        @Override public String toString() { return "Pair[redacted]"; }
    }

    private String approve(Browser browser) throws Exception {
        var request = client.request().replace(client.scope, "accounts.read%20" + client.scope);
        var input = fields(browser.send(AuthorizationFixture.destination(browser.send(request, null), "login"), null));
        var login = browser.send("/sokan/login", input + signed(company.sign(issue(browser, input))));
        var prompt = browser.send(AuthorizationFixture.destination(login, "result"), null);
        assertThat(prompt.statusCode()).isEqualTo(200);
        assertThat(prompt.body()).contains("15 minutes", "one hour", "disconnect", "accounts.read")
                .doesNotContain("Remember selected access");
        return code(browser.send("/authorization/consent", fields(prompt) + "&decision=allow&scope=accounts.read"));
    }

    private Pair pair(HttpResponse<String> response) throws Exception {
        verify(response, renewalClient, "accounts.read", subject, true);
        var body = JSON.readTree(response.body());
        assertThat(body.get("scope").asString()).isEqualTo("accounts.read");
        var result = new Pair(body.get("access_token").asString(), body.get("refresh_token").asString());
        assertThat(result.secret().matches("[A-Za-z0-9_-]{43}")).isTrue();
        return result;
    }

    private Pair open() throws Exception {
        String code;
        try (var browser = new Browser()) { code = approve(browser); }
        var grant = grants.find(code).orElseThrow().grant();
        var form = exchange(client, code).replace("&client_id=" + renewalClient, "");
        assertThat(postToken(form.replace(VERIFIER, "x".repeat(43)), basic).body()).contains("invalid_grant");
        var result = pair(postToken(form, basic));
        assertThat(audit.queryForObject(sql("refresh/digest"), byte[].class, grant.id().toString()))
                .isEqualTo(MessageDigest.getInstance("SHA-256").digest(result.secret().getBytes(UTF_8)));
        return result;
    }

    private void active(Pair pair, boolean active) throws Exception {
        var response = postOAuth("introspect", "token=" + pair.jwt(), api);
        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(JSON.readTree(response.body()).get("active").asBoolean()).isEqualTo(active);
        if (bankingPort == 0) return;
        try (var http = HttpClient.newBuilder().sslContext(tls).build()) {
            var request = HttpRequest.newBuilder(URI.create("https://127.0.0.1:" + bankingPort + "/api/accounts"))
                    .timeout(Duration.ofSeconds(15)).header("Authorization", "Bearer " + pair.jwt()).build();
            var answer = http.send(request, HttpResponse.BodyHandlers.ofString());
            assertThat(answer.statusCode()).isEqualTo(active ? 200 : 401);
            if (active) assertThat(answer.body()).contains(subject.toString());
        }
    }

    private void ceilingAndDisconnect() throws Exception {
        try (var browser = new Browser()) {
            var code = approve(browser);
            var grant = grants.find(code).orElseThrow().grant();
            // Simulate older hardware evidence in the isolated PDB without waiting 58 minutes.
            audit.update(sql("refresh/age-proof"), grant.id().toString());
            var deadline = grants.find(code).orElseThrow().grant().proof().authenticatedAt()
                    .plusSeconds(3600).truncatedTo(java.time.temporal.ChronoUnit.SECONDS);
            var form = exchange(client, code).replace("&client_id=" + renewalClient, "");
            var first = limited(postToken(form, basic), deadline);
            var second = limited(postToken(first.form(), basic), deadline);
            active(second, true);
            var list = browser.send("/authorization/consents", null);
            assertThat(list.body()).contains("Latest renewal deadline");
            assertThat(browser.send("/authorization/disconnect", fields(list)).statusCode()).isEqualTo(303);
            active(second, false);
            assertThat(postToken(second.form(), basic).body()).contains("invalid_grant");
        }
    }

    private Pair limited(HttpResponse<String> response, Instant deadline) throws Exception {
        assertThat(response.statusCode()).isEqualTo(200);
        var body = JSON.readTree(response.body());
        var jwt = body.get("access_token").asString();
        var signed = com.nimbusds.jwt.SignedJWT.parse(jwt);
        assertThat(signed.getJWTClaimsSet().getExpirationTime().toInstant()).isEqualTo(deadline);
        assertThat(body.get("expires_in").asInt()).isBetween(1, 120);
        return new Pair(jwt, body.get("refresh_token").asString());
    }

    private void exercise() throws Exception {
        ceilingAndDisconnect();
        var first = open();
        assertThat(postToken(first.form(), renewalClient + ":wrong").statusCode()).isEqualTo(401);
        assertThat(postToken(first.form() + "&scope=" + client.scope, basic).body()).contains("invalid_scope");
        assertThat(postOAuth("introspect", "token=" + first.secret(), api).body()).isEqualTo("{\"active\":false}");
        state = "DOWN";
        assertThat(postToken(first.form(), basic).statusCode()).isEqualTo(503);
        state = "GOOD";
        var second = pair(postToken(first.form() + "&scope=accounts.read", basic));
        assertThat(second.secret().equals(first.secret())).isFalse();
        active(first, true);
        active(second, true);
        var independent = open();
        assertThat(postToken(first.form(), basic).body()).contains("invalid_grant");
        active(first, false);
        active(second, false);
        assertThat(postToken(second.form(), basic).body()).contains("invalid_grant");
        active(independent, true);
        var renewed = pair(postToken(independent.form(), basic));
        // A misleading hint must not switch a refresh credential to JTI-only revocation.
        for (int i = 0; i < 2; i++) {
            var result = postOAuth("revoke", "token=" + renewed.secret() + "&token_type_hint=access_token", basic);
            assertThat(result.statusCode()).isEqualTo(200);
            assertThat(result.body()).isEmpty();
        }
        active(renewed, false);
        assertThat(postToken(renewed.form(), basic).body()).contains("invalid_grant");

        var racing = open();
        var barrier = new CyclicBarrier(2);
        try (var pool = Executors.newFixedThreadPool(2)) {
            Callable<HttpResponse<String>> submit = () -> {
                barrier.await(10, TimeUnit.SECONDS);
                return postToken(racing.form(), basic);
            };
            var one = pool.submit(submit);
            var two = pool.submit(submit);
            var responses = List.of(one.get(), two.get());
            assertThat(responses.stream().map(HttpResponse::statusCode)).containsExactlyInAnyOrder(200, 400);
            var winner = pair(responses.stream().filter(r -> r.statusCode() == 200).findFirst().orElseThrow());
            active(winner, false);
        }
    }

    @Test void hardwareConsentAndBackendRenewal() throws Exception {
        assertThat(url).startsWith("jdbc:oracle:thin:");
        format = Format.RAW_RSA;
        renewalClient = "panel-" + UUID.randomUUID();
        basic = renewalClient + ":" + clientSecret;
        certificate();
        company = new TestCompanyToken();
        Files.write(temp.resolve("root.der"), company.root.getEncoded());
        port = freePort();
        base = "https://127.0.0.1:" + port;
        var original = SSLContext.getDefault();
        var validator = validator();
        SSLContext.setDefault(tls);
        try (var owner = new SpringApplicationBuilder(DezhbanApplication.class)
                .run("--spring.profiles.active=migrate", "--spring.datasource.url=" + url);
             var operator = start(true)) {
            audit = owner.getBean(JdbcTemplate.class);
            Pair retained;
            try (var app = start(false)) {
                grants = app.getBean(GrantStore.class);
                var accounts = app.getBean(Accounts.class);
                long user = audit.queryForObject(sql("identity/next-user-id"), Long.class);
                audit.update(sql("identity/insert-account"), user, subject.toString(), "sokan" + user, "SOKAN_USER");
                audit.update(sql("identity/insert-profile"), user, "SOKAN_USER",
                        "0" + ThreadLocalRandom.current().nextInt(100000000, 1000000000));
                audit.update(sql("identity/insert-primary-mobile"), user);
                accounts.activate(user, accounts.findById(user).orElseThrow().version());
                enroll(operator.getBean(HardwareProvisioner.class), subject, company.token, company.leaf);
                client = new AuthorizationFixture(audit, user, ClientCategory.SOKAN, clientSecret, renewalClient);
                client.renewable(clientSecret);
                var apiId = "rs-" + UUID.randomUUID();
                var credential = new IntrospectorPublisher(audit.getDataSource())
                        .provision(apiId, "urn:test:api", Instant.now().plusSeconds(600));
                api = apiId + ":" + credential;
                if (System.getProperty("banking.lab.jar") == null) exercise();
                else {
                    bankingPort = freePort();
                    var process = startLab(bankingPort, credential, "urn:test:api", apiId);
                    try {
                        ready(bankingPort, process);
                        exercise();
                    } finally {
                        process.destroy();
                        if (!process.waitFor(10, TimeUnit.SECONDS)) process.destroyForcibly().waitFor();
                        bankingPort = 0;
                    }
                }
                retained = open();
            }
            // Restart with issuance off. No Tomcat session survives. Revocation must still be reachable.
            issuing = false;
            try (var draining = start(false)) {
                assertThat(draining.isActive()).isTrue();
                assertThat(postToken(retained.form(), basic).statusCode()).isEqualTo(400);
                active(retained, true);
                assertThat(postOAuth("revoke", "token=" + retained.secret(), basic).statusCode()).isEqualTo(200);
                active(retained, false);
            }
        } finally {
            SSLContext.setDefault(original);
            validator.stop(0);
        }
    }
}
