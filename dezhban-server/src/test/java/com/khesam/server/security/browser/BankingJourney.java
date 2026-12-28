package com.khesam.server.security.browser;

import com.khesam.DezhbanApplication;
import com.khesam.access.api.*;
import com.khesam.authentication.api.Passwords;
import com.khesam.clients.api.*;
import com.khesam.clients.provisioning.IntrospectorPublisher;
import com.khesam.clients.security.DezhbanRegisteredClients;
import com.khesam.grants.api.GrantStore;
import com.khesam.grants.api.ConsentStore;
import com.khesam.grants.operations.GrantRevoker;
import org.junit.jupiter.api.Test;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.*;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.oauth2.core.*;
import org.springframework.security.oauth2.server.authorization.client.*;
import org.springframework.security.oauth2.server.authorization.settings.*;
import tools.jackson.databind.json.JsonMapper;

import java.net.*;
import java.net.http.*;
import java.nio.file.*;
import java.time.*;
import java.util.*;
import java.util.concurrent.TimeUnit;

import static com.khesam.server.security.browser.AuthorizationFixture.*;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;

/** Explicit two-process exercise. The banking jar stays off the authorization server classpath. */
class BankingJourney extends HttpsCodeLab {
    private static final String AUDIENCE = "urn:dezhban:lab:banking";
    private static final UUID CLIENT = UUID.fromString("12345678-2000-4000-8000-012345678901");
    private static final UUID SUBJECT = UUID.fromString("12345678-1000-4000-8000-012345678901");
    private static final Set<String> SCOPES = Set.of("accounts.read", "transactions.read", "transfers.write");

    private static final UUID CONSENT = UUID.fromString("12345678-2000-4000-8000-012345678903");
    private static final Map<String, ClientPolicy.Scope> CATALOG = Map.of(
            "accounts.read", new ClientPolicy.Scope(1, "Read <balances> & {{csrf}}"),
            "transactions.read", new ClientPolicy.Scope(1, "Read account transactions"),
            "transfers.write", new ClientPolicy.Scope(1, "Submit transfer instructions"));

    // H2 lacks the Oracle binary collation used by the role and client queries.
    @TestConfiguration(proxyBeanMethods = false)
    static class Fixture {
        @Bean @Primary AccessPolicy permissions() {
            return (id, subject, time) -> id == 1 && SUBJECT.equals(subject)
                    ? new EffectiveAccess(Set.of("DEMO"), SCOPES) : EffectiveAccess.NONE;
        }
        @Bean @Primary ClientRegistry policy() {
            return new ClientRegistry() {
                public Optional<ClientPolicy> active(String id) {
                    if ("review".equals(id)) return Optional.of(new ClientPolicy(CONSENT, id,
                            ClientCategory.FIRST_PARTY_MOBILE, AUDIENCE, null, 1, Set.of(CALLBACK), SCOPES,
                            false, true, "Review", CATALOG));
                    return "mobile".equals(id) ? Optional.of(new ClientPolicy(CLIENT, id,
                            ClientCategory.FIRST_PARTY_MOBILE, AUDIENCE, null, 1, Set.of(CALLBACK), SCOPES))
                            : Optional.empty();
                }
                public Optional<Identity> identify(UUID id) {
                    return Optional.of(new Identity(CONSENT, "review", ClientCategory.FIRST_PARTY_MOBILE, "ACTIVE", 1));
                }
            };
        }
        @Bean @Primary RegisteredClientRepository registrations() {
            return new InMemoryRegisteredClientRepository(registration(CLIENT, "mobile"), registration(CONSENT, "review"));
        }
        private RegisteredClient registration(UUID id, String name) {
            return RegisteredClient.withId(id.toString()).clientId(name)
                    .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
                    .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                    .scopes(s -> s.addAll(SCOPES)).redirectUri(CALLBACK)
                    .clientSettings(ClientSettings.builder().requireProofKey(true).requireAuthorizationConsent(id.equals(CONSENT))
                            .setting(DezhbanRegisteredClients.REVISION, 1L)
                            .setting(DezhbanRegisteredClients.CATEGORY, "FIRST_PARTY_MOBILE").build())
                    .tokenSettings(TokenSettings.builder().accessTokenTimeToLive(Duration.ofMinutes(5)).build()).build();
        }
    }

    private static int freePort() throws Exception {
        try (var socket = new ServerSocket(0)) { return socket.getLocalPort(); }
    }

    private Process startLab(int port, String credential) throws Exception {
        Path jar = Path.of(System.getProperty("banking.lab.jar"));
        assertThat(jar).isAbsolute().isRegularFile();
        var process = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                "-jar", jar.toString(), "--server.port=" + port, "--server.ssl.key-store=" + temp.resolve("https.p12").toUri(),
                "--spring.ssl.bundle.jks.dezhban.truststore.location=" + temp.resolve("https.p12").toUri(),
                "--spring.ssl.bundle.jks.dezhban.truststore.type=PKCS12",
                "--banking.issuer=" + base, "--banking.audience=" + AUDIENCE, "--banking.id=rs-banking-lab-v1");
        // The child has no access to credentials from the parent's environment.
        process.environment().clear();
        process.environment().put("SERVER_SSL_KEYSTOREPASSWORD", secret);
        process.environment().put("SPRING_SSL_BUNDLE_JKS_DEZHBAN_TRUSTSTORE_PASSWORD", secret);
        process.environment().put("BANKING_SECRET", credential);
        return process.directory(temp.toFile()).redirectErrorStream(true)
                .redirectOutput(temp.resolve("lab.log").toFile()).start();
    }

    private void ready(int port, Process process) throws Exception {
        var deadline = Instant.now().plusSeconds(40);
        while (process.isAlive() && Instant.now().isBefore(deadline)) {
            try (var socket = new Socket("127.0.0.1", port)) { return; }
            catch (ConnectException starting) { Thread.sleep(100); }
        }
        throw new AssertionError("Banking API failed to start");
    }

    private record Issued(UUID grant, String jwt) {
        @Override public String toString() { return "Issued[redacted]"; }
    }

    private Issued login(GrantStore store, String scope) throws Exception {
        String request = "/oauth2/authorize?response_type=code&client_id=mobile&scope=" + scope
                + "&state=example-only&redirect_uri=" + CALLBACK
                + "&code_challenge_method=S256&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        try (var browser = new Browser()) {
            var page = browser.send(destination(browser.send(request, null), "login"), null);
            var login = browser.send("/login", form(page, "0123456789", PASSWORD));
            String code = code(browser.send(destination(login, "result"), null));
            UUID grant = store.find(code).orElseThrow().grant().id();
            var token = postToken("grant_type=authorization_code&client_id=mobile&code=" + code
                    + "&redirect_uri=" + CALLBACK + "&code_verifier=" + VERIFIER, null);
            assertThat(token.statusCode()).isEqualTo(200);
            return new Issued(grant, new JsonMapper().readTree(token.body()).get("access_token").asString());
        }
    }

    private void check(HttpClient http, int port, Issued token, String path, int expected) throws Exception {
        var request = HttpRequest.newBuilder(URI.create("https://127.0.0.1:" + port + "/api/" + path))
                .timeout(Duration.ofSeconds(12)).header("Authorization", "Bearer " + token.jwt());
        if (path.equals("transfers")) request.POST(HttpRequest.BodyPublishers.noBody());
        var response = http.send(request.build(), HttpResponse.BodyHandlers.ofString());
        assertThat(response.headers().firstValue("set-cookie")).isEmpty();
        assertThat(response.statusCode()).as(path).isEqualTo(expected);
        if (expected == 200) {
            assertThat(response.body()).contains(SUBJECT.toString());
            if (path.equals("transfers")) assertThat(response.body()).contains("\"executed\":false");
        }
    }

    @Test void authorizeRevokeAndWithdrawApiCredential() throws Exception {
        certificate();
        int port = freePort();
        base = "https://127.0.0.1:" + port;
        try (var app = new SpringApplicationBuilder(DezhbanApplication.class, Fixture.class).properties(signing())
                .run("--server.address=127.0.0.1", "--server.port=" + port, "--server.ssl.enabled=true",
                        "--server.ssl.key-store=" + temp.resolve("https.p12").toUri(),
                        "--spring.profiles.active=authorization-code,token-lifecycle,authorization-consent",
                        "--dezhban.consent.remember-scopes=accounts.read,transactions.read", "--dezhban.authorization.issuer=" + base,
                        "--spring.datasource.url=jdbc:h2:mem:banking;MODE=Oracle;INIT=CREATE SCHEMA IF NOT EXISTS DEZHBAN",
                        "--spring.datasource.password=", "--spring.datasource.hikari.connection-init-sql=",
                        "--spring.jpa.hibernate.ddl-auto=none");
             var http = HttpClient.newBuilder().sslContext(tls).build()) {
            var jdbc = app.getBean(JdbcTemplate.class);
            NativeHttpsTest.schema(jdbc);
            jdbc.execute(new ClassPathResource("native/banking.sql").getContentAsString(UTF_8));
            for (String statement : new ClassPathResource("native/consent.sql").getContentAsString(UTF_8).split(";"))
                if (!statement.isBlank()) jdbc.execute(statement);
            app.getBean(Passwords.class).enroll(1, 0, PASSWORD);
            var store = app.getBean(GrantStore.class);
            var publisher = new IntrospectorPublisher(jdbc.getDataSource());
            var api = freePort();
            var credential = publisher.provision("rs-banking-lab-v1", AUDIENCE, Instant.now().plusSeconds(600));
            var lab = startLab(api, credential);
            try {
                ready(api, lab);
                var read = login(store, "accounts.read");
                check(http, api, read, "accounts", 200);
                check(http, api, read, "transactions", 403);
                check(http, api, read, "transfers", 403);
                exerciseConsent(http, api, store, app.getBean(ConsentStore.class));
                var operator = new GrantRevoker(jdbc.getDataSource());
                assertThat(operator.revoke(read.grant(), UUID.randomUUID(), GrantRevoker.Reason.USER_REQUEST))
                        .isEqualTo(GrantRevoker.Result.REVOKED);
                check(http, api, read, "accounts", 401);
                var write = login(store, "transfers.write");
                check(http, api, write, "transfers", 200);
                assertThat(publisher.disable("rs-banking-lab-v1")).isTrue();
                check(http, api, write, "transfers", 503);
                // Compare without printing secret values, even on a test failure.
                String logs = Files.readString(temp.resolve("lab.log"));
                var basic = Base64.getEncoder().encodeToString(("rs-banking-lab-v1:" + credential).getBytes(UTF_8));
                assertThat(List.of(credential, basic, read.jwt(), write.jwt(), SUBJECT.toString())
                        .stream().noneMatch(logs::contains)).as("redacted API logs").isTrue();
            } finally {
                lab.destroy();
                if (!lab.waitFor(10, TimeUnit.SECONDS)) lab.destroyForcibly().waitFor();
            }
        }
    }

    private String review(String scopes) {
        return "/oauth2/authorize?response_type=code&client_id=review&scope=" + scopes
                + "&state=example-only&redirect_uri=" + CALLBACK
                + "&code_challenge_method=S256&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    }

    private HttpResponse<String> resume(Browser browser, String scopes) throws Exception {
        return browser.send(destination(browser.send(review(scopes), null), "result"), null);
    }

    private String reference(HttpResponse<String> response) {
        return "_csrf=" + field(response, "_csrf") + "&flow=" + field(response, "flow");
    }

    private HttpResponse<String> redeem(String code) throws Exception {
        return postToken("grant_type=authorization_code&client_id=review&code=" + code
                + "&redirect_uri=" + CALLBACK + "&code_verifier=" + VERIFIER, null);
    }

    private Issued narrowed(GrantStore store, String code) throws Exception {
        var grant = store.find(code).orElseThrow().grant();
        assertThat(grant.scopes()).containsExactly("accounts.read");
        var token = redeem(code);
        assertThat(token.statusCode()).isEqualTo(200);
        var body = new JsonMapper().readTree(token.body());
        assertThat(body.get("scope").asString()).isEqualTo("accounts.read");
        return new Issued(grant.id(), body.get("access_token").asString());
    }

    private void exerciseConsent(HttpClient http, int api, GrantStore store,
                                 ConsentStore consents) throws Exception {
        var pair = new ConsentStore.Pair(SUBJECT, CONSENT);
        String both = "accounts.read%20transactions.read";
        String accept = "&decision=allow&scope=accounts.read";
        try (var browser = new Browser()) {
            var page = browser.send(destination(browser.send(review(both), null), "login"), null);
            var login = browser.send("/login", form(page, "0123456789", PASSWORD));
            var prompt = browser.send(destination(login, "result"), null);
            assertThat(prompt.statusCode()).isEqualTo(200);
            assertThat(prompt.headers().firstValue("Content-Security-Policy")).hasValueSatisfying(
                    value -> assertThat(value).contains("form-action 'self' https://app.example.org;", "frame-ancestors 'none'"));
            assertThat(prompt.body()).contains("Read &lt;balances&gt; &amp; &#123;", "Remember selected access",
                    "transactions.read").doesNotContain("example-only", "checked", "transfers.write", "<balances>");
            assertThat(browser.send("/authorization/consent", "flow=" + field(prompt, "flow") + accept).statusCode())
                    .isEqualTo(403);
            String selection = reference(prompt) + accept + "&remember=yes";
            var first = narrowed(store, code(browser.send("/authorization/consent", selection)));
            assertThat(browser.send("/authorization/consent", selection).statusCode()).isEqualTo(409);
            var decision = consents.latest(pair).orElseThrow();
            assertThat(decision.terms().requested()).hasSize(2);
            assertThat(decision.selected()).containsExactly("accounts.read");
            check(http, api, first, "accounts", 200);
            check(http, api, first, "transactions", 403);
            // The remembered decision survives the first browser. A new browser must still authenticate.
            Issued second;
            try (var another = new Browser()) {
                var form = another.send(destination(another.send(review("accounts.read"), null), "login"), null);
                var loggedIn = another.send("/login", form(form, "0123456789", PASSWORD));
                second = narrowed(store, code(another.send(destination(loggedIn, "result"), null)));
            }
            String pending = code(resume(browser, "accounts.read"));
            assertThat(consents.latest(pair).orElseThrow().id()).isEqualTo(decision.id());

            var mixed = resume(browser, "accounts.read%20transfers.write");
            assertThat(mixed.body()).doesNotContain("Remember selected access");
            assertThat(browser.send("/authorization/consent", reference(mixed) + accept + "&remember=yes")
                    .statusCode()).isEqualTo(400);
            for (String invalid : List.of("&decision=allow", accept + "&scope=accounts.read", accept + "&scope=transfers.write")) {
                var invalidForm = reference(resume(browser, both)) + invalid;
                assertThat(browser.send("/authorization/consent", invalidForm).statusCode()).isEqualTo(400);
            }
            var denial = browser.send("/authorization/consent", reference(resume(browser, both)) + "&decision=deny&scope=accounts.read");
            assertThat(denial.statusCode()).isEqualTo(303);
            assertThat(denial.headers().firstValue("location")).contains(CALLBACK + "?error=access_denied&state=example-only");
            assertThat(consents.latest(pair).orElseThrow().selected()).isEmpty();
            check(http, api, second, "accounts", 200);
            var stale = reference(resume(browser, "accounts.read"));
            assertThat(browser.send("/account", null).body()).contains("/authorization/consents");
            var list = browser.send("/authorization/consents", null);
            assertThat(list.body()).contains("Remembered access · none", "Unexpired grants · accounts.read");
            var disconnect = reference(list);
            assertThat(browser.send("/authorization/disconnect", disconnect).statusCode()).isEqualTo(303);
            assertThat(browser.send("/authorization/disconnect", disconnect).statusCode()).isEqualTo(409);
            assertThat(browser.send("/authorization/consent", stale + accept).statusCode()).isEqualTo(409);
            assertThat(redeem(pending).statusCode()).isEqualTo(400);
            check(http, api, first, "accounts", 401);
            check(http, api, second, "accounts", 401);

            var fresh = narrowed(store, code(browser.send("/authorization/consent",
                    reference(resume(browser, "accounts.read")) + accept)));
            check(http, api, fresh, "accounts", 200);
            check(http, api, first, "accounts", 401);
            assertThat(resume(browser, "accounts.read").statusCode()).isEqualTo(200);
        }
    }
}
