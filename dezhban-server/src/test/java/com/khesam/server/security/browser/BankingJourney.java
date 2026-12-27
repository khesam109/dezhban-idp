package com.khesam.server.security.browser;

import com.khesam.DezhbanApplication;
import com.khesam.access.api.*;
import com.khesam.authentication.api.Passwords;
import com.khesam.clients.api.*;
import com.khesam.clients.provisioning.IntrospectorPublisher;
import com.khesam.clients.security.DezhbanRegisteredClients;
import com.khesam.grants.api.GrantStore;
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
                    return "mobile".equals(id) ? Optional.of(new ClientPolicy(CLIENT, id,
                            ClientCategory.FIRST_PARTY_MOBILE, AUDIENCE, null, 1, Set.of(CALLBACK), SCOPES))
                            : Optional.empty();
                }
                public Optional<Identity> identify(UUID id) { return Optional.empty(); }
            };
        }
        @Bean @Primary RegisteredClientRepository registrations() {
            return new InMemoryRegisteredClientRepository(RegisteredClient.withId(CLIENT.toString()).clientId("mobile")
                    .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
                    .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                    .scopes(s -> s.addAll(SCOPES)).redirectUri(CALLBACK)
                    .clientSettings(ClientSettings.builder().requireProofKey(true)
                            .setting(DezhbanRegisteredClients.REVISION, 1L)
                            .setting(DezhbanRegisteredClients.CATEGORY, "FIRST_PARTY_MOBILE").build())
                    .tokenSettings(TokenSettings.builder().accessTokenTimeToLive(Duration.ofMinutes(5)).build()).build());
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
                        "--spring.profiles.active=authorization-code,token-lifecycle", "--dezhban.authorization.issuer=" + base,
                        "--spring.datasource.url=jdbc:h2:mem:banking;MODE=Oracle;INIT=CREATE SCHEMA IF NOT EXISTS DEZHBAN",
                        "--spring.datasource.password=", "--spring.datasource.hikari.connection-init-sql=",
                        "--spring.jpa.hibernate.ddl-auto=none");
             var http = HttpClient.newBuilder().sslContext(tls).build()) {
            var jdbc = app.getBean(JdbcTemplate.class);
            NativeHttpsTest.schema(jdbc);
            jdbc.execute(new ClassPathResource("native/banking.sql").getContentAsString(UTF_8));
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
}
