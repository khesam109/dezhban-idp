package com.khesam.server.security.browser;

import com.khesam.DezhbanApplication;
import com.khesam.authentication.domain.EnrollmentPolicy;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;
import tools.jackson.databind.json.JsonMapper;

import javax.net.ssl.*;
import java.net.*;
import java.net.http.*;
import java.nio.file.*;
import java.security.*;
import java.time.*;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ThreadLocalRandom;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;

/** Opt-in simulator, only on the test classpath. All traffic, including the back channel, uses TLS. */
class EnrollmentLab implements AutoCloseable {
    private static final JsonMapper JSON = JsonMapper.builder().build();
    static final String BLOCKED = "known compromised password";
    private final String secret = random();
    private final String lookup = random();
    final String issue = random();
    final String url = System.getenv("DEZHBAN_TEST_DB_URL");
    final Map<String, Map<String, String>> evidence = new ConcurrentHashMap<>();
    private HttpsServer source;
    private SSLContext tls;
    private HttpClient backend;
    ConfigurableApplicationContext app;
    String base;
    volatile boolean offline;

    private static String random() { return UUID.randomUUID().toString() + UUID.randomUUID(); }

    void start(Path temp, Class<?>... extra) throws Exception {
        assertThat(url).startsWith("jdbc:oracle:thin:");
        var cert = temp.resolve("lab.p12");
        var builder = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "keytool").toString(),
                "-genkeypair", "-keystore", cert.toString(), "-storetype", "PKCS12", "-storepass:env", "LAB_PASSWORD",
                "-alias", "localhost", "-keyalg", "EC", "-dname", "CN=localhost", "-ext", "SAN=IP:127.0.0.1",
                "-validity", "2");
        builder.environment().put("LAB_PASSWORD", secret);
        assertThat(builder.inheritIO().start().waitFor()).isZero();
        var keys = KeyStore.getInstance(cert.toFile(), secret.toCharArray());
        var ca = Files.write(temp.resolve("lab.cer"), keys.getCertificate("localhost").getEncoded());
        var trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        trust.init(keys);
        var managers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        managers.init(keys, secret.toCharArray());
        tls = SSLContext.getInstance("TLS");
        tls.init(managers.getKeyManagers(), trust.getTrustManagers(), null);
        backend = client();
        source = HttpsServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        source.setHttpsConfigurator(new HttpsConfigurator(tls));
        source.createContext("/result", exchange -> {
            try (exchange) {
                if (!exchange.getRequestMethod().equals("POST") || !("Bearer " + lookup)
                        .equals(exchange.getRequestHeaders().getFirst("Authorization"))) {
                    exchange.sendResponseHeaders(403, -1);
                    return;
                }
                var id = JSON.readTree(exchange.getRequestBody()).path("correlationId").asString();
                if (offline || !evidence.containsKey(id)) {
                    exchange.sendResponseHeaders(offline ? 503 : 404, -1);
                    return;
                }
                byte[] data = JSON.writeValueAsBytes(evidence.get(id));
                exchange.getResponseHeaders().set("Content-Type", "application/json");
                exchange.sendResponseHeaders(200, data.length);
                exchange.getResponseBody().write(data);
            }
        });
        source.start();
        byte[] key = new byte[32];
        new SecureRandom().nextBytes(key);
        var keyFile = Files.writeString(temp.resolve("keys.properties"), "test=" + Base64.getEncoder().encodeToString(key));
        var blocked = Files.writeString(temp.resolve("blocked.txt"), HexFormat.of().formatHex(EnrollmentPolicy.digest(BLOCKED)));
        app = new SpringApplicationBuilder(DezhbanApplication.class).sources(extra)
                .properties(Map.of("server.ssl.key-store-password", secret, "dezhban.enrollment.issue-token", issue,
                        "dezhban.enrollment.lookup-token", lookup))
                .run("--spring.profiles.active=enrollment", "--spring.datasource.url=" + url, "--server.address=127.0.0.1",
                        "--server.port=0", "--server.ssl.enabled=true", "--server.ssl.key-store=" + cert.toUri(),
                        "--server.ssl.key-store-type=PKCS12", "--dezhban.enrollment.key-id=test",
                        "--dezhban.enrollment.endpoint=https://127.0.0.1:" + source.getAddress().getPort() + "/result",
                        "--dezhban.enrollment.keys-file=" + keyFile, "--dezhban.enrollment.ca-file=" + ca,
                        "--dezhban.enrollment.blocklist=" + blocked, "--dezhban.audit.emergency-directory=" + temp);
        base = "https://127.0.0.1:" + app.getEnvironment().getRequiredProperty("local.server.port");
    }

    HttpClient client() {
        return HttpClient.newBuilder().sslContext(tls).cookieHandler(new CookieManager(null, CookiePolicy.ACCEPT_ALL))
                .followRedirects(HttpClient.Redirect.NEVER).build();
    }

    String attempt() {
        var id = UUID.randomUUID().toString();
        var now = Instant.now().minusSeconds(1);
        var data = new HashMap<String, String>();
        data.put("correlationId", id);
        data.put("purpose", "MOBILE_REGISTRATION");
        data.put("status", "VERIFIED");
        data.put("startedAt", now.minusSeconds(60).toString());
        data.put("expiresAt", now.plusSeconds(1740).toString());
        data.put("nationalId", "0" + ThreadLocalRandom.current().nextInt(100000000, 1000000000));
        data.put("firstName", "Example");
        data.put("lastName", "Person");
        data.put("birthDate", "1990-01-01");
        data.put("mobile", "+12025550120");
        data.put("identityVerifiedAt", now.toString());
        data.put("mobileVerifiedAt", now.toString());
        evidence.put(id, data);
        return id;
    }

    HttpResponse<String> send(String id, String token) throws Exception {
        var request = HttpRequest.newBuilder(URI.create(base + "/internal/mobile-enrollments"))
                .timeout(Duration.ofSeconds(20)).header("Content-Type", "text/plain")
                .header("Authorization", "Bearer " + token).POST(HttpRequest.BodyPublishers.ofString(id)).build();
        return backend.send(request, HttpResponse.BodyHandlers.ofString());
    }

    record Grant(String ticket, String code) {
        @Override public String toString() { return "Test grant [redacted]"; }
    }

    Grant issue(String id) throws Exception {
        var result = send(id, issue);
        assertThat(result.statusCode()).isEqualTo(201);
        assertThat(result.headers().allValues("Set-Cookie")).isEmpty();
        var data = JSON.readTree(result.body());
        return new Grant(data.path("ticket").asString(), data.path("code").asString());
    }

    @Test void interactive(@TempDir Path temp) throws Exception {
        // Explicit opt-in only. A local file stands in for the trusted app screen. No fixture
        // endpoints are added to the server and no ticket, code or password is printed.
        try (this) {
            start(temp);
            var id = attempt();
            var grant = issue(id);
            var screen = Files.writeString(temp.resolve("mobile.html"), """
                    <!doctype html><meta charset="utf-8"><meta name="referrer" content="no-referrer">
                    <title>Dezhban test app</title>
                    <h1>Verified test identity</h1>
                    <p>Username <strong>%s</strong></p><p>App code <strong>%s</strong></p>
                    <a href="%s/enroll#%s" rel="noreferrer">Open registration</a>
                    """.formatted(evidence.get(id).get("nationalId"), grant.code(), base, grant.ticket()), UTF_8);
            System.out.println("Synthetic mobile screen " + screen.toUri());
            System.out.println("Test certificate SHA-256 " + HexFormat.ofDelimiter(":").formatHex(
                    MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(temp.resolve("lab.cer")))));
            // Deleting this test screen ends the lab early.
            for (int i = 0; i < 600 && Files.exists(screen); i++) Thread.sleep(Duration.ofSeconds(1));
        }
    }

    @Override public void close() {
        if (app != null) app.close();
        if (source != null) source.stop(0);
        if (backend != null) backend.close();
    }
}
