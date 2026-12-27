package com.khesam.resourceserverlab;

import com.khesam.resourceserverlab.application.BankingService;
import com.sun.net.httpserver.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.web.servlet.HandlerInterceptor;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.boot.web.server.servlet.context.ServletWebServerApplicationContext;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

import javax.net.ssl.*;
import java.io.IOException;
import java.net.*;
import java.net.http.*;
import java.nio.file.Path;
import java.security.KeyStore;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.*;

@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class BankingHttpsTest {
    private static final String TOKEN = "test.bearer.value";
    private static final String SUBJECT = "10000000-1000-4000-8000-012345678901";
    private static final String AUDIENCE = "urn:dezhban:lab:banking";
    private final String secret = Base64.getUrlEncoder().withoutPadding().encodeToString(new byte[32]);
    private final AtomicInteger calls = new AtomicInteger();
    private final ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor();
    private String issuer, api;
    private HttpClient http;
    private HttpsServer upstream;
    private ServletWebServerApplicationContext app;
    private volatile String response;
    private volatile int status;
    private volatile boolean slow;
    private volatile boolean validRequest;
    private volatile String contentType;

    @TestConfiguration(proxyBeanMethods = false)
    static class ControllerProbe implements WebMvcConfigurer {
        final AtomicInteger entries = new AtomicInteger();

        @Override public void addInterceptors(InterceptorRegistry registry) {
            registry.addInterceptor(new HandlerInterceptor() {
                @Override public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) {
                    entries.incrementAndGet();
                    return true;
                }
            });
        }
    }

    @BeforeAll void start(@TempDir Path temp) throws Exception {
        var password = UUID.randomUUID().toString();
        var file = temp.resolve("test.p12");
        var builder = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "keytool").toString(),
                "-genkeypair", "-keystore", file.toString(), "-storetype", "PKCS12", "-storepass:env", "TEST_SECRET",
                "-alias", "test", "-keyalg", "EC", "-dname", "CN=localhost", "-ext", "SAN=IP:127.0.0.1", "-validity", "2");
        builder.environment().put("TEST_SECRET", password);
        assertThat(builder.inheritIO().start().waitFor()).isZero();
        var keys = KeyStore.getInstance(file.toFile(), password.toCharArray());
        var managers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        managers.init(keys, password.toCharArray());
        var trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        trust.init(keys);
        var tls = SSLContext.getInstance("TLS");
        tls.init(managers.getKeyManagers(), trust.getTrustManagers(), null);
        http = HttpClient.newBuilder().sslContext(tls).build();
        upstream = HttpsServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        upstream.setHttpsConfigurator(new HttpsConfigurator(tls));
        upstream.setExecutor(executor);
        upstream.createContext("/", this::answer);
        upstream.start();
        issuer = "https://127.0.0.1:" + upstream.getAddress().getPort();
        app = (ServletWebServerApplicationContext) new SpringApplicationBuilder(ResourceServerLabApplication.class, ControllerProbe.class)
                .properties(Map.of("server.ssl.key-store-password", password, "banking.secret", secret,
                        "spring.ssl.bundle.jks.dezhban.truststore.password", password))
                .run("--server.port=0", "--server.ssl.key-store=" + file.toUri(),
                        "--spring.ssl.bundle.jks.dezhban.truststore.location=" + file.toUri(),
                        "--spring.ssl.bundle.jks.dezhban.truststore.type=PKCS12",
                        "--banking.issuer=" + issuer, "--banking.audience=" + AUDIENCE,
                        "--banking.id=rs-test", "--banking.response-timeout=1500ms");
        api = "https://127.0.0.1:" + app.getWebServer().getPort();
    }

    @AfterAll void stop() {
        if (app != null) app.close();
        if (upstream != null) upstream.stop(0);
        if (http != null) http.close();
        executor.shutdownNow();
    }

    private void answer(HttpExchange exchange) throws IOException {
        try (exchange) {
            calls.incrementAndGet();
            String basic = "Basic " + Base64.getEncoder().encodeToString(("rs-test:" + secret).getBytes(UTF_8));
            var headers = exchange.getRequestHeaders();
            String form = new String(exchange.getRequestBody().readAllBytes(), UTF_8);
            validRequest = exchange.getRequestMethod().equals("POST")
                    && exchange.getRequestURI().toString().equals("/oauth2/introspect")
                    && List.of(basic).equals(headers.get("Authorization")) && !headers.containsKey("Cookie")
                    && !headers.containsKey("Transfer-Encoding")
                    && headers.getFirst("Content-Type").equals("application/x-www-form-urlencoded")
                    && Integer.toString(form.length()).equals(headers.getFirst("Content-Length"))
                    && form.equals("token=" + TOKEN);
            byte[] body = response.getBytes(UTF_8);
            if (status == 307) exchange.getResponseHeaders().set("Location", issuer + "/never");
            exchange.getResponseHeaders().set("Content-Type", contentType);
            exchange.sendResponseHeaders(status, 0); // Exercise the read limit even without Content-Length.
            if (slow) {
                try { Thread.sleep(4000); }
                catch (InterruptedException interrupted) { Thread.currentThread().interrupt(); return; }
            }
            exchange.getResponseBody().write(body);
        }
    }

    private String active(String scope) {
        return active(scope, Instant.now().getEpochSecond() - 1);
    }

    private String active(String scope, long issued) {
        return """
                {"active":true,"token_type":"Bearer","sub":"%s","jti":"20000000-1000-4000-8000-012345678902",
                 "client_id":"mobile","iss":"%s","aud":["%s"],"scope":"%s","iat":%d,"exp":%d}
                """.formatted(SUBJECT, issuer, AUDIENCE, scope, issued, issued + 300);
    }

    @BeforeEach void reset() {
        calls.set(0);
        slow = false;
        status = 200;
        contentType = "application/json";
        response = active("accounts.read");
    }

    private HttpRequest.Builder request(String path) {
        return HttpRequest.newBuilder(URI.create(api + path)).timeout(Duration.ofSeconds(8));
    }

    private HttpRequest.Builder authorized(String path) {
        return request(path).header("Authorization", "Bearer " + TOKEN);
    }

    private HttpResponse<String> check(HttpRequest.Builder request, int expected) throws Exception {
        var entries = app.getBean(ControllerProbe.class).entries;
        int before = entries.get();
        var result = http.send(request.build(), HttpResponse.BodyHandlers.ofString());
        if (expected == 400 || expected == 401 || expected == 503) assertThat(entries.get()).isEqualTo(before);
        if (expected == 200) assertThat(entries.get()).isEqualTo(before + 1);
        assertThat(result.statusCode()).isEqualTo(expected);
        assertThat(result.headers().firstValue("set-cookie")).isEmpty();
        assertThat(result.headers().firstValue("cache-control").orElseThrow()).contains("no-store");
        assertThat(result.body()).doesNotContain(TOKEN, secret, "upstream-internal");
        if (expected == 401) assertThat(result.headers().firstValue("WWW-Authenticate").orElseThrow()).startsWith("Bearer");
        if (expected == 403) assertThat(result.headers().firstValue("WWW-Authenticate").orElseThrow()).contains("insufficient_scope");
        if (expected == 503) assertThat(result.headers().firstValue("WWW-Authenticate")).isEmpty();
        return result;
    }

    @Test void everyRequestGetsANewDecisionAndNoCookieIsForwarded() throws Exception {
        var first = check(authorized("/api/accounts").header("Cookie", "JSESSIONID=ignored"), 200);
        assertThat(first.body()).contains(SUBJECT).doesNotContain("authorities", "jti");
        assertThat(validRequest).isTrue();
        response = "{\"active\":false}";
        check(authorized("/api/accounts"), 401);
        assertThat(calls.get()).isEqualTo(2);
    }

    @Test void missingOrAmbiguousCredentialsNeverReachDezhban() throws Exception {
        check(request("/api/accounts").header("Cookie", "JSESSIONID=ignored"), 401);
        check(authorized("/api/accounts").header("Authorization", "Bearer second"), 400);
        check(authorized("/api/accounts?access_token=x"), 400);
        check(authorized("/api/transfers").header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString("access_token=x")), 400);
        assertThat(calls.get()).isZero();
    }

    @Test void scopeChecksAreExactAndRoutesDenyByDefault() throws Exception {
        check(authorized("/api/transactions"), 403);
        check(authorized("/api/transfers").POST(HttpRequest.BodyPublishers.noBody()), 403);
        check(authorized("/api/accounts").POST(HttpRequest.BodyPublishers.noBody()), 403);
        check(authorized("/api/unlisted"), 403);
        response = active("ACCOUNTS.READ unrelated").replace("\"active\":true", "\"active\":true,\"roles\":[\"accounts.read\"]");
        check(authorized("/api/accounts"), 403);
        response = active("transactions.read transfers.write");
        check(authorized("/api/transactions"), 200);
        var result = check(authorized("/api/transfers").POST(HttpRequest.BodyPublishers.noBody()), 200);
        assertThat(result.body()).contains("\"preview\":true", "\"executed\":false");
    }

    @Test void directServiceInvocationAlsoRequiresTheTransferScope() {
        var service = app.getBean(BankingService.class);
        try {
            SecurityContextHolder.getContext().setAuthentication(
                    new TestingAuthenticationToken(SUBJECT, null, "SCOPE_accounts.read"));
            assertThatThrownBy(() -> service.preview(UUID.fromString(SUBJECT))).isInstanceOf(AccessDeniedException.class);
        } finally {
            SecurityContextHolder.clearContext();
        }
    }

    @Test void aTokenCanExpireBetweenIntrospectionAndUse() throws Exception {
        long now = Instant.now().getEpochSecond();
        response = active("accounts.read", now - 300);
        check(authorized("/api/accounts"), 401);
        response = active("accounts.read", now + 60);
        check(authorized("/api/accounts"), 503);
        response = active("accounts.read");
        contentType = "text/plain";
        check(authorized("/api/accounts"), 503);
    }

    @Test void rejectMalformedAndContradictoryResponses() throws Exception {
        String valid = active("accounts.read");
        for (String bad : List.of("{}", "null", "x".repeat(16385), valid + "{}",
                valid.replace("true", "\"true\""), valid.replace("true", "false,\"active\":true"),
                valid.replace(AUDIENCE, "other"), valid.replace(AUDIENCE, AUDIENCE + "\",\"other"),
                valid.replace(issuer, "https://other.example"), valid.replace(SUBJECT, "other"),
                valid.replace("\"exp\":", "\"other\":"), valid.replace("Bearer", "MAC"),
                valid.replace("accounts.read", "accounts.read accounts.read"))) {
            response = bad;
            check(authorized("/api/accounts"), 503);
        }
    }

    @Test void upstreamFailuresNeverPromptForNewUserCredentialsOrRetry() throws Exception {
        response = "upstream-internal";
        for (int code : List.of(307, 401, 403, 429, 500, 503)) {
            status = code;
            check(authorized("/api/accounts"), 503);
        }
        assertThat(calls.get()).isEqualTo(6);
    }

    @Test void timeoutAlsoCoversAStalledResponseBody() throws Exception {
        slow = true;
        check(authorized("/api/accounts"), 503);
        assertThat(calls.get()).isOne();
    }
}
