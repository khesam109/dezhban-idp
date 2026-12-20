package com.khesam.server.security.browser;

import com.khesam.DezhbanApplication;
import com.khesam.authentication.api.Passwords;
import com.khesam.authentication.data.entity.LoginSessionResultEntity;
import com.khesam.authentication.data.repository.SessionResultStore;
import com.khesam.identity.api.*;
import jakarta.persistence.EntityManager;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.core.io.ClassPathResource;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;

import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import java.net.*;
import java.net.http.*;
import java.nio.file.*;
import java.security.KeyStore;
import java.time.*;
import java.util.*;
import java.util.concurrent.ThreadLocalRandom;
import java.util.regex.Pattern;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.*;

/** Real TLS, a browser cookie jar, two application lifetimes and the genuine Oracle grants. */
class OracleBrowserIT {
    @TempDir Path temp;
    private static final String PASSWORD = "sample موبایل 🔒 24";
    private static final String LEGACY = "{kc-pbkdf2-sha512-v1}210000$R3QkjEa58B4MySL3FfT4UA==$yzBkfLpA8fYs4kVTIu1Q6ri126gEwlt9NaLzp/TiA5RQfJA/xhNdFrjXQdgrDxD6uyFxgpeUnmgmXV2iGJF9/Q==";
    private final String secret = UUID.randomUUID().toString();
    private final String url = System.getenv("DEZHBAN_TEST_DB_URL");
    private String base;
    private SSLContext tls;

    @TestConfiguration(proxyBeanMethods = false)
    static class Faults {
        @Bean @Primary FailingStore failingStore(EntityManager em) { return new FailingStore(em); }
    }

    static class FailingStore extends SessionResultStore {
        private volatile boolean fail;
        FailingStore(EntityManager em) { super(em); }
        public void failNext() { fail = true; }
        @Override public void append(LoginSessionResultEntity result) {
            super.append(result);
            if (fail) {
                fail = false;
                throw new IllegalStateException("Simulated audit rollback");
            }
        }
    }

    private void certificate() throws Exception {
        // Trust only the temporary test certificate. Keep host verification enabled.
        Path keys = temp.resolve("https.p12");
        var builder = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "keytool").toString(),
                "-genkeypair", "-keystore", keys.toString(), "-storetype", "PKCS12", "-storepass:env", "TEST_SECRET",
                "-alias", "localhost", "-keyalg", "EC", "-dname", "CN=localhost", "-ext", "SAN=IP:127.0.0.1",
                "-validity", "2");
        builder.environment().put("TEST_SECRET", secret);
        assertThat(builder.inheritIO().start().waitFor()).isZero();
        var trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        trust.init(KeyStore.getInstance(keys.toFile(), secret.toCharArray()));
        tls = SSLContext.getInstance("TLS");
        tls.init(null, trust.getTrustManagers(), null);
    }

    private ConfigurableApplicationContext start() {
        var app = new SpringApplicationBuilder(DezhbanApplication.class, Faults.class)
                .properties(Map.of("server.ssl.key-store-password", secret))
                .run("--spring.datasource.url=" + url, "--server.address=127.0.0.1", "--server.port=0",
                        "--server.ssl.enabled=true", "--server.ssl.key-store=" + temp.resolve("https.p12").toUri(),
                        "--server.ssl.key-store-type=PKCS12", "--dezhban.browser.max-sessions=2",
                        "--dezhban.audit.emergency-directory=" + temp);
        base = "https://127.0.0.1:" + app.getEnvironment().getRequiredProperty("local.server.port");
        return app;
    }

    private class Browser implements AutoCloseable {
        final CookieManager cookies = new CookieManager(null, CookiePolicy.ACCEPT_ALL);
        final HttpClient http = HttpClient.newBuilder().sslContext(tls).cookieHandler(cookies)
                .followRedirects(HttpClient.Redirect.NEVER).build();

        HttpResponse<String> send(String path, String form) throws Exception {
            var request = HttpRequest.newBuilder(URI.create(base + path)).timeout(Duration.ofSeconds(20));
            if (form != null) request.header("Content-Type", "application/x-www-form-urlencoded")
                    .POST(HttpRequest.BodyPublishers.ofString(form));
            return http.send(request.build(), HttpResponse.BodyHandlers.ofString());
        }

        String cookie() {
            return cookies.getCookieStore().getCookies().stream().filter(c -> c.getName().equals("__Host-DEZHBAN"))
                    .findFirst().orElseThrow().getValue();
        }

        @Override public void close() { http.close(); }
    }

    private String field(HttpResponse<String> response, String name) {
        var matcher = Pattern.compile("name=\"" + name + "\" value=\"([^\"]+)\"").matcher(response.body());
        assertThat(matcher.find()).as(name + " on HTTP " + response.statusCode()).isTrue();
        return URLEncoder.encode(matcher.group(1), UTF_8);
    }

    private String form(HttpResponse<String> page, String name, String password) {
        return "_csrf=" + field(page, "_csrf") + "&flow=" + field(page, "flow") + "&username=" + name
                + "&password=" + URLEncoder.encode(password, UTF_8) + "&client_id=untrusted";
    }

    private String sql(String path) throws Exception {
        return new ClassPathResource("oracle/" + path + ".sql").getContentAsString(UTF_8);
    }

    private void rejectOldCookie(String cookie) throws Exception {
        try (var client = HttpClient.newBuilder().sslContext(tls).build()) {
            var replay = HttpRequest.newBuilder(URI.create(base + "/account"))
                    .header("Cookie", "__Host-DEZHBAN=" + cookie).build();
            assertThat(client.send(replay, HttpResponse.BodyHandlers.discarding()).statusCode()).isEqualTo(303);
        }
    }

    @Test
    void realBrowserLifecycleAndAudit() throws Exception {
        assertThat(url).startsWith("jdbc:oracle:thin:");
        certificate();
        String surviving;
        try (var owner = new SpringApplicationBuilder(DezhbanApplication.class)
                .run("--spring.profiles.active=migrate", "--spring.datasource.url=" + url);
             var app = start(); var browser = new Browser()) {
            var audit = owner.getBean(JdbcTemplate.class);
            var runtime = app.getBean(JdbcTemplate.class);
            var accounts = app.getBean(Accounts.class);
            var name = "0" + ThreadLocalRandom.current().nextInt(100000000, 1000000000);
            var details = new PersonalDetails("Example", "Person", LocalDate.of(1990, 1, 1));
            var verified = Instant.parse("2025-01-01T00:00:00Z");
            var initial = accounts.provisionMobile(new VerifiedMobileIdentity(name, details, "+12025550120", verified, verified));
            var user = accounts.activate(initial.id(), initial.version());
            var row = app.getBean(Passwords.class).enroll(user.id(), user.version(), PASSWORD);
            for (String operation : List.of("read", "update", "delete")) {
                String statement = sql("browser/" + operation);
                assertThatThrownBy(() -> runtime.execute(statement)).isInstanceOf(DataAccessException.class);
            }

            assertThat(browser.send("/account", null).statusCode()).isEqualTo(303);
            var page = browser.send("/login", null);
            assertThat(page.statusCode()).isEqualTo(200);
            assertThat(page.headers().firstValue("Set-Cookie").orElseThrow())
                    .contains("__Host-DEZHBAN=", "Path=/", "Secure", "HttpOnly", "SameSite=Lax")
                    .doesNotContain("Domain=", "Max-Age=");
            String anonymous = browser.cookie();
            // Another browser has a valid form of its own, but cannot use this CSRF token.
            try (var other = new Browser()) {
                var otherPage = other.send("/login", null);
                var mixed = form(otherPage, name, PASSWORD).replace(field(otherPage, "_csrf"), field(page, "_csrf"));
                assertThat(other.send("/login", mixed).statusCode()).isEqualTo(403);
                var foreign = form(page, name, PASSWORD).replace(field(page, "_csrf"), field(otherPage, "_csrf"));
                assertThat(other.send("/login", foreign).statusCode()).isEqualTo(409);
                assertThat(audit.queryForList(sql("browser/history"), user.id())).isEmpty();
                // Closing a browser leaves its anonymous server session alive until expiry.
            }
            var wrong = browser.send("/login", form(page, name, "incorrect"));
            assertThat(wrong.statusCode()).isEqualTo(401);
            assertThat(wrong.body()).doesNotContain(name, "incorrect");
            assertThat(field(wrong, "flow")).isEqualTo(field(page, "flow"));
            var good = browser.send("/login", form(wrong, name, PASSWORD));
            assertThat(good.statusCode()).isEqualTo(303);
            assertThat(good.headers().firstValue("Location")).contains("/account");
            var authenticated = browser.cookie();
            assertThat(authenticated).isNotEqualTo(anonymous);
            rejectOldCookie(anonymous);
            var account = browser.send("/account", null);
            assertThat(account.statusCode()).isEqualTo(200);
            assertThat(account.body()).doesNotContain(name, PASSWORD);
            assertThat(browser.send("/logout", "_csrf=" + field(page, "_csrf")).statusCode()).isEqualTo(403);
            var logout = browser.send("/logout", "_csrf=" + field(account, "_csrf"));
            assertThat(logout.statusCode()).isEqualTo(303);
            assertThat(logout.headers().firstValue("Set-Cookie").orElseThrow()).contains("__Host-DEZHBAN=;", "Expires=", "Secure", "Path=/");
            assertThat(browser.cookies.getCookieStore().getCookies()).isEmpty();
            rejectOldCookie(authenticated);

            String history = sql("browser/history");
            var rows = audit.queryForList(history, user.id());
            assertThat(rows).hasSize(2);
            assertThat(rows.getFirst().get("CORRELATION_ID")).isEqualTo(rows.getLast().get("CORRELATION_ID"));
            assertThat(rows.getFirst().get("SESSION_OUTCOME")).isNull();
            assertThat(rows.getLast().get("SESSION_REASON")).isEqualTo("CONTEXT_SAVED");
            assertThat(rows).allSatisfy(item -> {
                assertThat(item.get("OAUTH_CLIENT_ID")).isNull();
                assertThat((byte[]) item.get("SOURCE_TAG")).hasSize(32);
            });

            // The password transaction must survive a subsequent browser audit failure.
            runtime.update(sql("passwords/fixture"), LEGACY, row.id());
            app.getBean(FailingStore.class).failNext();
            var next = browser.send("/login", null);
            assertThat(browser.send("/login", form(next, name, PASSWORD)).statusCode()).isEqualTo(503);
            assertThat(browser.send("/account", null).statusCode()).isEqualTo(303);
            var last = audit.queryForList(history, user.id()).getLast();
            assertThat(last.get("REASON_CODE")).isEqualTo("UPGRADED");
            assertThat(last.get("SESSION_OUTCOME")).isNull();
            assertThat(temp.resolve(last.get("ID") + ".session.log")).exists();
            assertThat(runtime.queryForMap(sql("passwords/credential"), row.id()).get("PASSWORD_HASH").toString())
                    .startsWith("{dezhban-argon2id-v1}");

            next = browser.send("/login", null);
            assertThat(browser.send("/login", form(next, name, PASSWORD)).statusCode()).isEqualTo(303);
            try (var excess = new Browser()) {
                assertThat(excess.send("/login", null).statusCode()).isEqualTo(503);
                var signedIn = browser.send("/account", null);
                assertThat(signedIn.statusCode()).isEqualTo(200);
                assertThat(browser.send("/logout", "_csrf=" + field(signedIn, "_csrf")).statusCode()).isEqualTo(303);
                var fresh = excess.send("/login", null);
                assertThat(fresh.statusCode()).isEqualTo(200);
                assertThat(excess.send("/login", form(fresh, name, PASSWORD)).statusCode()).isEqualTo(303);
                surviving = excess.cookie();
            }
        }
        try (var restarted = start()) {
            assertThat(restarted.isActive()).isTrue();
            rejectOldCookie(surviving);
        }
    }
}
