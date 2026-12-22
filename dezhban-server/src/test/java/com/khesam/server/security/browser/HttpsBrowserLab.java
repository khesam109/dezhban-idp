package com.khesam.server.security.browser;

import org.junit.jupiter.api.io.TempDir;
import org.springframework.core.io.ClassPathResource;

import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import java.net.*;
import java.net.http.*;
import java.nio.file.*;
import java.security.KeyStore;
import java.time.Duration;
import java.util.UUID;
import java.util.regex.Pattern;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;

abstract class HttpsBrowserLab {
    @TempDir Path temp;
    static final String PASSWORD = "sample موبایل 🔒 24";
    final String secret = UUID.randomUUID().toString();
    final String url = System.getenv("DEZHBAN_TEST_DB_URL");
    String base;
    SSLContext tls;

    void certificate() throws Exception {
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

    class Browser implements AutoCloseable {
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

    String field(HttpResponse<String> response, String name) {
        var matcher = Pattern.compile("name=\"" + name + "\" value=\"([^\"]+)\"").matcher(response.body());
        assertThat(matcher.find()).as(name + " on HTTP " + response.statusCode()).isTrue();
        return URLEncoder.encode(matcher.group(1), UTF_8);
    }

    String form(HttpResponse<String> page, String name, String password) {
        return "_csrf=" + field(page, "_csrf") + "&flow=" + field(page, "flow") + "&username=" + name
                + "&password=" + URLEncoder.encode(password, UTF_8) + "&client_id=untrusted";
    }

    String sql(String path) throws Exception {
        return new ClassPathResource("oracle/" + path + ".sql").getContentAsString(UTF_8);
    }

}
