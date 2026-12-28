package com.khesam.server.security.browser;

import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jwt.SignedJWT;
import tools.jackson.databind.json.JsonMapper;

import java.net.URI;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.ConnectException;
import java.net.URLDecoder;
import java.net.http.*;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.interfaces.RSAPublicKey;
import java.time.*;
import java.util.*;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;

abstract class HttpsCodeLab extends HttpsBrowserLab {
    static final String VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    private RSAPublicKey verificationKey;

    @Override void certificate() throws Exception {
        super.certificate();
        var path = temp.resolve("signing.p12");
        var builder = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "keytool").toString(),
                "-genkeypair", "-keystore", path.toString(), "-storetype", "PKCS12", "-storepass:env", "TEST_SECRET",
                "-alias", "jwt-test", "-keyalg", "RSA", "-keysize", "3072", "-dname", "CN=GrantTest", "-validity", "2");
        builder.environment().put("TEST_SECRET", secret);
        assertThat(builder.inheritIO().start().waitFor()).isZero();
        verificationKey = (RSAPublicKey) KeyStore.getInstance(path.toFile(), secret.toCharArray())
                .getCertificate("jwt-test").getPublicKey();
    }

    Map<String, Object> signing() {
        return Map.of("server.ssl.key-store-password", secret, "dezhban.authorization.signing-password", secret,
                "dezhban.authorization.key-id", "jwt-test", "dezhban.authorization.signing-store", temp.resolve("signing.p12").toString());
    }

    static int freePort() throws Exception {
        try (var socket = new ServerSocket(0)) { return socket.getLocalPort(); }
    }

    Process startLab(int port, String credential, String audience, String apiId) throws Exception {
        Path jar = Path.of(System.getProperty("banking.lab.jar"));
        assertThat(jar).isAbsolute().isRegularFile();
        var process = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                "-jar", jar.toString(), "--server.port=" + port, "--server.ssl.key-store=" + temp.resolve("https.p12").toUri(),
                "--spring.ssl.bundle.jks.dezhban.truststore.location=" + temp.resolve("https.p12").toUri(),
                "--spring.ssl.bundle.jks.dezhban.truststore.type=PKCS12",
                "--banking.dpop-origin=https://127.0.0.1:" + port,
                "--banking.issuer=" + base, "--banking.audience=" + audience, "--banking.id=" + apiId);
        // The child has no access to credentials from the parent's environment.
        process.environment().clear();
        process.environment().put("SERVER_SSL_KEYSTOREPASSWORD", secret);
        process.environment().put("SPRING_SSL_BUNDLE_JKS_DEZHBAN_TRUSTSTORE_PASSWORD", secret);
        process.environment().put("BANKING_SECRET", credential);
        return process.directory(temp.toFile()).redirectErrorStream(true)
                .redirectOutput(temp.resolve("lab.log").toFile()).start();
    }

    void ready(int port, Process process) throws Exception {
        var deadline = Instant.now().plusSeconds(40);
        while (process.isAlive() && Instant.now().isBefore(deadline)) {
            try (var socket = new Socket("127.0.0.1", port)) { return; }
            catch (ConnectException starting) { Thread.sleep(100); }
        }
        throw new AssertionError("Banking API failed to start");
    }

    String code(HttpResponse<String> response) {
        assertThat(response.statusCode()).as("authorization redirect").isEqualTo(303);
        var location = response.headers().firstValue("location").orElseThrow();
        assertThat(location).startsWith(AuthorizationFixture.CALLBACK + "?code=");
        var values = new HashMap<String, String>();
        for (String part : URI.create(location).getRawQuery().split("&")) {
            var pair = part.split("=", 2);
            assertThat(values.put(pair[0], URLDecoder.decode(pair[1], UTF_8))).isNull();
        }
        assertThat(values).containsOnlyKeys("state", "code").containsEntry("state", "example-only");
        return values.get("code");
    }

    String exchange(AuthorizationFixture client, String code) {
        return "grant_type=authorization_code&client_id=" + client.client + "&code=" + code
                + "&redirect_uri=" + AuthorizationFixture.CALLBACK + "&code_verifier=" + VERIFIER;
    }

    HttpResponse<String> postToken(String body, String basic) throws Exception {
        return postOAuth("token", body, basic);
    }

    HttpResponse<String> postOAuth(String path, String body, String basic) throws Exception {
        // Fresh connection and no CookieHandler. Redemption cannot rely on the browser container.
        try (var http = HttpClient.newBuilder().sslContext(tls).followRedirects(HttpClient.Redirect.NEVER).build()) {
            var req = HttpRequest.newBuilder(URI.create(base + "/oauth2/" + path)).timeout(Duration.ofSeconds(15))
                    .header("Content-Type", "application/x-www-form-urlencoded");
            if (basic != null) req.header("Authorization", "Basic " + Base64.getEncoder().encodeToString(basic.getBytes(UTF_8)));
            var response = http.send(req.POST(HttpRequest.BodyPublishers.ofString(body)).build(), HttpResponse.BodyHandlers.ofString());
            assertThat(response.headers().firstValue("set-cookie")).isEmpty();
            assertThat(response.headers().firstValue("location")).isEmpty();
            assertThat(response.headers().firstValue("cache-control")).hasValueSatisfying(v -> assertThat(v).contains("no-store"));
            return response;
        }
    }

    String verify(HttpResponse<String> response, AuthorizationFixture client, UUID subject) throws Exception {
        return verify(response, client.client, client.scope, subject);
    }

    String verify(HttpResponse<String> response, String clientId, String scope, UUID subject) throws Exception {
        return verify(response, clientId, scope, subject, false);
    }

    String verify(HttpResponse<String> response, String clientId, String scope, UUID subject, boolean renewable) throws Exception {
        return verify(response, clientId, scope, subject, renewable, null);
    }

    String verify(HttpResponse<String> response, String clientId, String scope, UUID subject,
                  boolean renewable, String jkt) throws Exception {
        assertThat(response.statusCode()).as("token response").isEqualTo(200);
        var result = new JsonMapper().readTree(response.body());
        assertThat(result.has("refresh_token")).isEqualTo(renewable);
        assertThat(result.has("id_token")).isFalse();
        assertThat(result.get("token_type").asString()).isEqualToIgnoringCase(jkt == null ? "Bearer" : "DPoP");
        var jwt = SignedJWT.parse(result.get("access_token").asString());
        assertThat(jwt.getHeader().getAlgorithm().getName()).isEqualTo("RS256");
        assertThat(jwt.getHeader().getKeyID()).isEqualTo("jwt-test");
        assertThat(jwt.getHeader().getType().toString()).isEqualTo("at+jwt");
        assertThat(jwt.verify(new RSASSAVerifier(verificationKey))).isTrue();
        var claims = jwt.getJWTClaimsSet();
        if (jkt == null) assertThat(claims.getClaim("cnf")).isNull();
        else assertThat(claims.getJSONObjectClaim("cnf")).containsExactlyEntriesOf(Map.of("jkt", jkt));
        assertThat(claims.getIssuer()).isEqualTo(base);
        assertThat(claims.getAudience()).containsExactly("urn:test:api");
        assertThat(claims.getSubject()).isEqualTo(subject.toString());
        assertThat(claims.getStringClaim("client_id")).isEqualTo(clientId);
        assertThat(claims.getStringClaim("scope")).isEqualTo(scope);
        assertThat(claims.getClaims().keySet()).doesNotContain("username", "roles", "authenticator_id", "national_id");
        assertThat(claims.getExpirationTime().toInstant()).isAfter(Instant.now()).isEqualTo(claims.getIssueTime().toInstant().plusSeconds(300));
        return UUID.fromString(claims.getJWTID()).toString();
    }
}
