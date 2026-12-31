package com.khesam.server.security.browser;

import com.khesam.DezhbanApplication;
import com.khesam.authentication.api.Passwords;
import com.khesam.clients.provisioning.IntrospectorPublisher;
import com.khesam.grants.api.SigningKeyUsage;
import com.khesam.identity.api.*;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.jdbc.core.JdbcTemplate;
import tools.jackson.databind.json.JsonMapper;

import java.nio.file.*;
import java.security.*;
import java.time.*;
import java.util.*;
import java.util.concurrent.ThreadLocalRandom;

import static com.khesam.clients.api.ClientCategory.FIRST_PARTY_MOBILE;
import static org.assertj.core.api.Assertions.*;

// Every unexpired token in this PDB must be covered by our disposable keys.
// Other ITs intentionally use independent signing stores, so do not share their live data.
@EnabledIfEnvironmentVariable(named = "DEZHBAN_ROTATION_TEST_DB_URL", matches = "jdbc:oracle:thin:.+")
class OracleSigningRotationIT extends HttpsCodeLab {
    private final String database = System.getenv("DEZHBAN_ROTATION_TEST_DB_URL");
    private int port;
    private String api;
    private final Map<String, KeyStore> stores = new HashMap<>();

    private void prepare() throws Exception {
        certificate();
        port = freePort();
        base = "https://127.0.0.1:" + port;
        var path = temp.resolve("signing.p12");
        stores.put("jwt-test", KeyStore.getInstance(path.toFile(), secret.toCharArray()));
        var second = temp.resolve("second.p12");
        var builder = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "keytool").toString(),
                "-genkeypair", "-keystore", second.toString(), "-storetype", "PKCS12", "-storepass:env", "TEST_SECRET",
                "-alias", "jwt-b", "-keyalg", "RSA", "-keysize", "3072", "-dname", "CN=Second", "-validity", "2");
        builder.environment().put("TEST_SECRET", secret);
        assertThat(builder.inheritIO().start().waitFor()).isZero();
        stores.put("jwt-b", KeyStore.getInstance(second.toFile(), secret.toCharArray()));
    }

    private ConfigurableApplicationContext start(String active, String prior) throws Exception {
        var path = temp.resolve("candidate.p12");
        var candidate = KeyStore.getInstance("PKCS12");
        candidate.load(null, null);
        var source = stores.get(active);
        candidate.setKeyEntry(active, source.getKey(active, secret.toCharArray()), secret.toCharArray(),
                source.getCertificateChain(active));
        if (prior != null) candidate.setCertificateEntry(prior, stores.get(prior).getCertificate(prior));
        try (var output = Files.newOutputStream(path)) { candidate.store(output, secret.toCharArray()); }

        // Test approval is based on the original fixtures, independent of the candidate.
        var lines = new ArrayList<>(List.of("issuer " + base, "active " + active));
        for (String id : stores.keySet()) {
            if (!id.equals(active) && !id.equals(prior)) continue;
            var spki = stores.get(id).getCertificate(id).getPublicKey().getEncoded();
            lines.add("key " + id + " " + HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(spki)));
        }
        var approval = Files.write(temp.resolve("approval.txt"), lines);
        return new SpringApplicationBuilder(DezhbanApplication.class).properties(signing())
                .run("--spring.datasource.url=" + database, "--server.address=127.0.0.1", "--server.port=" + port,
                        "--server.ssl.enabled=true", "--server.ssl.key-store=" + temp.resolve("https.p12").toUri(),
                        "--spring.profiles.active=authorization-code,token-lifecycle,signing-guard",
                        "--dezhban.authorization.issuer=" + base, "--dezhban.authorization.signing-store=" + path,
                        "--dezhban.authorization.key-id=" + active, "--dezhban.authorization.signing-approval=" + approval,
                        "--dezhban.authorization.previous-key-ids=" + (prior == null ? "" : prior));
    }

    private record Issued(String body, String jwt) {}

    private Issued login(Browser browser, AuthorizationFixture client, String username, String kid) throws Exception {
        // After a restart this must present login even with the previous Tomcat cookie.
        var page = client.open(browser);
        var login = browser.send("/login", form(page, username, PASSWORD));
        var code = code(browser.send(AuthorizationFixture.destination(login, "result"), null));
        var body = exchange(client, code);
        var response = postToken(body, null);
        assertThat(response.statusCode()).isEqualTo(200);
        var jwt = new JsonMapper().readTree(response.body()).get("access_token").asString();
        assertThat(SignedJWT.parse(jwt).getHeader().getKeyID()).isEqualTo(kid);
        return new Issued(body, jwt);
    }

    private void active(Issued value, boolean expected) throws Exception {
        var response = postOAuth("introspect", "token=" + value.jwt(), api);
        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.body()).contains("\"active\":" + expected);
    }

    @Test void rotateThenRollBackWithLiveTokens() throws Exception {
        prepare();
        try (var owner = new SpringApplicationBuilder(DezhbanApplication.class)
                .run("--spring.profiles.active=migrate", "--spring.datasource.url=" + database);
             var browser = new Browser()) {
            var audit = owner.getBean(JdbcTemplate.class);
            var id = "rs-" + UUID.randomUUID();
            api = id + ":" + new IntrospectorPublisher(audit.getDataSource())
                    .provision(id, "urn:test:api", Instant.now().plusSeconds(600));
            String username = "0" + ThreadLocalRandom.current().nextInt(100000000, 1000000000);
            AuthorizationFixture client;
            Issued a, b;
            try (var first = start("jwt-test", null)) {
                assertThat(first.getBean(SigningKeyUsage.class).read(2).lastExpiry()).isEmpty();
                var accounts = first.getBean(Accounts.class);
                var verified = Instant.parse("2025-01-01T00:00:00Z");
                var initial = accounts.provisionMobile(new VerifiedMobileIdentity(username,
                        new PersonalDetails("Synthetic", "Person", LocalDate.of(1990, 1, 1)), "+12025550120", verified, verified));
                var user = accounts.activate(initial.id(), initial.version());
                first.getBean(Passwords.class).enroll(user.id(), user.version(), PASSWORD);
                client = new AuthorizationFixture(audit, user.id(), FIRST_PARTY_MOBILE);
                a = login(browser, client, username, "jwt-test");
                active(a, true);
            }
            assertThatThrownBy(() -> start("jwt-b", null).close())
                    .hasRootCauseMessage("Outstanding access tokens require signing key coverage");
            try (var rotated = start("jwt-b", "jwt-test")) {
                active(a, true);
                b = login(browser, client, username, "jwt-b");
                active(b, true);
                assertThat(rotated.getBean(SigningKeyUsage.class).read(2).lastExpiry())
                        .containsOnlyKeys("jwt-test", "jwt-b");
                // Confirmed code reuse revokes A. Retain its key conservatively through expiry.
                assertThat(postToken(a.body(), null).body()).contains("invalid_grant");
                active(a, false);
                active(b, true);
            }
            try (var rollback = start("jwt-test", "jwt-b")) {
                assertThat(rollback.getBean(SigningKeyUsage.class).read(2).lastExpiry())
                        .containsOnlyKeys("jwt-test", "jwt-b");
                active(a, false);
                active(b, true);
            }
        }
    }
}
