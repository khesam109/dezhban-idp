package com.khesam.server.security.browser;

import com.khesam.DezhbanApplication;
import com.khesam.authentication.api.*;
import com.khesam.authentication.api.HardwareTokens.*;
import com.khesam.authentication.application.HardwareProvisioner;
import com.sun.net.httpserver.*;

import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;
import tools.jackson.databind.json.JsonMapper;

import java.net.*;
import java.net.http.HttpResponse;
import java.security.*;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.*;

import static org.assertj.core.api.Assertions.*;

abstract class HttpsHardwareLab extends HttpsCodeLab {
    static final JsonMapper JSON = new JsonMapper();
    final String bearer = UUID.randomUUID().toString();
    volatile String state = "GOOD";
    final AtomicInteger calls = new AtomicInteger();
    TestCompanyToken company;
    String endpoint;
    Format format;
    int port;
    String renewalClient;
    String adminClient;
    String controlClient;
    String roleClient;
    String managementClient;
    boolean issuing = true;

    /** Only the TLS transport is synthetic. Use the real HTTP client and response correlation logic. */
    HttpsServer validator() throws Exception {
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

    ConfigurableApplicationContext start(boolean offline) {
        var properties = new HashMap<String, Object>();
        properties.putAll(signing());
        properties.put("dezhban.hardware.validator-token", bearer);
        var app = new SpringApplicationBuilder(DezhbanApplication.class);
        // Existing test PDBs may have no dedicated operator account. Only the test fixture may use the owner.
        if (offline && System.getenv("DEZHBAN_PROVISION_PASSWORD") == null) {
            app.initializers(ctx -> ctx.getEnvironment().getPropertySources().addFirst(
                    new org.springframework.core.env.MapPropertySource("testProvisioning", Map.of(
                            "spring.datasource.username", "DEZHBAN",
                            "spring.datasource.password", System.getenv("DEZHBAN_MIGRATION_PASSWORD")))));
        }
        String web = format == Format.RAW_RSA ? "hardware,authorization-code,token-lifecycle" : "hardware,authorization-lab";
        if (!offline && controlClient != null) properties.put("dezhban.admin.control-client-id", controlClient);
        if (!offline && roleClient != null) properties.put("dezhban.admin.role-client-id", roleClient);
        if (!offline && managementClient != null) properties.put("dezhban.admin.management-client-id", managementClient);
        if (!offline && adminClient != null) properties.put("dezhban.admin.client-id", adminClient);
        if (!offline && renewalClient != null) {
            web += ",authorization-consent";
            properties.put("dezhban.refresh.client-id", renewalClient);
            properties.put("dezhban.refresh.issuing", issuing);
        }
        return app.properties(properties).run("--spring.profiles.active=" + (offline ? "hardware-provision" : web),
                "--spring.datasource.url=" + url, "--server.address=127.0.0.1", "--server.port=" + (offline ? 0 : port),
                "--dezhban.authorization.issuer=https://127.0.0.1:" + port,
                "--server.ssl.enabled=true", "--server.ssl.key-store=" + temp.resolve("https.p12").toUri(),
                "--dezhban.lifecycle.client-revocation=true", "--dezhban.hardware.trust-profile=synthetic", "--dezhban.hardware.revision=1",
                "--dezhban.hardware.audience=https://sokan.example.org", "--dezhban.hardware.format=" + format,
                "--dezhban.hardware.scheme=PSS_SHA256", "--dezhban.hardware.validator-url=" + endpoint,
                "--dezhban.hardware.policy-oid=" + TestCompanyToken.POLICY,
                "--dezhban.hardware.ca-chain=" + temp.resolve("root.der"));
    }

    String fields(HttpResponse<String> page) {
        return "_csrf=" + field(page, "_csrf") + "&flow=" + field(page, "flow");
    }

    Challenge issue(Browser browser, String fields) throws Exception {
        var result = browser.send("/sokan/challenge", fields);
        assertThat(result.statusCode()).isEqualTo(200);
        return JSON.readValue(result.body(), Challenge.class);
    }

    String signed(Submission proof) {
        return "&id=" + proof.id() + "&format=" + proof.format() + "&certificateSha256="
                + proof.certificateSha256() + "&signature=" + proof.signature();
    }

    long enroll(HardwareProvisioner service, UUID subject, KeyPair pair, X509Certificate leaf) throws Exception {
        return service.bind(subject, "test-operator", leaf.getEncoded(), request -> {
            try { return company.sign(request, pair, leaf).signature(); }
            catch (Exception failure) { throw new AssertionError(failure); }
        });
    }
}
