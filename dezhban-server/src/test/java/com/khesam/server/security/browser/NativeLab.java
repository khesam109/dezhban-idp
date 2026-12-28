package com.khesam.server.security.browser;

import com.khesam.authentication.api.DeviceBound;
import com.khesam.authentication.security.devicebound.DeviceProfile;
import com.khesam.clients.api.ClientPolicy;
import com.khesam.clients.provisioning.IntrospectorPublisher;
import com.khesam.grants.api.GrantStore;
import com.khesam.grants.api.TokenLifecycle;
import com.khesam.grants.operations.GrantRevoker;
import com.khesam.server.security.authorization.InstallationVerifier;
import com.khesam.server.security.authorization.NativeFlowService.Prepared;

import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.jdbc.core.JdbcTemplate;
import tools.jackson.databind.json.JsonMapper;

import java.net.*;
import java.net.http.HttpResponse;
import java.security.*;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;

import static com.khesam.authentication.security.devicebound.DeviceProof.*;
import static com.khesam.grants.operations.GrantRevoker.Reason.*;
import static com.khesam.grants.operations.GrantRevoker.Result.*;
import static com.khesam.server.security.browser.AuthorizationFixture.*;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

abstract class NativeLab extends HttpsCodeLab {
    private static final String PKCE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    private static final JsonMapper JSON = new JsonMapper();
    private static final UUID TAG = UUID.randomUUID();

    @TestConfiguration(proxyBeanMethods = false)
    static class Android {
        volatile boolean retired;
        // Deliberately synthetic. A digest is never sufficient attestation outside this fixture.
        @Bean InstallationVerifier installationVerifier() {
            return new InstallationVerifier() {
                public Policy current(UUID id) { return retired ? null : new Policy("lab-android", "v2"); }
                public UUID attest(UUID registration, Policy policy, byte[] challenge, PublicKey key, byte[] evidence) {
                    return Arrays.equals(evidence, fields("fixture", challenge, key.getEncoded())) ? TAG : null;
                }
                public boolean attestProof(UUID registration, Policy policy, UUID tag, PublicKey installation,
                                           String handle, byte[] challenge, PublicKey key, byte[] evidence) {
                    return TAG.equals(tag) && Arrays.equals(evidence,
                            fields("fixture-proof", challenge, installation.getEncoded(), key.getEncoded()));
                }
                public boolean associates(UUID registration, Policy policy, UUID tag, String spki, String handle, String key) {
                    return TAG.equals(tag);
                }
            };
        }
        @Bean DeviceProfile profile() {
            return new DeviceProfile() {
                public String id() { return "lab-android"; }
                public String version() { return "v2"; }
                public DeviceBound.Platform platform() { return DeviceBound.Platform.ANDROID; }
                public boolean trusted(byte[] anchor) { return Arrays.equals(anchor, new byte[32]); }
                public byte[] attest(byte[] evidence, byte[] challenge, PublicKey key) {
                    return Arrays.equals(evidence, fields("fixture", challenge, key.getEncoded())) ? new byte[32] : null;
                }
            };
        }
    }

    static KeyPair pair() throws Exception {
        var generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        return generator.generateKeyPair();
    }

    static String sign(KeyPair key, byte[] message) throws Exception {
        var signer = Signature.getInstance("SHA256withECDSA");
        signer.initSign(key.getPrivate());
        signer.update(message);
        return encode(signer.sign());
    }

    byte[] intent(Prepared f, String stage, String value) {
        return fields("native-v2", stage, f.flow(), f.nonce(), f.commitment(), f.profile(), f.policy(), f.expires(), value);
    }

    HttpResponse<String> nativePost(String operation, String body) throws Exception {
        try (var app = new Browser()) {
            var result = app.send("/native/" + operation, body);
            assertThat(result.headers().firstValue("set-cookie")).isEmpty();
            assertThat(result.headers().firstValue("cache-control")).hasValueSatisfying(v -> assertThat(v).contains("no-store"));
            return result;
        }
    }

    Prepared begin(KeyPair installation, String request) throws Exception {
        var start = nativePost("prepare", request);
        assertThat(start.statusCode()).as("prepare").isEqualTo(200);
        var f = JSON.readValue(start.body(), Prepared.class);
        var spki = encode(installation.getPublic().getEncoded());
        var proof = request + "&flow_id=" + f.flow() + "&installation_key=" + spki
                + "&installation_signature=" + sign(installation, intent(f, "possession", spki)) + "&evidence=";
        assertThat(nativePost("attest", proof + encode(random())).statusCode()).isEqualTo(400);
        var evidence = encode(fields("fixture", intent(f, "attest", ""), installation.getPublic().getEncoded()));
        assertThat(nativePost("attest", proof + evidence).statusCode()).as("attest").isEqualTo(204);
        return f;
    }

    DeviceBound.Challenge start(Prepared f, KeyPair installation, String form, String code) throws Exception {
        var request = form + "&installation_signature=" + sign(installation, intent(f, "reserve", code));
        var result = nativePost("challenge", request);
        assertThat(result.statusCode()).as("challenge").isEqualTo(200);
        assertThat(nativePost("challenge", request).statusCode()).isEqualTo(400);
        return JSON.readValue(result.body(), DeviceBound.Challenge.class);
    }

    record Tokens(HttpResponse<String> browser, HttpResponse<String> device) {}

    record Pending(HttpResponse<String> browserToken, KeyPair key, String confirmation) {
        @Override public String toString() { return "Pending[redacted]"; }
    }

    String enrollmentQuery() { return ""; }

    Pending pending(String name, UUID subject, String client, String scope) throws Exception {
        var common = "client_id=" + client + "&scope=" + scope;
        var enrollment = common + "&redirect_uri=" + CALLBACK + "&code_challenge=" + PKCE
                + "&state_digest=" + encode(digest("example-only".getBytes(UTF_8)));
        var installation = pair();
        var prepared = begin(installation, enrollment);
        var authorize = "/oauth2/authorize?response_type=code&" + common + "&state=example-only&redirect_uri="
                + CALLBACK + "&code_challenge_method=S256&code_challenge=" + PKCE + "&dezhban_enrollment=" + prepared.flow() + enrollmentQuery();
        String returned;
        try (var browser = new Browser()) {
            assertThat(browser.send(authorize.replace("example-only","wrong"), null).statusCode()).isEqualTo(400);
            if (!enrollmentQuery().isEmpty()) {
                assertThat(browser.send(authorize.replace(enrollmentQuery(), ""), null).statusCode()).isEqualTo(400);
                assertThat(browser.send(authorize.replace(enrollmentQuery(), "&dpop_jkt=" + encode(random())), null)
                        .statusCode()).isEqualTo(400);
            }
            var login = browser.send(destination(browser.send(authorize, null), "login"), null);
            var retry = browser.send("/login", form(login, name, "wrong"));
            assertThat(retry.statusCode()).isEqualTo(401);
            var result = browser.send("/login", form(retry, name, PASSWORD));
            returned = code(browser.send(destination(result, "result"), null));
            assertThat(browser.send(authorize, null).statusCode()).isEqualTo(400);
        }
        String hash = encode(digest(returned.getBytes(UTF_8)));
        String form = enrollment + "&flow_id=" + prepared.flow() + "&code_digest=" + hash;
        assertThat(nativePost("challenge", form + "&installation_signature="
                + sign(installation, intent(prepared,"reserve",hash))).statusCode()).isEqualTo(400);
        var browserToken = postToken("grant_type=authorization_code&client_id=" + client + "&code=" + returned
                + "&redirect_uri=" + CALLBACK + "&code_verifier=" + VERIFIER, null);
        verify(browserToken, client, scope, subject);
        var challenge = start(prepared, installation, form, hash);
        var key = pair();
        var spki = key.getPublic().getEncoded();
        var transcript = challenge.transcript();
        var signature = sign(key, fields("enroll", transcript, spki));
        var evidence = encode(fields("fixture", fields("attest", transcript), spki));
        return new Pending(browserToken, key, form + "&challenge_id=" + challenge.id()
                + "&credential_signature=" + signature + "&credential_key=" + encode(spki) + "&label=Phone&evidence="
                + evidence + "&installation_signature=" + sign(installation,
                fields("installation", transcript, signature, encode(spki), evidence, "Phone")));
    }

    Tokens exercise(String name, UUID subject, String client, String scope) throws Exception {
        var pending = pending(name, subject, client, scope);
        var common = "client_id=" + client + "&scope=" + scope;
        var confirmed = nativePost("confirm", pending.confirmation());
        assertThat(confirmed.statusCode()).as("confirm").isEqualTo(200);
        var handle = JSON.readTree(confirmed.body()).get("device_handle").asString();

        String login = common + "&device_handle=" + handle;
        // A genuine installation signing the wrong credential proof burns that specific challenge.
        var failedKey = pair();
        var failed = begin(failedKey, login);
        var failedForm = login + "&flow_id=" + failed.flow();
        var denied = start(failed, failedKey, failedForm, "");
        var bad = sign(pair(), fields("authenticate", denied.transcript()));
        var badToken = "grant_type=" + ClientPolicy.NATIVE_GRANT + "&" + failedForm + "&challenge_id=" + denied.id()
                + "&credential_signature=" + bad + "&installation_signature="
                + sign(failedKey, fields("installation", denied.transcript(), bad, "", "", ""));
        assertThat(postToken(badToken, null).statusCode()).isEqualTo(400);
        assertThat(postToken(badToken, null).statusCode()).isEqualTo(400);

        var next = pair();
        var signin = begin(next, login);
        var bound = login + "&flow_id=" + signin.flow();
        var auth = start(signin, next, bound, "");
        var proof = sign(pending.key(), fields("authenticate", auth.transcript()));
        var token = "grant_type=" + ClientPolicy.NATIVE_GRANT + "&" + bound + "&challenge_id=" + auth.id()
                + "&credential_signature=" + proof + "&installation_signature=";
        var completed = token + sign(next, fields("installation", auth.transcript(), proof, "", "", ""));
        assertThat(postToken(completed, "mobile:secret").statusCode()).isEqualTo(400);
        assertThat(postToken(token + bad, null).statusCode()).isEqualTo(400);
        assertThat(postToken(completed + "&code=wrong", null).statusCode()).isEqualTo(400);
        assertThat(postToken(completed.replace(scope, "wrong"), null).statusCode()).isEqualTo(400);
        HttpResponse<String> deviceToken;
        try (var pool = Executors.newVirtualThreadPerTaskExecutor()) {
            var barrier = new CyclicBarrier(2);
            Callable<HttpResponse<String>> exchange = () -> {
                barrier.await(10, TimeUnit.SECONDS);
                return postToken(completed, null);
            };
            var first = pool.submit(exchange);
            var second = pool.submit(exchange);
            var results = List.of(first.get(), second.get());
            assertThat(results).extracting(HttpResponse::statusCode).containsExactlyInAnyOrder(200, 400);
            deviceToken = results.stream().filter(r -> r.statusCode() == 200).findFirst().orElseThrow();
            verify(deviceToken, client, scope, subject);
        }
        assertThat(postToken(completed, null).statusCode()).isEqualTo(400);
        return new Tokens(pending.browserToken(), deviceToken);
    }

    void lifecycle(JdbcTemplate jdbc, Tokens tokens, String client, String scope, UUID subject) throws Exception {
        var publisher = new IntrospectorPublisher(jdbc.getDataSource());
        var id = "rs-" + UUID.randomUUID();
        var other = "rs-" + UUID.randomUUID();
        var expires = Instant.now().plusSeconds(600);
        var basic = id + ":" + publisher.provision(id, "urn:test:api", expires);
        var wrong = other + ":" + publisher.provision(other, "urn:test:other", expires);
        var operator = new GrantRevoker(jdbc.getDataSource());
        for (var response : List.of(tokens.browser(), tokens.device())) {
            var jti = verify(response, client, scope, subject);
            var jwt = JSON.readTree(response.body()).get("access_token").asString();
            var body = "token=" + jwt;
            assertThat(postOAuth("introspect", body, null).statusCode()).isEqualTo(401);
            assertThat(postOAuth("introspect", body, client + ":wrong").statusCode()).isEqualTo(401);
            assertThat(postOAuth("introspect", body + "&token=x", basic).statusCode()).isEqualTo(400);
            assertThat(postOAuth("introspect?ignored=yes", body, basic).statusCode()).isEqualTo(400);
            assertThat(postOAuth("introspect", body, wrong).body()).isEqualTo("{\"active\":false}");
            assertThat(postOAuth("introspect", "token=" + jti, basic).body()).isEqualTo("{\"active\":false}");
            var tampered = jwt.substring(0, jwt.lastIndexOf('.') + 1) + "AA";
            assertThat(postOAuth("introspect", "token=" + tampered, basic).body()).isEqualTo("{\"active\":false}");
            var result = postOAuth("introspect", body + "&token_type_hint=access_token", basic);
            assertThat(result.statusCode()).isEqualTo(200);
            var claims = JSON.readTree(result.body());
            assertThat(claims.propertyNames()).containsExactlyInAnyOrder("active", "sub", "scope", "client_id",
                    "iss", "aud", "token_type", "iat", "exp", "jti");
            assertThat(claims.get("active").asBoolean()).isTrue();
            assertThat(claims.get("sub").asString()).isEqualTo(subject.toString());
            assertThat(claims.get("scope").asString()).isEqualTo(scope);
            assertThat(claims.get("client_id").asString()).isEqualTo(client);
            assertThat(claims.get("jti").asString()).isEqualTo(jti);
            assertThat(postOAuth("revoke", body, basic).statusCode()).isEqualTo(401);

            var grant = UUID.fromString(jdbc.queryForObject(sql("grants/by-jti"), String.class, jti));
            var request = UUID.randomUUID();
            try (var pool = Executors.newVirtualThreadPerTaskExecutor()) {
                var ready = new CyclicBarrier(2);
                Callable<GrantRevoker.Result> revoke = () -> {
                    ready.await(10, TimeUnit.SECONDS);
                    return operator.revoke(grant, request, SECURITY_INCIDENT);
                };
                var a = pool.submit(revoke);
                var b = pool.submit(revoke);
                assertThat(List.of(a.get(), b.get())).containsExactlyInAnyOrder(REVOKED, ALREADY_APPLIED);
            }
            assertThat(operator.revoke(grant, UUID.randomUUID(), USER_REQUEST)).isEqualTo(NO_CHANGE);
            assertThatThrownBy(() -> operator.revoke(grant, request, USER_REQUEST))
                    .isInstanceOf(IllegalArgumentException.class);
            // The original JWT still verifies offline, even though its online status has changed.
            assertThat(verify(response, client, scope, subject)).isEqualTo(jti);
            assertThat(postOAuth("introspect", body, basic).body()).isEqualTo("{\"active\":false}");
        }
        assertThat(publisher.disable(id)).isTrue();
        assertThat(postOAuth("introspect", "token=x", basic).statusCode()).isEqualTo(401);
        assertThat(publisher.disable(other)).isTrue();
    }

    void raceRedemption(JdbcTemplate jdbc, GrantStore store, TokenLifecycle lifecycle, Tokens tokens, boolean local)
            throws Exception {
        var source = com.nimbusds.jwt.SignedJWT.parse(JSON.readTree(tokens.browser().body())
                .get("access_token").asString()).getJWTClaimsSet();
        var original = lifecycle.find(UUID.fromString(source.getJWTID())).orElseThrow();
        var operator = new GrantRevoker(jdbc.getDataSource());
        var p = original.proof();
        var reused = new GrantStore.Proof(p.subject(), p.user(), p.authenticator(), p.method(),
                p.attempt(), p.correlation(), p.authenticatedAt(), true);
        for (String scenario : List.of("cancel", "exchange", "race")) {
            var id = UUID.randomUUID();
            var value = encode(random());
            var now = Instant.now();
            store.issue(new GrantStore.Grant(id, original.registration(), original.client(), original.revision(),
                    original.audience(), reused, original.scopes(), original.redirect(), PKCE, now, now.plusSeconds(90)), value);
            var candidate = new GrantStore.Access(UUID.randomUUID(), "jwt-test", now, now.plusSeconds(300));
            var request = UUID.randomUUID();
            boolean redeemed;
            if ("race".equals(scenario)) {
                try (var pool = Executors.newVirtualThreadPerTaskExecutor()) {
                    var ready = new CyclicBarrier(2);
                    var withdrawal = pool.submit(() -> {
                        ready.await(10, TimeUnit.SECONDS);
                        return operator.revoke(id, request, USER_REQUEST);
                    });
                    ready.await(10, TimeUnit.SECONDS);
                    redeemed = store.redeem(id, value, candidate);
                    assertThat(withdrawal.get()).isEqualTo(REVOKED);
                }
            } else {
                if ("cancel".equals(scenario) && local) {
                    // The local constraint forces an insert failure AFTER the terminal update.
                    assertThatThrownBy(() -> operator.revoke(id, request, OPERATOR_CORRECTION))
                            .isInstanceOf(org.springframework.dao.DataAccessException.class);
                    assertThat(store.find(value)).isPresent();
                }
                redeemed = "exchange".equals(scenario);
                if (redeemed) {
                    assertThat(store.redeem(id, value, candidate)).isTrue();
                    assertThat(lifecycle.find(candidate.jti()).orElseThrow().proof().reused()).isTrue();
                }
                assertThat(operator.revoke(id, request, USER_REQUEST)).isEqualTo(REVOKED);
            }
            assertThat(store.redeem(id, value, candidate)).isFalse();
            store.replay(id, value);
            assertThat(lifecycle.find(candidate.jti())).isEmpty();
            assertThat(jdbc.queryForObject(sql("grants/terminal"), String.class, id.toString()))
                    .isEqualTo(redeemed ? "ACCESS_TOKEN" : "CODE");
        }
    }
}
