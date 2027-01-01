package com.khesam.server.security.browser;

import com.khesam.DezhbanApplication;
import com.khesam.authentication.api.Passwords;
import com.khesam.clients.api.*;
import com.khesam.clients.provisioning.IntrospectorPublisher;
import com.khesam.dpop.ProofVerifier;
import com.khesam.identity.api.*;
import com.khesam.grants.api.*;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import com.khesam.server.security.authorization.NativeFlowService.Prepared;
import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.jwk.*;
import com.nimbusds.jwt.*;
import org.junit.jupiter.api.Test;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.jdbc.core.JdbcTemplate;
import tools.jackson.databind.json.JsonMapper;

import org.springframework.core.io.ClassPathResource;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.support.JdbcTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import java.nio.file.*;
import java.net.URI;
import java.net.http.*;
import java.security.KeyPair;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.ECPrivateKey;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;

import static com.khesam.authentication.security.devicebound.DeviceProof.*;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.*;

class OracleDpopIT extends NativeLab {
    private static final JsonMapper JSON = new JsonMapper();
    private static final String SCOPE = "accounts.read";
    private final String client = "app-" + UUID.randomUUID(), apiId = "rs-" + UUID.randomUUID();
    private String nonce, jkt, attestation, api, bank;
    private KeyPair key;
    private UUID subject;
    private JdbcTemplate audit;
    private DpopStore proofs;
    private TokenLifecycle tokens;
    private RefreshStore.Owner ownerId;
    private Android android;
    private String otherApi;

    @Override byte[] intent(Prepared f, String stage, String value) {
        if (!"reserve".equals(stage)) return super.intent(f, stage, value);
        return fields("native-v3", stage, f.flow(), f.nonce(), f.commitment(), f.profile(), f.policy(), f.expires(),
                value, jkt, attestation);
    }

    @Override Prepared begin(KeyPair installation, String request) throws Exception {
        return begin(installation, request, null);
    }

    private Prepared begin(KeyPair installation, String request, KeyPair loginKey) throws Exception {
        var start = nativePost("prepare", request);
        assertThat(start.statusCode()).as("prepare").isEqualTo(200);
        var f = JSON.readValue(start.body(), Prepared.class);
        if (loginKey != null) {
            var reused = attestation(f, installation, request, loginKey);
            assertThat(nativePost("attest", reused).statusCode()).as("login key reused").isEqualTo(400);
        }
        key = pair();
        var body = attestation(f, installation, request, key);
        assertThat(nativePost("attest", body.replaceFirst("dpop_evidence=.*", "dpop_evidence=" + encode(random())))
                .statusCode()).isEqualTo(400);
        assertThat(nativePost("attest", body).statusCode()).as("attest").isEqualTo(204);
        return f;
    }

    private String attestation(Prepared f, KeyPair installation, String request, KeyPair key) throws Exception {
        var spki = encode(installation.getPublic().getEncoded());
        var pub = key.getPublic().getEncoded();
        jkt = ProofVerifier.thumbprint(key.getPublic());
        var evidence = fields("fixture", intent(f, "attest", ""), installation.getPublic().getEncoded());
        var second = fields("fixture-proof", intent(f, "attest-dpop", spki), installation.getPublic().getEncoded(), pub);
        attestation = encode(digest(second));
        var statement = fields("possession-v3", intent(f, "possession", spki), digest(evidence), encode(pub), jkt, attestation);
        return request + "&flow_id=" + f.flow() + "&installation_key=" + spki + "&evidence=" + encode(evidence)
                + "&installation_signature=" + sign(installation, statement) + "&dpop_key=" + encode(pub)
                + "&dpop_evidence=" + encode(second);
    }

    @Override String enrollmentQuery() { return "&dpop_jkt=" + jkt; }

    private String proof(KeyPair signer, String url, String challenge, String access) throws Exception {
        var jwk = new ECKey.Builder(Curve.P_256, (ECPublicKey) signer.getPublic()).build();
        var claims = new JWTClaimsSet.Builder().jwtID(UUID.randomUUID().toString()).issueTime(new Date())
                .claim("htm", access == null ? "POST" : "GET").claim("htu", url).claim("nonce", challenge);
        if (access != null) claims.claim("ath", encode(digest(access.getBytes(UTF_8))));
        var jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.ES256).type(new JOSEObjectType("dpop+jwt"))
                .jwk(jwk).build(), claims.build());
        jwt.sign(new ECDSASigner((ECPrivateKey) signer.getPrivate()));
        return jwt.serialize();
    }

    private HttpResponse<String> send(String url, String body, String authorization, String... proofs) throws Exception {
        try (var http = HttpClient.newBuilder().sslContext(tls).build()) {
            var req = HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(20));
            if (body != null) req.header("Content-Type","application/x-www-form-urlencoded")
                    .POST(HttpRequest.BodyPublishers.ofString(body));
            if (authorization != null) req.header("Authorization",authorization);
            for (var proof : proofs) req.header("DPoP", proof);
            return http.send(req.build(), HttpResponse.BodyHandlers.ofString());
        }
    }

    private String endpoint() { return base + "/oauth2/token"; }

    @Override HttpResponse<String> postToken(String body, String basic) throws Exception {
        var challenge = super.postToken(body, null);
        assertThat(challenge.statusCode()).isEqualTo(400);
        assertThat(challenge.body()).contains("use_dpop_nonce");
        nonce = challenge.headers().firstValue("DPoP-Nonce").orElseThrow();
        assertThat(send(endpoint(), body, null, proof(pair(), endpoint(), nonce, null)).statusCode()).isEqualTo(400);
        if (body.contains("code_verifier=")) {
            assertThat(exchange(body.replace(VERIFIER, encode(random()))).statusCode()).isEqualTo(400);
        }
        return exchange(body);
    }

    private HttpResponse<String> exchange(String body) throws Exception {
        return send(endpoint(), body, null, proof(key, endpoint(), nonce, null));
    }

    @Override String verify(HttpResponse<String> response, String name, String scope, UUID owner) throws Exception {
        return verify(response, name, scope, owner, false, jkt);
    }

    private String refresh(HttpResponse<String> response) throws Exception {
        verify(response, client, SCOPE, subject, true, jkt);
        return JSON.readTree(response.body()).get("refresh_token").asString();
    }

    private String renewal(String secret) {
        return "grant_type=refresh_token&client_id=" + client + "&refresh_token=" + secret;
    }

    private record Device(String handle, KeyPair credential) {
        @Override public String toString() { return "Device[redacted]"; }
    }

    private Device enrollDevice(String name) throws Exception {
        var pending = pending(name, subject, client, SCOPE);
        var confirmation = nativePost("confirm", pending.confirmation());
        assertThat(confirmation.statusCode()).isEqualTo(200);
        var handle = JSON.readTree(confirmation.body()).get("device_handle").asString();
        return new Device(handle, pending.key());
    }

    private HttpResponse<String> signIn(String name) throws Exception {
        return signIn(enrollDevice(name));
    }

    private HttpResponse<String> signIn(Device device) throws Exception {
        var login = "client_id=" + client + "&scope=" + SCOPE + "&device_handle=" + device.handle();
        var installation = pair();
        var f = begin(installation, login, device.credential());
        var bound = login + "&flow_id=" + f.flow();
        var challenge = start(f, installation, bound, "");
        var signature = sign(device.credential(), fields("authenticate", challenge.transcript()));
        return postToken("grant_type=" + ClientPolicy.NATIVE_GRANT + "&" + bound + "&challenge_id=" + challenge.id()
                + "&credential_signature=" + signature + "&installation_signature="
                + sign(installation, fields("installation", challenge.transcript(), signature, "", "", "")), null);
    }

    private void online(HttpResponse<String> response, boolean active) throws Exception {
        var access = JSON.readTree(response.body()).get("access_token").asString();
        var bearer = postOAuth("introspect","token=" + access, api);
        assertThat(bearer.body()).isEqualTo("{\"active\":false}");
        var tuple = "token=" + access + "&dpop_jkt=" + jkt + "&dpop_jti_digest=" + encode(random())
                + "&dpop_iat=" + Instant.now().getEpochSecond();
        assertThat(postOAuth("introspect", tuple, otherApi).body()).isEqualTo("{\"active\":false}");
        var result = JSON.readTree(postOAuth("introspect", tuple, api).body());
        assertThat(result.get("active").asBoolean()).isEqualTo(active);
        if (active) {
            assertThat(result.get("token_type").asString()).isEqualTo("DPoP");
            assertThat(result.get("cnf").get("jkt").asString()).isEqualTo(jkt);
            assertThat(postOAuth("introspect", tuple, api).body()).isEqualTo("{\"active\":false}");
        }
        if (bank == null) return;
        var auth = "DPoP " + access;
        assertThat(send(bank, null, "Bearer " + access).statusCode()).isEqualTo(401);
        var challenge = send(bank, null, auth).headers().firstValue("DPoP-Nonce").orElseThrow();
        var proof = proof(key, bank, challenge, access);
        assertThat(send(bank, null, auth, proof(key, bank, challenge, "wrong")).statusCode()).isEqualTo(401);
        assertThat(send(bank, null, auth, proof).statusCode()).isEqualTo(active ? 200 : 401);
        assertThat(send(bank, null, auth, proof).statusCode()).isEqualTo(401);
    }

    private String grant(HttpResponse<String> response) throws Exception {
        var access = JSON.readTree(response.body()).get("access_token").asString();
        return audit.queryForObject(sql("grants/by-jti"), String.class, SignedJWT.parse(access).getJWTClaimsSet().getJWTID());
    }

    private void retention(String id) throws Exception {
        var guard = new ClassPathResource("db/changelog/grants/016c-dpop/rollback/06-guard.sql");
        assertThatThrownBy(() -> audit.execute(guard.getContentAsString(UTF_8))).hasStackTraceContaining("ORA-20160");
        for (String file : List.of("short", "partial"))
            assertThatThrownBy(() -> audit.update(sql("dpop/" + file), id)).hasStackTraceContaining("ORA-02290");
        var script = Files.readString(Path.of("..", "db", "oracle", "phase-12-expired-grants.sql"));
        var block = script.substring(script.indexOf("BEGIN"), script.indexOf("\n/"));
        var ageFirst = sql("dpop/age-first");
        var count = sql("grants/count");
        var ageTokens = sql("refresh/age-generations");
        var ageAccess = sql("refresh/age-access");
        var ageFamily = sql("refresh/age-family");
        new TransactionTemplate(new JdbcTransactionManager(audit.getDataSource())).executeWithoutResult(tx -> {
            tx.setRollbackOnly();
            assertThat(audit.update(ageFirst, id)).isOne();
            audit.execute(block);
            assertThat(audit.queryForObject(count, Integer.class, id)).isOne();
            audit.update(ageAccess, id);
            audit.update(ageTokens, id);
            audit.update(ageFamily, id);
            audit.execute(block);
            assertThat(audit.queryForObject(count, Integer.class, id)).isZero();
        });
    }

    private HttpResponse<String> race(String body, String first, String second) throws Exception {
        try (var pool = Executors.newVirtualThreadPerTaskExecutor()) {
            var start = new CyclicBarrier(2);
            var calls = List.of(first,second).stream().map(p -> pool.submit(() -> {
                start.await(5, TimeUnit.SECONDS);
                return send(endpoint(), body, null, p);
            })).toList();
            var a = calls.getFirst().get();
            var b = calls.getLast().get();
            assertThat(List.of(a.statusCode(), b.statusCode())).containsExactlyInAnyOrder(200, 400);
            return a.statusCode() == 200 ? a : b;
        }
    }

    private void failedWrite(HttpResponse<String> initial, String secret) throws Exception {
        var row = proofs.mobile(ownerId, secret).orElseThrow();
        var jti = UUID.fromString(verify(initial, client, SCOPE, subject, true, jkt));
        var duplicate = tokens.find(jti).orElseThrow().token();
        var next = new RefreshStore.Successor(row.grant().deadline());
        var proof = encode(random());
        var now = Instant.now();
        assertThat(proofs.claim(jkt, proof, now)).isTrue();
        // Force a unique JTI failure after spending R0 and inserting R1.
        assertThatThrownBy(() -> proofs.renew(row, secret, now, duplicate, next, () -> true))
                .isInstanceOf(DataAccessException.class).hasStackTraceContaining("ORA-00001");
        assertThat(proofs.mobile(ownerId, secret)).contains(row);
        assertThat(proofs.mobile(ownerId, next.secret())).isEmpty();
        assertThat(proofs.claim(jkt, proof, now)).isFalse();
    }

    private void journey(String name, Accounts accounts, TransactionTemplate tx) throws Exception {
        var initial = signIn(name);
        var r0 = refresh(initial);
        online(initial, true);
        failedWrite(initial, r0);
        android.retired = true;
        try {
            online(initial, false);
            assertThat(exchange(renewal(r0)).statusCode()).isEqualTo(400);
        } finally {
            android.retired = false;
        }
        var body = renewal(r0);
        assertThat(exchange(body + "&scope=other").statusCode()).isEqualTo(400);
        assertThat(send(endpoint(), body, null, proof(pair(), endpoint(), nonce, null)).statusCode()).isEqualTo(400);
        var signed = proof(key, endpoint(), nonce, null);
        assertThat(send(endpoint(), body, null, signed, signed).statusCode()).isEqualTo(400);
        var next = race(body, signed, signed);
        var r1 = refresh(next);
        assertThat(r1).isNotEqualTo(r0);
        assertThat(send(endpoint(), body, null, signed).statusCode()).isEqualTo(400);
        online(next, true);
        retention(grant(next));
        var last = exchange(renewal(r1) + "&scope=" + SCOPE);
        var r2 = refresh(last);
        assertThat(audit.update(sql("refresh/expire-spent"), grant(initial))).isEqualTo(2);
        assertThat(exchange(body).statusCode()).isEqualTo(400);
        assertThat(exchange(renewal(r2)).statusCode()).isEqualTo(400);
        online(last, false);

        var second = signIn(name);
        var other = grant(second);
        assertThatThrownBy(() -> audit.update(sql("dpop/duplicate"), grant(initial), other))
                .hasStackTraceContaining("ORA-00001");
        var r = refresh(second);
        var distinct = race(renewal(r), proof(key, endpoint(), nonce, null), proof(key, endpoint(), nonce, null));
        assertThat(exchange(renewal(refresh(distinct))).statusCode()).isEqualTo(400);
        online(distinct, false);

        var signedIn = signIn(name);
        var revoke = base + "/oauth2/revoke";
        var form = "client_id=" + client + "&token=" + refresh(signedIn);
        assertThat(send(revoke, form, null).statusCode()).isEqualTo(400);
        assertThat(send(revoke, form, null, proof(pair(), revoke, nonce, null)).statusCode()).isEqualTo(200);
        online(signedIn, true);
        assertThat(send(revoke, form, null, proof(key, revoke, nonce, null)).statusCode()).isEqualTo(200);
        online(signedIn, false);

        // Preserve the key and grant. Only the mobile account cutoff changes.
        var existing = enrollDevice(name);
        var held = signIn(existing);
        var account = accounts.findBySubject(subject).orElseThrow();
        var suspended = accounts.suspend(account.id(), account.version());
        online(held, false);
        tx.executeWithoutResult(status -> {
            accounts.lockMobile(subject).orElseThrow();
            accounts.restoreMobile(account.id(), suspended.version()).orElseThrow();
        });
        online(held, false);
        assertThat(exchange(renewal(refresh(held))).statusCode()).isEqualTo(400);

        // Phase 17C uses this same cutoff without disabling the account or
        // revoking the device. A valid DPoP proof cannot renew older evidence.
        var beforeRoleChange = signIn(existing);
        var current = accounts.findBySubject(subject).orElseThrow();
        accounts.invalidateEvidence(current.id(), current.version());
        online(beforeRoleChange, false);
        assertThat(exchange(renewal(refresh(beforeRoleChange))).statusCode()).isEqualTo(400);

        var revoked = signIn(existing);
        var secret = refresh(revoked);
        var device = proofs.mobile(ownerId, secret).orElseThrow().grant().proof().authenticator();
        assertThat(audit.update(sql("refresh/revoke-factor"), device)).isOne();
        online(revoked, false);
        assertThat(exchange(renewal(secret)).statusCode()).isEqualTo(400);
    }

    @Test void deviceRenewal() throws Exception {
        assertThat(url).startsWith("jdbc:oracle:thin:");
        certificate();
        int port = freePort();
        base = "https://127.0.0.1:" + port;
        String target = "--spring.datasource.url=" + url;
        try (var owner = new SpringApplicationBuilder(DezhbanApplication.class).run("--spring.profiles.active=migrate", target);
             var app = new SpringApplicationBuilder(DezhbanApplication.class, Android.class).properties(signing())
                     .run(target, "--server.address=127.0.0.1", "--server.port=" + port, "--server.ssl.enabled=true",
                             "--server.ssl.key-store=" + temp.resolve("https.p12").toUri(),
                             "--spring.profiles.active=authorization-code,native-oauth,token-lifecycle",
                             // This one loopback source exercises multiple users' worth of native
                             // exchanges and malformed proofs within a single rate-limit window.
                             "--dezhban.browser.submissions-per-minute=120",
                             "--dezhban.android.client-id=" + client, "--dezhban.android.api-id=" + apiId,
                             "--dezhban.android.revision=2", "--dezhban.android.issuing=true",
                             "--dezhban.lifecycle.client-revocation=true", "--dezhban.authorization.issuer=" + base)) {
            var accounts = app.getBean(Accounts.class);
            String name = "0" + ThreadLocalRandom.current().nextInt(100000000, 1000000000);
            var verified = Instant.parse("2025-01-01T00:00:00Z");
            var initial = accounts.provisionMobile(new VerifiedMobileIdentity(name,
                    new PersonalDetails("Synthetic", "Person", LocalDate.of(1990, 1, 1)), "+12025550120", verified, verified));
            var user = accounts.activate(initial.id(), initial.version());
            subject = user.subject();
            app.getBean(Passwords.class).enroll(user.id(), user.version(), PASSWORD);
            audit = owner.getBean(JdbcTemplate.class);
            var appDb = app.getBean(JdbcTemplate.class);
            assertThatThrownBy(() -> appDb.queryForList(sql("dpop/read"))).isInstanceOf(DataAccessException.class);
            var registration = new AuthorizationFixture(audit, user.id(), ClientCategory.FIRST_PARTY_MOBILE, null, client);
            registration.android();
            assertThatThrownBy(() -> registration.publish(2,true)).isInstanceOf(IllegalStateException.class);
            var credential = new IntrospectorPublisher(audit.getDataSource())
                    .provision(apiId, "urn:test:api", Instant.now().plusSeconds(600));
            api = apiId + ":" + credential;
            var otherId = "rs-" + UUID.randomUUID();
            otherApi = otherId + ":" + new IntrospectorPublisher(audit.getDataSource())
                    .provision(otherId, "urn:test:api", Instant.now().plusSeconds(600));
            android = app.getBean(Android.class);
            tokens = app.getBean(TokenLifecycle.class);
            proofs = app.getBean(DpopStore.class);
            var registered = app.getBean(RegisteredClientRepository.class).findByClientId(client);
            ownerId = new RefreshStore.Owner(UUID.fromString(registered.getId()), 2);
            var tx = new TransactionTemplate(app.getBean(org.springframework.transaction.PlatformTransactionManager.class));
            if (System.getProperty("banking.lab.jar") == null) journey(name, accounts, tx);
            else {
                int apiPort = freePort();
                bank = "https://127.0.0.1:" + apiPort + "/api/accounts";
                var process = startLab(apiPort, credential, "urn:test:api", apiId);
                try {
                    ready(apiPort, process);
                    journey(name, accounts, tx);
                } finally {
                    process.destroyForcibly().waitFor();
                }
            }
        }
    }
}
