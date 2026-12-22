package com.khesam.server.security.browser;

import com.khesam.authentication.api.PasswordPrincipal;
import com.khesam.authentication.api.WebAuthn;
import com.khesam.authentication.api.WebAuthn.*;
import com.khesam.authentication.data.entity.WebAuthnCeremony;
import com.khesam.authentication.security.webauthn.AttestationPolicy;
import com.khesam.authentication.security.webauthn.DeviceVerifier;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.TempDir;
import tools.jackson.databind.json.JsonMapper;

import java.nio.file.Path;
import java.time.*;
import java.util.*;

import static org.assertj.core.api.Assertions.*;

@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class DeviceVerifierTest {
    private Path temp;
    private TestAuthenticator issuer;
    private String batch;
    private Instant now;
    private final UUID subject = UUID.randomUUID();
    private final UUID flow = UUID.randomUUID();
    private final byte[] binding = new byte[32];

    @BeforeAll void createIssuer(@TempDir Path directory) throws Exception {
        // JUnit instance fields annotated with TempDir are per-test. Keep the issuer alive for the class.
        temp = directory;
        issuer = new TestAuthenticator(temp, "https://login.example.org");
        batch = HexFormat.of().formatHex(TestAuthenticator.hash(issuer.batch));
        now = Instant.now();
    }

    private AttestationPolicy policy(UUID model, String pin, Instant at) throws Exception {
        return new AttestationPolicy(Clock.fixed(at, ZoneOffset.UTC), issuer.origin, "login.example.org",
                "lab", "v1", "test-review", now.plusSeconds(60).toString(), model, pin,
                temp.resolve("root.der"), temp.resolve("list.crl"));
    }

    @Test void proofIsBoundToLoginSessionPolicyPurposeAndDeadline() {
        var proof = new PasswordPrincipal(subject, 1, 2, now, UUID.randomUUID(), flow);
        var other = new PasswordPrincipal(subject, 1, 2, now, UUID.randomUUID(), flow);
        var row = new WebAuthnCeremony("REGISTER", proof, flow, binding, "v1", now);
        assertThat(row.challenge()).hasSize(32);
        assertThatThrownBy(() -> row.consume("REGISTER", other, flow, binding, "v1", now)).isInstanceOf(Denied.class);
        assertThatThrownBy(() -> row.consume("REGISTER", proof, flow, new byte[31], "v1", now)).isInstanceOf(Denied.class);
        assertThatThrownBy(() -> row.consume("CONFIRM", proof, flow, binding, "v1", now)).isInstanceOf(Denied.class);
        assertThatThrownBy(() -> row.consume("REGISTER", proof, flow, binding, "v2", now)).isInstanceOf(Denied.class);
        assertThatThrownBy(() -> row.consume("REGISTER", proof, flow, binding, "v1", now.plusSeconds(120)))
                .isInstanceOf(Denied.class);
        row.consume("REGISTER", proof, flow, binding, "v1", now);
        assertThatThrownBy(() -> row.consume("REGISTER", proof, flow, binding, "v1", now)).isInstanceOf(Denied.class);
    }

    @Test void requireFreshApprovedEvidenceAndBoundChallenge() throws Exception {
        var verifier = new DeviceVerifier(policy(issuer.model, batch, now));
        var device = issuer.new Device();
        var challenge = new WebAuthnCeremony("AUTHENTICATE", null, flow, binding, "v1", now).challenge();
        var options = new JsonMapper().valueToTree(Map.of("challenge", TestAuthenticator.enc(challenge),
                "userHandle", TestAuthenticator.enc(WebAuthn.handle(subject)), "rpId", "login.example.org", "id", "test"));
        var fields = fields(device.create(options, 5));
        var creation = new Creation("test", fields.get("rawId"), fields.get("clientData"), fields.get("attestation"), "platform");
        var evidence = DeviceVerifier.decode(creation.attestation(), 16384);
        var client = DeviceVerifier.decode(creation.clientData(), 2048);
        var key = verifier.create(challenge, creation, evidence, client);
        assertThat(key.fingerprint()).hasSize(32);
        assertThatThrownBy(() -> verifier.create(binding, creation, evidence, client)).isInstanceOf(Denied.class);
        assertThatThrownBy(() -> new DeviceVerifier(policy(UUID.randomUUID(), batch, now))
                .create(challenge, creation, evidence, client)).isInstanceOf(Denied.class);
        assertThatThrownBy(() -> new DeviceVerifier(policy(issuer.model, "00".repeat(32), now))
                .restore(evidence)).isInstanceOf(Denied.class);
        assertThatThrownBy(() -> policy(issuer.model, batch, now.plusSeconds(60))).isInstanceOf(Denied.class);
        var response = fields(device.assertion(options, 5, 0));
        var proof = new Assertion("test", response.get("rawId"), response.get("clientData"), response.get("authData"),
                response.get("signature"), "", "platform");
        assertThat(verifier.verify(challenge, proof, key, 0, WebAuthn.handle(subject), false)).isZero();
        assertThatThrownBy(() -> verifier.verify(challenge, proof, key, 0, WebAuthn.handle(subject), true))
                .isInstanceOf(Denied.class);
    }

    private Map<String, String> fields(String form) {
        var result = new HashMap<String, String>();
        for (String item : form.substring(1).split("&")) {
            var pair = item.split("=", 2);
            result.put(pair[0], pair[1]);
        }
        return result;
    }
}
