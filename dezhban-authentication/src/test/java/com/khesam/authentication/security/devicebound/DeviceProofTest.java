package com.khesam.authentication.security.devicebound;

import com.khesam.authentication.api.DeviceBound.*;
import com.khesam.authentication.api.LoginContext;
import com.khesam.authentication.api.PasswordPrincipal;
import com.khesam.authentication.data.entity.DeviceChallenge;
import com.khesam.authentication.domain.DeviceDenied;
import org.junit.jupiter.api.Test;

import java.security.*;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.UUID;

import static com.khesam.authentication.security.devicebound.DeviceProof.*;
import static org.assertj.core.api.Assertions.*;

class DeviceProofTest {
    private static final Instant NOW = Instant.parse("2026-03-01T10:00:00Z");

    private static Handoff flow(long passwordAge, long deadline) {
        var proof = new PasswordPrincipal(UUID.randomUUID(), 7, 9, NOW.minusSeconds(passwordAge),
                UUID.randomUUID(), UUID.randomUUID());
        return new Handoff("https://issuer.example.org", UUID.randomUUID(), UUID.randomUUID(), 1,
                new LoginContext(UUID.randomUUID(), "mobile", random()), NOW.plusSeconds(deadline), UUID.randomUUID(),
                "test", "android-test", proof, encode(random()), "1");
    }

    @Test void earliestDeadlineWinsAndEqualityIsExpired() {
        var handoff = flow(299, 100);
        var row = new DeviceChallenge(handoff, "1", null, NOW);
        assertThat(row.challenge(null).expiresAt()).isEqualTo(NOW.plusSeconds(1));
        assertThatThrownBy(() -> row.consume(handoff, Purpose.ENROLL, NOW.plusSeconds(1)))
                .isInstanceOf(DeviceDenied.class);
        assertThatThrownBy(() -> new DeviceChallenge(flow(300, 240), "1", null, NOW)).isInstanceOf(DeviceDenied.class);
        assertThat(new DeviceChallenge(flow(0, 240), "1", null, NOW).challenge(null).expiresAt())
                .isEqualTo(NOW.plusSeconds(120));
        assertThat(new DeviceChallenge(flow(0, 3), "1", null, NOW).challenge(null).expiresAt())
                .isEqualTo(NOW.plusSeconds(3));
    }

    @Test void wrongPurposeAndWrongFlowCannotBurnReservation() {
        var flow = flow(0, 60);
        var row = new DeviceChallenge(flow, "v1", null, NOW);
        assertThatThrownBy(() -> row.consume(flow, Purpose.AUTHENTICATE, NOW)).isInstanceOf(DeviceDenied.class);
        assertThatThrownBy(() -> row.consume(flow(0, 60), Purpose.ENROLL, NOW)).isInstanceOf(DeviceDenied.class);
        row.consume(flow, Purpose.ENROLL, NOW);
        assertThatThrownBy(() -> row.consume(flow, Purpose.ENROLL, NOW)).isInstanceOf(DeviceDenied.class);
    }

    @Test void exactAlgorithmEncodingAndPurposeAreMandatory() throws Exception {
        var generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        var pair = generator.generateKeyPair();
        var key = key(pair.getPublic().getEncoded());
        var message = fields("authenticate", "a", "bc");
        assertThat(message).isNotEqualTo(fields("authenticate", "ab", "c"));
        var signer = Signature.getInstance("SHA256withECDSA");
        signer.initSign(pair.getPrivate());
        signer.update(message);
        var signature = encode(signer.sign());
        verify(key, message, signature);
        assertThatThrownBy(() -> verify(key, fields("enroll", "a", "bc"), signature)).isInstanceOf(DeviceDenied.class);
        assertThatThrownBy(() -> verify(key, message, signature + "=")).isInstanceOf(DeviceDenied.class);
        assertThatThrownBy(() -> verify(key, message, encode(new byte[64]))).isInstanceOf(DeviceDenied.class);
        generator.initialize(new ECGenParameterSpec("secp384r1"));
        assertThatThrownBy(() -> key(generator.generateKeyPair().getPublic().getEncoded()))
                .isInstanceOf(DeviceDenied.class);
    }
}
