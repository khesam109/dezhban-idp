package com.khesam.server.security.authorization;

import com.khesam.grants.api.SigningKeyUsage.Snapshot;
import org.junit.jupiter.api.Test;

import java.security.*;
import java.security.cert.X509Certificate;
import java.time.*;
import java.util.*;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;

class SigningKeyPolicyTest {
    private static final Instant NOW = Instant.parse("2030-01-01T00:00:00.123456Z");
    private static final Clock CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);
    private static final String ISSUER = "https://issuer.example";
    private static final String PIN = "a".repeat(64);

    private static SigningKeyPolicy policy(String... lines) {
        var release = new ArrayList<>(List.of("issuer " + ISSUER, "active B"));
        release.addAll(List.of(lines));
        return new SigningKeyPolicy(ISSUER, "B", release);
    }

    @Test void requireIndependentIdentityAndUnambiguousBindings() {
        var valid = List.of("issuer " + ISSUER, "active B", "key B " + PIN);
        assertThatThrownBy(() -> new SigningKeyPolicy(ISSUER + ":8443", "B", valid))
                .hasMessage("Signing release identity mismatch");
        assertThatThrownBy(() -> new SigningKeyPolicy(ISSUER, "b", valid))
                .hasMessage("Signing release identity mismatch");
        for (String invalid : List.of("key B " + PIN, "key b " + "b".repeat(64), "key A " + PIN,
                "key A " + "z".repeat(64), "key A ", "key A " + PIN + " extra", "", "active A")) {
            assertThatThrownBy(() -> policy("key B " + PIN, invalid)).hasMessage("Invalid signing release bindings");
        }
        assertThatThrownBy(() -> policy("key b " + PIN)).hasMessage("Missing active signing key");
    }

    @Test void validatePinsBeforeOracleAndKeepDriverDetailsPrivate() throws Exception {
        var cert = mock(X509Certificate.class);
        var key = KeyPairGenerator.getInstance("EC").generateKeyPair().getPublic();
        when(cert.getPublicKey()).thenReturn(key);
        when(cert.getNotAfter()).thenReturn(Date.from(NOW.plusSeconds(600)));
        var pins = Map.of("B", cert);
        var wrong = policy("key B " + PIN);
        assertThatThrownBy(() -> wrong.verify(pins, ignored -> fail("unexpected database read"), CLOCK))
                .hasMessage("Signing release fingerprint mismatch");
        assertThatThrownBy(() -> wrong.verify(Map.of("b", cert), ignored -> fail("unexpected database read"), CLOCK))
                .hasMessage("Signing release key set mismatch");

        var fingerprint = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(key.getEncoded()));
        var approved = policy("key B " + fingerprint);
        approved.verify(pins, margin -> {
            assertThat(margin).isEqualTo(2);
            return new Snapshot(NOW, Map.of());
        }, CLOCK);
        assertThatThrownBy(() -> approved.verify(pins, margin -> {
            throw new IllegalStateException("sensitive driver detail");
        }, CLOCK)).hasMessage("Signing key usage unavailable").hasNoCause();
    }

    @Test void rejectUncertainOrReversedClockSamples() {
        var policy = policy("key B " + PIN);
        var keys = Map.of("B", NOW.plusSeconds(600));
        for (long offset : new long[]{-2, 0, 2}) {
            policy.checkWindow(NOW, NOW, new Snapshot(NOW.plusSeconds(offset), Map.of()), keys);
        }
        for (var db : List.of(NOW.minusSeconds(2).minusNanos(1000), NOW.plusSeconds(2).plusNanos(1000))) {
            assertThatThrownBy(() -> policy.checkWindow(NOW, NOW, new Snapshot(db, Map.of()), keys))
                    .hasMessage("Uncertain signing clock sample");
        }
        for (var end : List.of(NOW.minusMillis(1), NOW.plusMillis(2001))) {
            assertThatThrownBy(() -> policy.checkWindow(NOW, end, new Snapshot(NOW.plusSeconds(1), Map.of()), keys))
                    .hasMessage("Uncertain signing clock sample");
        }
    }

    @Test void fullLifetimeForNewIssuesAndExactHistoricalCoverage() {
        var policy = policy("key B " + PIN, "key A " + "b".repeat(64));
        var last = NOW.plusSeconds(90);
        var needed = new Snapshot(NOW, Map.of("A", last));
        var full = NOW.plusSeconds(302);
        policy.checkWindow(NOW, NOW, needed, Map.of("B", full, "A", last));
        assertThatThrownBy(() -> policy.checkWindow(NOW, NOW, needed,
                Map.of("B", full.minusNanos(1000), "A", last))).hasMessage("Signing certificate renewal required");
        for (var keys : List.of(Map.of("B", full), Map.of("B", full, "a", last),
                Map.of("B", full, "A", last.minusNanos(1000)))) {
            assertThatThrownBy(() -> policy.checkWindow(NOW, NOW, needed, keys))
                    .hasMessage("Outstanding access tokens require signing key coverage");
        }
    }
}
