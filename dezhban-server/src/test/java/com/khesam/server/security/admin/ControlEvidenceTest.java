package com.khesam.server.security.admin;

import com.khesam.access.api.AccountChanges;
import com.khesam.grants.api.GrantStore.*;
import com.khesam.grants.api.TokenLifecycle.Issued;
import com.khesam.server.security.authorization.TokenActivity.HardwareEvidence;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.*;

import static org.assertj.core.api.Assertions.assertThat;

class ControlEvidenceTest {
    private final Instant now = Instant.parse("2026-03-03T09:05:00Z");

    private HardwareEvidence evidence(Instant login, Instant expires, Instant trustDeadline) {
        var proof = new Proof(UUID.randomUUID(), 1, 2, "HARDWARE_TOKEN", UUID.randomUUID(),
                UUID.randomUUID(), login, true);
        var token = new Access(UUID.randomUUID(), "key", now, expires);
        var row = new Issued(UUID.randomUUID(), UUID.randomUUID(), "control", 1, "urn:dezhban:admin",
                Set.of(AccountChanges.SCOPE), proof, null, "https://panel.example/cb", token, true, true, null);
        return new HardwareEvidence(row, trustDeadline);
    }

    @Test void newTokenCannotRestartTheHardwareClock() {
        var expires = now.plusSeconds(300);
        var oldest = now.minusSeconds(300);
        assertThat(evidence(oldest, expires, expires).validAt(now)).isFalse();
        assertThat(evidence(oldest.plusNanos(1000), expires, expires).validAt(now)).isTrue();
        assertThat(evidence(now.plusNanos(1000), expires, expires).validAt(now)).isFalse();
    }

    @Test void aLockWaitCannotExtendTheTokenOrCertificateDeadline() {
        var later = now.plusSeconds(300);
        var deadline = now.plusSeconds(2);
        for (var proof : List.of(evidence(now, later, deadline), evidence(now, deadline, later))) {
            assertThat(proof.validAt(now)).isTrue();
            assertThat(proof.validAt(deadline)).isFalse();
        }
    }
}
