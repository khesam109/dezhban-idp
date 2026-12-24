package com.khesam.clients.api;

import com.khesam.access.api.EffectiveAccess;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.Set;
import java.util.UUID;

import static com.khesam.clients.api.ClientCategory.*;
import static com.khesam.clients.api.ClientPolicy.Proof.*;
import static org.assertj.core.api.Assertions.assertThat;

class ClientPolicyTest {
    private static final String CALLBACK = "https://app.example.org/Callback";
    private static final Set<String> READ = Set.of("payments.read");
    private static final EffectiveAccess USER = new EffectiveAccess(Set.of("PAYMENT_READ"), READ);
    private static final Instant CUTOFF = Instant.parse("2026-01-01T10:00:00.123456Z");

    private ClientPolicy client(ClientCategory category) {
        return new ClientPolicy(UUID.randomUUID(), "mobile", category, "urn:test:api", CUTOFF, 3,
                Set.of(CALLBACK), Set.of("payments.read", "payments.approve"));
    }

    @Test void delegatedScopeNeedsBothAllowListsAndTheCorrectPopulation() {
        var mobile = client(FIRST_PARTY_MOBILE);
        assertThat(mobile.permitsDelegation(MOBILE_PASSWORD, CALLBACK, READ, USER)).isTrue();
        assertThat(mobile.permitsDelegation(MOBILE_WEBAUTHN, CALLBACK, READ, USER)).isTrue();
        assertThat(mobile.permitsDelegation(SOKAN_HARDWARE, CALLBACK, READ, USER)).isFalse();
        assertThat(mobile.permitsDelegation(MOBILE_PASSWORD, CALLBACK, Set.of("payments.approve"), USER)).isFalse();
        assertThat(mobile.permitsDelegation(MOBILE_PASSWORD, CALLBACK, Set.of("other"),
                new EffectiveAccess(Set.of(), Set.of("other")))).isFalse();
        assertThat(mobile.permitsMachineScopes(READ)).isFalse();
        var panel = client(SOKAN);
        assertThat(panel.permitsDelegation(SOKAN_HARDWARE, CALLBACK, READ, USER)).isTrue();
        assertThat(panel.permitsDelegation(MOBILE_PASSWORD, CALLBACK, READ, USER)).isFalse();
    }

    @Test void noDefaultScopesNoRedirectNormalizationAndNoMachineFallback() {
        var mobile = client(FIRST_PARTY_MOBILE);
        assertThat(mobile.permitsDelegation(MOBILE_PASSWORD, CALLBACK, Set.of(), USER)).isFalse();
        assertThat(mobile.permitsDelegation(MOBILE_PASSWORD, "https://app.example.org/callback", READ, USER)).isFalse();
        assertThat(mobile.permitsDelegation(MOBILE_PASSWORD, null, READ, USER)).isFalse();
        var machine = client(APPLICATION_PROVIDER);
        assertThat(machine.permitsMachineScopes(READ)).isTrue();
        assertThat(machine.permitsMachineScopes(Set.of())).isFalse();
        assertThat(machine.permitsMachineScopes(Set.of("payments.read", "other"))).isFalse();
        assertThat(machine.permitsDelegation(MOBILE_PASSWORD, CALLBACK, READ, USER)).isFalse();
        assertThat(client(THIRD_PARTY_MOBILE).permitsDelegation(MOBILE_PASSWORD, CALLBACK, READ, USER)).isFalse();
    }

    @Test void cutoffIsInclusiveToOraclePrecision() {
        assertThat(client(SOKAN).acceptsEvidenceAt(CUTOFF)).isTrue();
        assertThat(client(SOKAN).acceptsEvidenceAt(CUTOFF.minusNanos(1000))).isFalse();
        assertThat(client(SOKAN).acceptsEvidenceAt(null)).isFalse();
    }
}
