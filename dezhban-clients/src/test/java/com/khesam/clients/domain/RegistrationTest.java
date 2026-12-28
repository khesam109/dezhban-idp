package com.khesam.clients.domain;

import com.khesam.clients.api.ClientCategory;
import com.khesam.clients.api.ClientPolicy.RefreshPolicy;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.Set;
import java.util.UUID;

import static com.khesam.clients.api.ClientCategory.*;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

class RegistrationTest {
    private static final Instant NOW = Instant.parse("2026-03-01T12:00:00Z");
    private static final String VERIFIER = "{bcrypt}$2a$12$" + "A".repeat(53);
    private static final String CALLBACK = "https://panel.example.org/sign-in";

    private Registration panel(ClientCategory category, boolean consent, String verifier) {
        return new Registration(UUID.randomUUID(), "panel", "Panel", NOW.minusSeconds(30), null, 1,
                "ACTIVE", category, "DELEGATED", "urn:test", verifier == null ? "none" : "client_secret_basic",
                verifier, verifier == null ? null : NOW.plusSeconds(1), consent, 90, 300, "self-contained",
                Set.of("authorization_code"), Set.of(CALLBACK), Set.of("read"),
                java.util.Map.of("read", new com.khesam.clients.api.ClientPolicy.Scope(1, "Read balance")), null);
    }

    @Test void rejectsAmbiguousAndUnsafeRedirectsBeforePublication() {
        assertThat(Registration.validCallback(CALLBACK)).isTrue();
        for (String value : new String[]{"http://app.example.org", "https://127.0.0.1", "https://[::1]:443",
                "https://user@app.example.org", "https://app.example.org/#", "https://127.1", "https://localhost",
                "https://a.localhost", "https://app.example.org/*", "https://app.example.org:70000",
                "https://app.example.org/café", "https://app.example.org\\@evil.org/", "https:invalid"}) {
            assertThat(Registration.validCallback(value)).as(value).isFalse();
        }
    }

    @Test void secretIsBoundedRedactedAndExpiresAtTheExactInstant() {
        var panel = panel(SOKAN, false, VERIFIER);
        assertThat(panel.usableAt(NOW)).isTrue();
        assertThat(panel.toString()).doesNotContain(VERIFIER);
        assertThat(panel.usableAt(NOW.plusSeconds(1))).isFalse();
        assertThat(panel(SOKAN, false, "{noop}plaintext").usableAt(NOW)).isFalse();
        assertThat(panel(SOKAN, false, VERIFIER.replace("$12$", "$31$")).usableAt(NOW)).isFalse();
    }

    @Test void nativeOptInIsAdditionalAndFirstPartyOnly() {
        for (var category : ClientCategory.values()) {
            var row = new Registration(UUID.randomUUID(), "mobile", "Mobile", NOW, null, 1, "ACTIVE", category,
                    "DELEGATED", "urn:api", "none", null, null, false, 90, 300, "self-contained",
                    Set.of("authorization_code", com.khesam.clients.api.ClientPolicy.NATIVE_GRANT),
                    Set.of(CALLBACK), Set.of("read"),
                java.util.Map.of("read", new com.khesam.clients.api.ClientPolicy.Scope(1, "Read balance")), null);
            assertThat(row.usableAt(NOW)).isEqualTo(category == FIRST_PARTY_MOBILE);
        }
        assertThat(panel(FIRST_PARTY_MOBILE, false, null).policy().nativeEnabled()).isFalse();
    }

    @Test void androidRequiresTheExactThreeGrantsAndPilotWindow() {
        for (var category : ClientCategory.values()) {
            for (var policy : java.util.List.of(new RefreshPolicy(900, 3600), new RefreshPolicy(600, 3600))) {
                var row = new Registration(UUID.randomUUID(), "mobile", "Lab", NOW, null, 2, "ACTIVE", category,
                        "DELEGATED", "urn:api", "none", null, null, false, 90, 300, "self-contained",
                        Set.of("authorization_code", "refresh_token", com.khesam.clients.api.ClientPolicy.NATIVE_GRANT),
                        Set.of(CALLBACK), Set.of("read"), java.util.Map.of(), policy);
                assertThat(row.usableAt(NOW)).isEqualTo(category == FIRST_PARTY_MOBILE && policy.idleSeconds() == 900);
            }
        }
    }

    @Test void onlyConfidentialSokanCanPublishTheTwoGrantRefreshProfile() {
        for (var category : ClientCategory.values()) {
            for (boolean confidential : new boolean[]{true, false}) {
                var policy = new RefreshPolicy(900, 3600);
                var row = new Registration(UUID.randomUUID(), "panel", "Panel", NOW, null, 2, "ACTIVE", category,
                        "DELEGATED", "urn:api", confidential ? "client_secret_basic" : "none",
                        confidential ? VERIFIER : null, confidential ? NOW.plusSeconds(60) : null,
                        false, 90, 300, "self-contained", Set.of("authorization_code", "refresh_token"),
                        Set.of(CALLBACK), Set.of("read"), java.util.Map.of(), policy);
                assertThat(row.usableAt(NOW)).isEqualTo(confidential && category == SOKAN);
            }
        }
        assertThatIllegalArgumentException().isThrownBy(() -> new RefreshPolicy(299, 3600));
        assertThatIllegalArgumentException().isThrownBy(() -> new RefreshPolicy(900, 899));
        assertThatIllegalArgumentException().isThrownBy(() -> new RefreshPolicy(900, 3601));
    }

    @Test void consentAndPartnerRolloutFailClosed() {
        assertThat(panel(SOKAN, false, null).usableAt(NOW)).isTrue();
        assertThat(panel(SOKAN, true, VERIFIER).usableAt(NOW)).isTrue();
        assertThat(panel(FIRST_PARTY_MOBILE, true, null).policy().consentRequired()).isTrue();
        assertThat(panel(SOKAN, true, null).usableAt(NOW)).isFalse();
        assertThat(panel(FIRST_PARTY_MOBILE, false, VERIFIER).usableAt(NOW)).isFalse();
        assertThat(panel(THIRD_PARTY_MOBILE, false, null).usableAt(NOW)).isFalse();
        assertThat(panel(THIRD_PARTY_MOBILE, true, null).usableAt(NOW)).isFalse();
    }
}
