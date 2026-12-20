package com.khesam.authentication.security.encoding;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;

class PasswordHashesTest {
    private static final PasswordHashes HASHES = new PasswordHashes();
    // Synthetic fixtures generated and independently verified by Keycloak 24.0.5's
    // Pbkdf2PasswordHashProvider. Format after the id is rounds$salt$derived-key.
    private static final String KC512 = "{kc-pbkdf2-sha512-v1}210000$R3QkjEa58B4MySL3FfT4UA==$yzBkfLpA8fYs4kVTIu1Q6ri126gEwlt9NaLzp/TiA5RQfJA/xhNdFrjXQdgrDxD6uyFxgpeUnmgmXV2iGJF9/Q==";

    @Test
    void nativeVerifiersAreSaltedAndSelfDescribing() {
        String first = HASHES.encode("new password for testing");
        assertThat(first).startsWith("{dezhban-argon2id-v1}$argon2id$")
                .isNotEqualTo(HASHES.encode("new password for testing"));
        assertThat(HASHES.matches("new password for testing", first)).isTrue();
        assertThat(HASHES.upgradeRequired(first)).isFalse();
        assertThat(HASHES.supported(first.replace("19456", "999999999"))).isFalse();
    }

    @ParameterizedTest
    @ValueSource(strings = {
            KC512,
            "{kc-pbkdf2-sha512-v1}30000$jyvnEz40G0wag/QRil0FYg==$NhItmIMgFk/ai6ck/E6NgUnF6EQOJfz0cxXmY0Vg8Rl2fBr8Q8SWrJha4PyrM6bORgRqfLRbAWBYuWPKSvDPzQ=="
    })
    void keycloakDefaultAndHistoricalSha512WithUnicode(String encoded) {
        assertThat(HASHES.matches("sample موبایل 🔒 24", encoded)).isTrue();
        assertThat(HASHES.matches("wrong", encoded)).isFalse();
        assertThat(HASHES.upgradeRequired(encoded)).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "{kc-pbkdf2-sha256-v1}27500$GbOBtkGwSI1s+kuN9IQD1Q==$FNHFxaoMR8LFkPtIXiz7h7XFnkM6gk4duNM/7Op0ixJ/Z/fKNV5GrH5VTTiW8d9xrL43nCfREw/jXs8rMAZitQ==",
            "{kc-pbkdf2-sha256-v1}600000$dzrnSSxn7y0xPiS7Dv6B9A==$qk5nB4B5I4ZWTUpCClrp0r59nom69VG00aA383urSCU="
    })
    void keycloakHistoricalAndConfiguredSha256(String encoded) {
        assertThat(HASHES.matches("a".repeat(120) + "π", encoded)).isTrue();
        assertThat(HASHES.upgradeRequired(encoded)).isTrue();
    }

    @Test
    void malformedOrUnsupportedMetadataNeverSelectsAFallback() {
        for (String encoded : new String[]{"{noop}password", "password", "", KC512.replace("210000", "2100000000"),
                KC512.replace("210000", "1"), KC512.replace("512", "1"), KC512 + "$extra", KC512 + "!",
                KC512.replace("R3Q", "###"), "x".repeat(513)}) {
            assertThat(HASHES.supported(encoded)).isFalse();
            assertThat(HASHES.matches("password", encoded)).isFalse();
        }
    }
}
