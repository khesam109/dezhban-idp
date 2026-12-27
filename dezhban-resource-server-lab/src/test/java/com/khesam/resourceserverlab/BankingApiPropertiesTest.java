package com.khesam.resourceserverlab;

import com.khesam.resourceserverlab.config.BankingApiProperties;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.time.Duration;
import java.util.List;

import static org.assertj.core.api.Assertions.*;

class BankingApiPropertiesTest {
    private static final String SECRET = "x".repeat(42) + "A";

    private BankingApiProperties config(String origin, String id, String secret, Duration timeout) {
        return new BankingApiProperties(URI.create(origin), "urn:dezhban:lab:banking", id, secret,
                timeout, Duration.ofSeconds(3));
    }

    @Test void pinEndpointToIssuerOrigin() {
        for (String origin : List.of("http://bank.example", "https://user@bank.example", "https://bank.example/",
                "https://bank.example?token=x", "https://bank.example#fragment", "https://bank.example:0")) {
            assertThatIllegalArgumentException().isThrownBy(() -> config(origin, "rs-demo", SECRET, Duration.ofSeconds(1)));
        }
        var api = config("https://bank.example:8080", "rs-demo", SECRET, Duration.ofSeconds(1));
        assertThat(api.endpoint()).hasToString("https://bank.example:8080/oauth2/introspect");
        assertThat(api.toString()).doesNotContain(SECRET);
    }

    @Test void rejectUnboundedTransportAndInvalidCredentials() {
        String issuer = "https://bank.example";
        for (Duration d : List.of(Duration.ZERO, Duration.ofNanos(1), Duration.ofDays(1))) {
            assertThatIllegalArgumentException().isThrownBy(() -> config(issuer, "rs-demo", SECRET, d));
        }
        var timeout = Duration.ofSeconds(1);
        assertThatIllegalArgumentException().isThrownBy(() -> config(issuer, "mobile", SECRET, timeout));
        assertThatIllegalArgumentException().isThrownBy(() -> config(issuer, "rs-demo", "password", timeout));
        assertThatIllegalArgumentException().isThrownBy(() -> config(issuer, "rs-demo", null, timeout));
    }
}
