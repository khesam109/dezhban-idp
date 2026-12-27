package com.khesam.resourceserverlab.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.net.URI;
import java.time.Duration;
import java.util.Base64;

@ConfigurationProperties("banking")
public record BankingApiProperties(URI issuer, String audience, String id, String secret,
                                   Duration connectTimeout, Duration responseTimeout) {
    public BankingApiProperties {
        // Match Dezhban's issuer profile. An independent destination could leak both credentials.
        if (issuer == null || !"https".equals(issuer.getScheme()) || issuer.getHost() == null
                || issuer.getRawUserInfo() != null || !issuer.getRawPath().isEmpty()
                || issuer.getRawQuery() != null || issuer.getRawFragment() != null
                || issuer.getPort() == 0 || issuer.getPort() > 65535 || issuer.getRawAuthority().endsWith(":")) {
            throw new IllegalArgumentException("Expected a bare HTTPS issuer origin");
        }
        if (audience == null || !audience.matches("[!-~]{1,255}"))
            throw new IllegalArgumentException("Invalid API audience");
        if (id == null || !id.matches("rs-[A-Za-z0-9._-]{1,97}") || secret == null
                || !secret.matches("[A-Za-z0-9_-]{43}") || !Base64.getUrlEncoder().withoutPadding()
                .encodeToString(Base64.getUrlDecoder().decode(secret)).equals(secret))
            throw new IllegalArgumentException("Expected a provisioned API credential");
        checkTimeout(connectTimeout);
        checkTimeout(responseTimeout);
    }

    private static void checkTimeout(Duration value) {
        if (value == null || value.compareTo(Duration.ofMillis(1)) < 0 || value.compareTo(Duration.ofSeconds(30)) > 0)
            throw new IllegalArgumentException("Introspection timeouts must be between 1 ms and 30 s");
    }

    public URI endpoint() { return issuer.resolve("/oauth2/introspect"); }

    @Override public String toString() { return "BankingApiProperties[redacted]"; }
}
