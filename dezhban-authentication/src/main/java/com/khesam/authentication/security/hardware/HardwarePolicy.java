package com.khesam.authentication.security.hardware;

import com.khesam.authentication.api.HardwareTokens.*;
import com.khesam.authentication.data.entity.HardwareChallenge;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.time.Instant;
import java.util.Base64;
import java.util.UUID;

/** One approved profile per deployment. A revision change invalidates outstanding challenges. */
public record HardwarePolicy(String audience, String revision, String profile, Format format, Scheme scheme) {
    public HardwarePolicy {
        var uri = URI.create(audience);
        if (!"https".equals(uri.getScheme()) || uri.getHost() == null || uri.getUserInfo() != null
                || !audience.equals("https://" + uri.getRawAuthority()) || audience.length() > 255
                || !revision.matches("[A-Za-z0-9._-]{1,64}") || !profile.matches("[A-Za-z0-9._-]{1,64}")
                || format == null || scheme == null) throw new IllegalArgumentException("Invalid hardware policy");
    }

    public Challenge login(HardwareChallenge row) {
        return challenge("SOKAN_LOGIN", row.id(), row.flow(), row.challenge(), row.expires());
    }

    public Challenge enrollment(UUID subject, Instant expires) {
        var nonce = new byte[32];
        new SecureRandom().nextBytes(nonce);
        return challenge("SOKAN_BIND", UUID.randomUUID().toString(), subject.toString(), nonce, expires);
    }

    private Challenge challenge(String purpose, String id, String reference, byte[] nonce, Instant expires) {
        // Fixed ASCII fields with LF separators. The bridge transports these bytes without JSON reserialization.
        var text = String.join("\n", "DEZHBAN-1", purpose, audience, profile, revision, format.name(), scheme.name(),
                id, reference, expires.toString(), encode(nonce));
        return new Challenge(id, expires, format, scheme, encode(text.getBytes(StandardCharsets.US_ASCII)));
    }

    public static String encode(byte[] bytes) { return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes); }

    public static byte[] digest(byte[] bytes) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(bytes);
        } catch (NoSuchAlgorithmException missing) {
            throw new IllegalStateException(missing);
        }
    }
}
