package com.khesam.authentication.domain;

import com.khesam.authentication.api.Mofatesh.*;
import com.khesam.authentication.security.encoding.PasswordHashes;
import com.khesam.identity.api.IdentityException;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.security.*;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.*;

import static java.nio.charset.StandardCharsets.UTF_8;

public final class EnrollmentPolicy {
    private final String activeKey;
    private final Map<String, SecretKeySpec> keys = new HashMap<>();
    private final Set<String> blocked;
    private final SecureRandom random = new SecureRandom();

    public EnrollmentPolicy(String activeKey, Map<String, String> base64Keys, Set<String> blocked) {
        base64Keys.forEach((name, value) -> {
            byte[] secret = Base64.getDecoder().decode(value);
            if (!name.matches("[A-Za-z0-9_-]{1,64}") || secret.length != 32) {
                throw new IllegalArgumentException("Invalid enrollment key");
            }
            keys.put(name, new SecretKeySpec(secret, "HmacSHA256"));
        });
        if (!keys.containsKey(activeKey) || blocked.isEmpty()
                || blocked.stream().anyMatch(line -> !line.matches("[0-9a-f]{64}"))) {
            throw new IllegalArgumentException("Enrollment requires an active key and a SHA-256 password blocklist");
        }
        this.activeKey = activeKey;
        this.blocked = Set.copyOf(blocked);
    }

    public String keyId() { return activeKey; }

    public String secret() {
        var bytes = new byte[32];
        random.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    public String code() { return String.format(Locale.ROOT, "%08d", random.nextInt(100_000_000)); }

    public boolean strong(String password) {
        return PasswordHashes.validInput(password) && !password.isBlank()
                && password.codePointCount(0, password.length()) >= 15
                && password.codePoints().distinct().limit(2).count() > 1
                && !blocked.contains(HexFormat.of().formatHex(digest(password)));
    }

    public static byte[] digest(String secret) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(secret.getBytes(UTF_8));
        } catch (NoSuchAlgorithmException missing) {
            throw new IllegalStateException(missing);
        }
    }

    public static void checkLocator(String id) {
        if (id == null || !id.matches("[A-Za-z0-9._:-]{1,128}")) throw new Rejected();
    }

    public static Evidence validate(String correlation, Evidence result, Instant now) {
        checkLocator(correlation);
        if (result == null || !correlation.equals(result.correlationId()) || !"VERIFIED".equals(result.status())
                || !"MOBILE_REGISTRATION".equals(result.purpose()) || result.identity() == null
                || result.startedAt() == null || result.expiresAt() == null || result.startedAt().isAfter(now)
                || result.startedAt().isBefore(now.minusSeconds(1800)) || !now.isBefore(deadline(result))) {
            throw new Rejected();
        }
        try {
            var identity = result.identity().validated(now);
            var start = result.startedAt().truncatedTo(ChronoUnit.MICROS);
            if (identity.identityVerifiedAt().isBefore(start) || identity.mobileVerifiedAt().isBefore(start)) {
                throw new Rejected();
            }
            return new Evidence(correlation, result.purpose(), result.status(), result.startedAt(),
                    result.expiresAt(), identity);
        } catch (IdentityException invalid) {
            throw new Rejected();
        }
    }

    public static Instant deadline(Evidence evidence) {
        var limit = evidence.startedAt().plusSeconds(1800);
        return (limit.isBefore(evidence.expiresAt()) ? limit : evidence.expiresAt()).truncatedTo(ChronoUnit.MICROS);
    }

    public byte[] evidenceTag(String key, Evidence result) {
        var identity = result.identity();
        var details = identity.details();
        return tag(key, "evidence-v1", result.correlationId(), result.purpose(), result.status(),
                result.startedAt().toString(), result.expiresAt().toString(), identity.nationalId(),
                details.firstName(), details.lastName(), details.birthDate().toString(), identity.mobile(),
                identity.identityVerifiedAt().toString(), identity.mobileVerifiedAt().toString());
    }

    public byte[] codeTag(String key, String id, String code) {
        return tag(key, "confirmation-v1", id, code);
    }

    private byte[] tag(String key, String... fields) {
        var material = keys.get(key);
        if (material == null) throw new Unavailable();
        try {
            var mac = Mac.getInstance("HmacSHA256");
            mac.init(material);
            // Length framing prevents different field boundaries producing the same input.
            for (String field : fields) {
                var bytes = field.getBytes(UTF_8);
                mac.update(ByteBuffer.allocate(4).putInt(bytes.length).array());
                mac.update(bytes);
            }
            return mac.doFinal();
        } catch (GeneralSecurityException missing) {
            throw new IllegalStateException(missing);
        }
    }
}
