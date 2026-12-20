package com.khesam.authentication.security.encoding;

import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.password.DelegatingPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Semaphore;

/** A deliberately small allowlist. Validate storage metadata before invoking a memory-hard encoder. */
@Component
public class PasswordHashes {
    private static final String CURRENT = "dezhban-argon2id-v1";
    private static final String NATIVE_PREFIX = "{" + CURRENT + "}$argon2id$v=19$m=19456,t=2,p=1$";
    private static final Map<String, KeycloakPasswordReader> LEGACY = Map.of(
            "kc-pbkdf2-sha512-v1", new KeycloakPasswordReader("PBKDF2WithHmacSHA512", Set.of(210000, 30000)),
            "kc-pbkdf2-sha256-v1", new KeycloakPasswordReader("PBKDF2WithHmacSHA256", Set.of(600000, 27500)));

    private final DelegatingPasswordEncoder encoder;
    private final String dummy;
    // Bound memory even for unknown-user submissions. Admission controls at the ingress
    // are still required before opening HTTP login. Benchmark the budget per replica.
    private final Semaphore capacity = new Semaphore(4);

    public PasswordHashes() {
        Map<String, PasswordEncoder> readers = new HashMap<>(LEGACY);
        readers.put(CURRENT, new Argon2PasswordEncoder(16, 32, 1, 19456, 2));
        encoder = new DelegatingPasswordEncoder(CURRENT, readers);
        dummy = encoder.encode(UUID.randomUUID().toString());
    }

    public boolean supported(String encoded) {
        if (encoded == null || encoded.length() > 512) return false;
        try {
            if (encoded.startsWith(NATIVE_PREFIX)) {
                String[] fields = encoded.substring(NATIVE_PREFIX.length()).split("[$]", -1);
                return fields.length == 2 && canonical(fields[0], 16) && canonical(fields[1], 32);
            }
            int end = encoded.indexOf('}');
            if (!encoded.startsWith("{") || end < 2) return false;
            var reader = LEGACY.get(encoded.substring(1, end));
            if (reader == null) return false;
            reader.validate(encoded.substring(end + 1));
            return true;
        } catch (IllegalArgumentException malformed) {
            return false;
        }
    }

    private static boolean canonical(String value, int length) {
        byte[] bytes = Base64.getDecoder().decode(value);
        return bytes.length == length && Base64.getEncoder().withoutPadding().encodeToString(bytes).equals(value);
    }

    public static boolean validInput(String raw) {
        return raw != null && !raw.isEmpty() && raw.length() <= 1024 && raw.indexOf('\0') < 0
                && raw.codePoints().noneMatch(cp -> cp >= 0xd800 && cp <= 0xdfff);
    }

    public String encode(String raw) {
        if (!validInput(raw)) throw new IllegalArgumentException("Invalid password input");
        if (!capacity.tryAcquire()) throw new Busy();
        try {
            return encoder.encode(raw);
        } finally {
            capacity.release();
        }
    }

    public boolean matches(String raw, String encoded) {
        if (!validInput(raw) || !supported(encoded)) return false;
        if (!capacity.tryAcquire()) throw new Busy();
        try {
            return encoder.matches(raw, encoded);
        } finally {
            capacity.release();
        }
    }

    public void dummyCheck(String raw) {
        matches(validInput(raw) ? raw : "invalid input", dummy);
    }

    public boolean upgradeRequired(String encoded) {
        return supported(encoded) && encoder.upgradeEncoding(encoded);
    }

    public static final class Busy extends RuntimeException {}
}
