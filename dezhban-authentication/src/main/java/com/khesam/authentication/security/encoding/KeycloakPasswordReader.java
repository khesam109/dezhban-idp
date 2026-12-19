package com.khesam.authentication.security.encoding;

import org.springframework.security.crypto.password.PasswordEncoder;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Base64;
import java.util.Set;

/** Read-only compatibility with Keycloak 24's built-in providers and default zero padding length. */
final class KeycloakPasswordReader implements PasswordEncoder {
    private final String algorithm;
    private final Set<Integer> workFactors;

    KeycloakPasswordReader(String algorithm, Set<Integer> workFactors) {
        this.algorithm = algorithm;
        this.workFactors = workFactors;
    }

    @Override
    public String encode(CharSequence raw) {
        throw new UnsupportedOperationException("Legacy encoding is disabled");
    }

    @Override
    public boolean matches(CharSequence raw, String encoded) {
        var parts = parse(encoded);
        // Keycloak determines the required output length from the stored derived key.
        var spec = new PBEKeySpec(raw.toString().toCharArray(), parts.salt, parts.iterations, parts.value.length * 8);
        try {
            var actual = SecretKeyFactory.getInstance(algorithm).generateSecret(spec).getEncoded();
            try {
                return MessageDigest.isEqual(parts.value, actual);
            } finally {
                Arrays.fill(actual, (byte) 0);
            }
        } catch (GeneralSecurityException failure) {
            throw new IllegalStateException("Password verifier unavailable", failure);
        } finally {
            spec.clearPassword();
        }
    }

    void validate(String encoded) {
        parse(encoded);
    }

    private record Parts(int iterations, byte[] salt, byte[] value) {}

    private Parts parse(String encoded) {
        var fields = encoded.split("[$]", -1);
        if (fields.length != 3 || !fields[0].matches("[1-9][0-9]{0,6}")) throw invalid();
        int iterations = Integer.parseInt(fields[0]);
        if (!workFactors.contains(iterations)) throw invalid();
        byte[] salt = canonical(fields[1]);
        byte[] value = canonical(fields[2]);
        if (salt.length != 16 || (value.length != 32 && value.length != 64)) throw invalid();
        return new Parts(iterations, salt, value);
    }

    private static byte[] canonical(String data) {
        var bytes = Base64.getDecoder().decode(data);
        if (!Base64.getEncoder().encodeToString(bytes).equals(data)) throw invalid();
        return bytes;
    }

    private static IllegalArgumentException invalid() {
        return new IllegalArgumentException("Unsupported credential profile");
    }
}
