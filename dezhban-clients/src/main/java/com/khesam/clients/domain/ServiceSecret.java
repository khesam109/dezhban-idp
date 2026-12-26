package com.khesam.clients.domain;

import java.security.*;
import java.util.Base64;
import static java.nio.charset.StandardCharsets.US_ASCII;

/** Only for server-generated 256-bit secrets. Never use this verifier for human passwords. */
public final class ServiceSecret {
    private ServiceSecret() {}

    public static boolean validId(String id) { return id != null && id.matches("rs-[A-Za-z0-9._-]{1,97}"); }

    public static boolean canonical(String value) {
        if (value == null || !value.matches("[A-Za-z0-9_-]{43}")) return false;
        return Base64.getUrlEncoder().withoutPadding().encodeToString(Base64.getUrlDecoder().decode(value)).equals(value);
    }

    public static byte[] digest(String secret) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(secret.getBytes(US_ASCII));
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
    }
}
