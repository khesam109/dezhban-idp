package com.khesam.server.security.authorization;

import com.khesam.grants.api.SigningKeyUsage;

import java.security.*;
import java.security.cert.X509Certificate;
import java.time.*;
import java.util.*;

/** Public evidence for one independently approved release. Private keys stay in the issuer. */
public final class SigningKeyPolicy {
    private static final int CLOCK_MARGIN_SECONDS = 2;
    private static final int MAX_ACCESS_SECONDS = 300;
    private final String active;
    private final Map<String, String> pins;

    public SigningKeyPolicy(String issuer, String active, List<String> approval) {
        if (approval.size() < 3 || !approval.get(0).equals("issuer " + issuer)
                || !approval.get(1).equals("active " + active))
            throw new IllegalStateException("Signing release identity mismatch");

        var entries = new HashMap<String, String>();
        var ids = new TreeSet<>(String.CASE_INSENSITIVE_ORDER);
        var fingerprints = new HashSet<String>();
        for (String line : approval.subList(2, approval.size())) {
            var fields = line.split(" ", -1);
            // PKCS12 aliases can ignore case. JWT kid comparisons must always be exact.
            if (fields.length != 3 || !fields[0].equals("key") || !fields[1].matches("[A-Za-z0-9._-]{1,128}")
                    || !fields[2].matches("[0-9a-f]{64}") || !ids.add(fields[1]) || !fingerprints.add(fields[2]))
                throw new IllegalStateException("Invalid signing release bindings");
            entries.put(fields[1], fields[2]);
        }
        if (!entries.containsKey(active)) throw new IllegalStateException("Missing active signing key");
        this.active = active;
        this.pins = Map.copyOf(entries);
    }

    public void verify(Map<String, X509Certificate> certificates, SigningKeyUsage usage, Clock clock) {
        if (!pins.keySet().equals(certificates.keySet()))
            throw new IllegalStateException("Signing release key set mismatch");
        var expiry = new HashMap<String, Instant>();
        certificates.forEach((id, cert) -> {
            if (!pins.get(id).equals(fingerprint(cert.getPublicKey())))
                throw new IllegalStateException("Signing release fingerprint mismatch");
            expiry.put(id, cert.getNotAfter().toInstant());
        });

        var before = clock.instant();
        SigningKeyUsage.Snapshot snapshot;
        try {
            snapshot = Objects.requireNonNull(usage.read(CLOCK_MARGIN_SECONDS));
        } catch (RuntimeException unavailable) {
            // Do not surface driver diagnostics, SQL or connection details in startup logs.
            throw new IllegalStateException("Signing key usage unavailable");
        }
        checkWindow(before, clock.instant(), snapshot, expiry);
    }

    void checkWindow(Instant before, Instant after, SigningKeyUsage.Snapshot snapshot, Map<String, Instant> expiry) {
        // The precise sampling instant falls somewhere within this call. Require both
        // endpoints to be within budget. The margin never lengthens a token's validity.
        var db = snapshot.databaseTime();
        if (after.isBefore(before) || after.isAfter(before.plusSeconds(CLOCK_MARGIN_SECONDS))
                || db.isBefore(after.minusSeconds(CLOCK_MARGIN_SECONDS))
                || db.isAfter(before.plusSeconds(CLOCK_MARGIN_SECONDS)))
            throw new IllegalStateException("Uncertain signing clock sample");
        if (expiry.get(active).isBefore(after.plusSeconds(MAX_ACCESS_SECONDS + CLOCK_MARGIN_SECONDS)))
            throw new IllegalStateException("Signing certificate renewal required");
        snapshot.lastExpiry().forEach((id, until) -> {
            var end = expiry.get(id);
            if (end == null || end.isBefore(until))
                throw new IllegalStateException("Outstanding access tokens require signing key coverage");
        });
    }

    private static String fingerprint(PublicKey key) {
        try {
            // Pin SubjectPublicKeyInfo, allowing a certificate renewal with the same public key.
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(key.getEncoded()));
        } catch (NoSuchAlgorithmException unsupported) {
            throw new IllegalStateException(unsupported);
        }
    }
}
