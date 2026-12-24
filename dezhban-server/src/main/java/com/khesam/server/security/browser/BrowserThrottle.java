package com.khesam.server.security.browser;

import com.khesam.identity.api.IdentityException;
import com.khesam.identity.domain.IdentityPolicy;

import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.time.Clock;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;

/** Bounded, process-local admission. The durable password guard remains account-scoped. */
public final class BrowserThrottle {
    private static final int MAX_BUCKETS = 50_000;
    private final Map<String, Integer> buckets = new HashMap<>();
    private final Clock clock;
    private long minute = Long.MIN_VALUE;
    private SecretKey key;

    public BrowserThrottle(Clock clock) { this.clock = clock; }

    // Rotate the source pseudonym daily. Raw addresses and national IDs never become map keys.
    public synchronized byte[] admit(String scope, String input, int limit) {
        long now = Math.floorDiv(clock.instant().getEpochSecond(), 60);
        try {
            if (minute != now) {
                if (key == null || Math.floorDiv(minute, 1440) != Math.floorDiv(now, 1440)) {
                    key = KeyGenerator.getInstance("HmacSHA256").generateKey();
                }
                buckets.clear();
                minute = now;
            }
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(key);
            byte[] tag = mac.doFinal((scope + "/" + input).getBytes(StandardCharsets.UTF_8));
            String bucket = Base64.getEncoder().encodeToString(tag);
            int count = buckets.getOrDefault(bucket, 0);
            if (count >= limit || (count == 0 && buckets.size() >= MAX_BUCKETS)) return null;
            buckets.put(bucket, count + 1);
            return tag;
        } catch (GeneralSecurityException unavailable) {
            throw new IllegalStateException("Admission unavailable");
        }
    }

    boolean allowIdentifier(String name, int limit) {
        String normalized;
        try {
            normalized = IdentityPolicy.username(name);
        } catch (IdentityException invalid) {
            normalized = "";
        }
        return admit("identifier", normalized, limit) != null;
    }
}
