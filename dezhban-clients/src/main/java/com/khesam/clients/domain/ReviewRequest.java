package com.khesam.clients.domain;

import com.khesam.access.api.AccountChanges.Actor;
import com.khesam.clients.api.ClientReviews.Command;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.time.Instant;
import java.util.*;

public record ReviewRequest(UUID id, Instant created, Instant expires, Actor actor, UUID registration,
                            Command input, Map<String, Long> versions) {
    public ReviewRequest {
        versions = Map.copyOf(versions);
        if (!versions.keySet().equals(input.profile() == null ? Set.of() : input.profile().scopes()))
            throw new IllegalArgumentException("Invalid scope snapshot");
    }

    /** Format v1. Collections contain ASCII only, so natural ordering equals binary ordering.
     * The external review must independently bind this digest. A stored hash alone grants no authority. */
    public String digest() {
        var hash = sha256();
        add(hash, "client-review-v1", id, created, expires, actor.subject(), actor.authenticatedAt(),
                actor.registration(), actor.client(), actor.revision(), actor.grant(), actor.jti(),
                input.command(), registration, input.clientId(), input.version(), input.action(),
                input.action().reason, input.secretExpiresAt());
        var p = input.profile();
        if (p != null) {
            add(hash, p.name(), p.category(), p.audience(), p.method(), p.consent(), p.codeSeconds(),
                    p.tokenSeconds(), p.format(), p.redirects().size());
            p.redirects().stream().sorted().forEach(uri -> add(hash, uri));
            add(hash, versions.size());
            new TreeMap<>(versions).forEach((code, version) -> add(hash, code, version));
        }
        return HexFormat.of().formatHex(hash.digest());
    }

    private static void add(MessageDigest hash, Object... fields) {
        for (Object field : fields) {
            byte[] value = field == null ? null : field.toString().getBytes(StandardCharsets.UTF_8);
            hash.update(ByteBuffer.allocate(4).putInt(value == null ? -1 : value.length).array());
            if (value != null) hash.update(value);
        }
    }

    private static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException unavailable) {
            throw new IllegalStateException(unavailable);
        }
    }
}
