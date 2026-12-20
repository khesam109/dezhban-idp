package com.khesam.importer;

import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.*;

import static java.nio.file.LinkOption.NOFOLLOW_LINKS;

/** The manifest pin must come from the trusted approval channel, independently of the files. */
final class Snapshot {
    static final JsonMapper JSON = JsonMapper.builder()
            .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
            .enable(DeserializationFeature.FAIL_ON_READING_DUP_TREE_KEY, DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
            .build();

    record Part(String users, String usersSha256, String evidence, String evidenceSha256) {}
    record Manifest(String policy, String source, String realmId, String realm, Instant frozenAt,
                    Long rows, List<Part> parts) {}
    interface Visitor {
        void visit(long position, JsonNode user, JsonNode evidence);
    }

    private final Path directory;
    private final byte[] digest;
    final Manifest manifest;

    Snapshot(Path file, String pin, Instant now) throws IOException {
        directory = file.toAbsolutePath().getParent();
        digest = HexFormat.of().parseHex(pin);
        var body = read(file, digest);
        manifest = JSON.treeToValue(body, Manifest.class);
        require("kc24-v1".equals(manifest.policy()) && validId(manifest.source(), 64)
                && validId(manifest.realmId(), 255) && validId(manifest.realm(), 255)
                && manifest.frozenAt() != null && !manifest.frozenAt().isAfter(now)
                && manifest.rows() != null && manifest.rows() >= 0 && !manifest.parts().isEmpty()
                && body.path("rows").isIntegralNumber());
    }

    byte[] digest() { return digest.clone(); }

    // Only one pair of bounded files is resident at a time. Revalidate the exact bytes
    // parsed on BOTH passes so a changed file can never inherit a preflight decision.
    void visit(Visitor visitor) throws IOException {
        long position = 0;
        for (var part : manifest.parts()) {
            var export = part(part.users(), part.usersSha256());
            var proof = part(part.evidence(), part.evidenceSha256());
            var users = export.path("users");
            var facts = proof.path("evidence");
            require(manifest.realm().equals(text(export, "realm"))
                    && manifest.realmId().equals(text(proof, "realmId"))
                    && manifest.frozenAt().equals(Instant.parse(text(proof, "frozenAt")))
                    && users.isArray() && facts.isArray() && users.size() == facts.size());
            for (int i = 0; i < users.size(); i++) {
                var user = users.get(i);
                var evidence = facts.get(i);
                require(Objects.equals(text(user, "id"), text(evidence, "id")));
                visitor.visit(++position, user, evidence);
            }
        }
        require(position == manifest.rows());
    }

    private JsonNode part(String name, String hash) throws IOException {
        require(name.matches("[a-zA-Z0-9_-][a-zA-Z0-9_.-]*[.]json"));
        return read(directory.resolve(name), HexFormat.of().parseHex(hash));
    }

    private static JsonNode read(Path file, byte[] expected) throws IOException {
        int limit = 16 * 1024 * 1024;
        require(Files.isRegularFile(file, NOFOLLOW_LINKS));
        try (var in = Files.newInputStream(file, LinkOption.NOFOLLOW_LINKS)) {
            byte[] bytes = in.readNBytes(limit + 1);
            try {
                require(bytes.length <= limit && MessageDigest.isEqual(expected,
                        MessageDigest.getInstance("SHA-256").digest(bytes)));
                return JSON.readTree(bytes);
            } finally {
                Arrays.fill(bytes, (byte) 0);
            }
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    static String text(JsonNode node, String name) {
        var value = node.path(name);
        return value.isString() ? value.stringValue() : null;
    }

    static boolean validId(String value, int limit) {
        return value != null && !value.isBlank() && value.equals(value.strip())
                && value.codePointCount(0, value.length()) <= limit
                && value.codePoints().noneMatch(c -> Character.isISOControl(c) || c >= 0xd800 && c <= 0xdfff);
    }

    static void require(boolean valid) {
        if (!valid) throw new IllegalArgumentException("Invalid snapshot");
    }
}
