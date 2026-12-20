package com.khesam.importer;

import tools.jackson.databind.node.ObjectNode;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.HexFormat;
import java.util.UUID;

import static com.khesam.importer.Snapshot.JSON;

/** Synthetic Keycloak 24.0.5 vector shared with Phase 05 PasswordHashesTest. */
class Fixture {
    static final Instant FROZEN = Instant.parse("2025-01-02T00:00:00Z");
    static final String PASSWORD = "sample موبایل 🔒 24";
    final String realm = UUID.randomUUID().toString();
    final ObjectNode users = JSON.createObjectNode().put("realm", "customers");
    final ObjectNode facts = JSON.createObjectNode().put("realmId", realm).put("frozenAt", FROZEN.toString());

    void add(String id, String national) {
        var user = users.withArray("users").addObject().put("id", id).put("enabled", true);
        user.putArray("requiredActions");
        user.putArray("credentials").addObject().put("type", "password")
                .put("credentialData", """
                        {"algorithm":"pbkdf2-sha512","hashIterations":210000,"additionalParameters":{}}""")
                .put("secretData", """
                        {"salt":"R3QkjEa58B4MySL3FfT4UA==","value":"yzBkfLpA8fYs4kVTIu1Q6ri126gEwlt9NaLzp/TiA5RQfJA/xhNdFrjXQdgrDxD6uyFxgpeUnmgmXV2iGJF9/Q=="}""");
        facts.withArray("evidence").addObject().put("id", id).put("type", "MOBILE_USER")
                .put("restrictions", "CLEAR").put("nationalId", national)
                .put("firstName", "Test").put("lastName", "Person").put("mobile", "+12025550123")
                .put("birthDate", "1998-06-11").put("identityVerifiedAt", "2024-01-01T00:00:00Z")
                .put("mobileVerifiedAt", "2024-02-01T00:00:00Z");
    }

    ObjectNode user(int index) { return (ObjectNode) users.path("users").get(index); }
    ObjectNode proof(int index) { return (ObjectNode) facts.path("evidence").get(index); }

    record Input(Path path, String pin) {
        String run(ImportJob job) throws Exception { return job.run(path, pin); }
        Snapshot read() throws Exception { return new Snapshot(path, pin, FROZEN); }
    }

    Input save(Path directory) throws Exception {
        var manifest = JSON.createObjectNode().put("source", "test").put("realmId", realm)
                .put("realm", "customers").put("policy", "kc24-v1").put("frozenAt", FROZEN.toString())
                .put("rows", users.path("users").size());
        manifest.putArray("parts").addObject().put("users", "users.json").put("evidence", "proof.json")
                .put("usersSha256", write(directory.resolve("users.json"), users))
                .put("evidenceSha256", write(directory.resolve("proof.json"), facts));
        Path path = directory.resolve("manifest.json");
        return new Input(path, write(path, manifest));
    }

    private String write(Path path, ObjectNode node) throws Exception {
        byte[] bytes = JSON.writeValueAsBytes(node);
        Files.write(path, bytes);
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
    }
}
