package com.khesam.server.security.browser;

import com.khesam.authentication.api.WebAuthn;
import tools.jackson.dataformat.cbor.CBORMapper;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.nio.ByteBuffer;
import java.nio.file.*;
import java.security.*;
import java.security.interfaces.ECPublicKey;
import java.util.*;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;

/** Disposable test issuer and synthetic platform authenticator. No test trust path exists in main code. */
final class TestAuthenticator {
    private static final CBORMapper CBOR = new CBORMapper();
    private static final JsonMapper JSON = new JsonMapper();
    private final Path directory;
    private final String secret = UUID.randomUUID().toString();
    final UUID model = UUID.randomUUID();
    final byte[] batch;
    private final PrivateKey attester;
    final String origin;

    TestAuthenticator(Path directory, String origin) throws Exception {
        this.directory = directory;
        this.origin = origin;
        tool("-genkeypair", "-alias", "root", "-keyalg", "EC", "-dname", "CN=Test Issuer",
                "-ext", "bc=ca:true", "-ext", "ku=keyCertSign,cRLSign");
        tool("-exportcert", "-alias", "root", "-file", "root.der");
        tool("-gencrl", "-alias", "root", "-file", "list.crl", "-id", "123");
        tool("-genkeypair", "-alias", "batch", "-keyalg", "EC",
                "-dname", "CN=Test,OU=Authenticator Attestation,O=Dezhban,C=US");
        tool("-certreq", "-alias", "batch", "-file", "batch.csr");
        tool("-gencert", "-alias", "root", "-infile", "batch.csr", "-outfile", "batch.der",
                "-ext", "bc=ca:false", "-ext", "ku=digitalSignature");
        batch = Files.readAllBytes(directory.resolve("batch.der"));
        var keys = KeyStore.getInstance(directory.resolve("issuer.p12").toFile(), secret.toCharArray());
        attester = (PrivateKey) keys.getKey("batch", secret.toCharArray());
    }

    private void tool(String... args) throws Exception {
        var command = new ArrayList<>(List.of(Path.of(System.getProperty("java.home"), "bin", "keytool").toString(),
                "-J-XX:TieredStopAtLevel=1", "-keystore", "issuer.p12", "-storepass:env", "ISSUER_SECRET"));
        command.addAll(List.of(args));
        var builder = new ProcessBuilder(command).directory(directory.toFile());
        builder.environment().put("ISSUER_SECRET", secret);
        assertThat(builder.inheritIO().start().waitFor()).isZero();
    }

    static String enc(byte[] bytes) { return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes); }
    static byte[] hash(byte[] bytes) throws Exception { return MessageDigest.getInstance("SHA-256").digest(bytes); }

    private static byte[] sign(PrivateKey key, byte[] authData, byte[] client) throws Exception {
        var signature = Signature.getInstance("SHA256withECDSA");
        signature.initSign(key);
        signature.update(authData);
        signature.update(hash(client));
        return signature.sign();
    }

    private static byte[] coordinate(java.math.BigInteger n) {
        byte[] source = n.toByteArray();
        byte[] target = new byte[32];
        int size = Math.min(32, source.length);
        System.arraycopy(source, source.length - size, target, 32 - size, size);
        return target;
    }

    final class Device {
        final KeyPair pair;
        byte[] id = WebAuthn.handle(UUID.randomUUID());
        String handle;
        String site = origin;

        Device() throws Exception {
            var generator = KeyPairGenerator.getInstance("EC");
            generator.initialize(256);
            pair = generator.generateKeyPair();
        }

        private byte[] client(JsonNode options, String type) {
            return JSON.writeValueAsBytes(Map.of("type", "webauthn." + type, "origin", site,
                    "challenge", options.get("challenge").asString(), "crossOrigin", false));
        }

        private ByteBuffer auth(JsonNode options, int flags, int count, int extra) throws Exception {
            return ByteBuffer.allocate(37 + extra).put(hash(options.get("rpId").asString().getBytes(UTF_8)))
                    .put((byte) flags).putInt(count);
        }

        String create(JsonNode options, int flags) throws Exception {
            handle = options.get("userHandle").asString();
            var point = ((ECPublicKey) pair.getPublic()).getW();
            var cose = CBOR.writeValueAsBytes(Map.of(1, 2, 3, -7, -1, 1, -2, coordinate(point.getAffineX()),
                    -3, coordinate(point.getAffineY())));
            var data = auth(options, flags | 64, 0, 18 + id.length + cose.length).put(WebAuthn.handle(model))
                    .putShort((short) id.length).put(id).put(cose).array();
            var client = client(options, "create");
            var statement = Map.of("alg", -7, "sig", sign(attester, data, client), "x5c", List.of(batch));
            var evidence = CBOR.writeValueAsBytes(Map.of("fmt", "packed", "authData", data, "attStmt", statement));
            return common(options, client) + "&attestation=" + enc(evidence);
        }

        private String common(JsonNode options, byte[] client) {
            return "&attachment=platform&id=" + options.get("id").asString() + "&rawId=" + enc(id)
                    + "&clientData=" + enc(client);
        }

        String assertion(JsonNode options, int flags, int counter) throws Exception {
            var data = auth(options, flags, counter, 0).array();
            var client = client(options, "get");
            return common(options, client) + "&authData=" + enc(data) + "&userHandle=" + handle
                    + "&signature=" + enc(sign(pair.getPrivate(), data, client));
        }
    }
}
