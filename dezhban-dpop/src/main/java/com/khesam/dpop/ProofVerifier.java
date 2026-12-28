package com.khesam.dpop;

import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.jwk.*;
import com.nimbusds.jwt.SignedJWT;
import tools.jackson.databind.*;
import tools.jackson.databind.json.JsonMapper;

import java.security.*;
import java.security.interfaces.ECPublicKey;
import java.time.*;
import java.util.*;

import static java.nio.charset.StandardCharsets.UTF_8;

/** Strict RFC 9449 profile shared by the two HTTPS processes. Verification alone does not reserve a proof. */
public final class ProofVerifier {
    public record Proof(String jkt, String digest, long issued) {
        @Override public String toString() { return "Proof[redacted]"; }
    }

    private static final JsonMapper JSON = JsonMapper.builder()
            .enable(DeserializationFeature.FAIL_ON_READING_DUP_TREE_KEY, DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
            .build();
    private final Clock clock;
    private final SecureRandom random = new SecureRandom();
    private final Map<String, Instant> nonces = new LinkedHashMap<>();

    public ProofVerifier(Clock clock) { this.clock = clock; }

    public static final class NonceRequired extends RuntimeException {}

    // Independent per process. Eviction can force a new challenge but never resets the Oracle replay guard.
    public synchronized String challenge() {
        var bytes = new byte[32];
        random.nextBytes(bytes);
        String value = encode(bytes);
        if (nonces.size() >= 16384) nonces.remove(nonces.keySet().iterator().next());
        nonces.put(value, clock.instant().plusSeconds(120));
        return value;
    }

    private synchronized void nonce(String value) {
        if (value == null || !clock.instant().isBefore(nonces.getOrDefault(value, Instant.MIN)))
            throw new NonceRequired();
    }

    public static String thumbprint(PublicKey key) {
        try {
            return new ECKey.Builder(Curve.P_256, (ECPublicKey) key).build().computeThumbprint().toString();
        } catch (Exception invalid) {
            throw new IllegalArgumentException("Invalid proof key");
        }
    }

    public Proof verify(List<String> headers, String method, String target, String token) {
        if (headers.isEmpty()) throw new NonceRequired();
        try {
            require(headers.size() == 1 && headers.getFirst().length() <= 4096);
            String compact = headers.getFirst();
            String[] parts = compact.split("\\.", -1);
            require(parts.length == 3 && canonical(parts[2]).length == 64);
            // Reject duplicate members and key indirection before Nimbus processes the embedded JWK.
            var header = JSON.readTree(canonical(parts[0]));
            var jwk = header.path("jwk");
            require(header.size() == 3 && "dpop+jwt".equals(text(header,"typ")) && "ES256".equals(text(header,"alg"))
                    && jwk.size() == 4 && "EC".equals(text(jwk,"kty")) && "P-256".equals(text(jwk,"crv"))
                    && canonical(text(jwk,"x")).length == 32 && canonical(text(jwk,"y")).length == 32);
            var jwt = SignedJWT.parse(compact);
            var key = jwt.getHeader().getJWK().toECKey();
            require(!key.isPrivate() && jwt.verify(new ECDSAVerifier(key)));
            var claims = JSON.readTree(canonical(parts[1]));
            require(method.equals(text(claims,"htm")) && target.equals(text(claims,"htu")));
            String id = text(claims,"jti");
            var uuid = UUID.fromString(id);
            require(uuid.version() == 4 && uuid.variant() == 2 && uuid.toString().equals(id));
            var time = claims.path("iat");
            require(time.isIntegralNumber() && time.canConvertToLong());
            long issued = time.longValue(), now = clock.instant().getEpochSecond();
            require(issued >= now - 60 && issued <= now + 5);
            require(token == null ? !claims.has("ath") : digest(token).equals(text(claims,"ath")));
            nonce(claims.has("nonce") ? text(claims,"nonce") : null);
            return new Proof(key.computeThumbprint().toString(), digest(id), issued);
        } catch (NonceRequired expired) {
            throw expired;
        } catch (Exception malformed) {
            // Parser failures can contain attacker-controlled keys or claims.
            throw new IllegalArgumentException("Invalid DPoP proof");
        }
    }

    private static String text(JsonNode object, String field) {
        require(object.path(field).isString());
        return object.get(field).asString();
    }

    private static byte[] canonical(String text) {
        byte[] raw = Base64.getUrlDecoder().decode(text);
        require(encode(raw).equals(text));
        return raw;
    }

    private static String encode(byte[] bytes) { return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes); }
    private static String digest(String value) throws GeneralSecurityException {
        return encode(MessageDigest.getInstance("SHA-256").digest(value.getBytes(UTF_8)));
    }
    private static void require(boolean valid) { if (!valid) throw new IllegalArgumentException(); }
}
