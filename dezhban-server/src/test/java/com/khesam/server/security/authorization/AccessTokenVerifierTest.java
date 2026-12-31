package com.khesam.server.security.authorization;

import com.khesam.grants.api.GrantStore;
import com.khesam.grants.api.TokenLifecycle;
import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jwt.*;
import org.junit.jupiter.api.*;

import java.security.*;
import java.security.interfaces.RSAPublicKey;
import java.time.*;
import java.util.*;

import static org.assertj.core.api.Assertions.*;

class AccessTokenVerifierTest {
    private static final Instant NOW = Instant.parse("2030-01-01T00:00:00Z");
    private static final String ISSUER = "https://issuer.example";
    private static final UUID SUBJECT = UUID.randomUUID(), JTI = UUID.randomUUID();
    private static KeyPair previous, current;
    private int reads;
    private boolean unavailable;
    private GrantStore.Binding binding;

    @BeforeAll static void keys() throws Exception {
        var generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(3072);
        previous = generator.generateKeyPair();
        current = generator.generateKeyPair();
    }

    private final TokenLifecycle tokens = new TokenLifecycle() {
        public Optional<Issued> find(UUID id) {
            reads++;
            if (unavailable) throw new IllegalStateException("Oracle unavailable");
            if (!id.equals(JTI)) return Optional.empty();
            var proof = new GrantStore.Proof(SUBJECT, 1, 2, "PASSWORD", UUID.randomUUID(), UUID.randomUUID(), NOW, false);
            var token = new GrantStore.Access(JTI, "previous", NOW, NOW.plusSeconds(300));
            return Optional.of(new Issued(UUID.randomUUID(), UUID.randomUUID(), "mobile", 1,
                    "api", Set.of("read", "write"), proof, null, "https://client.example", token, true, true, binding));
        }

        public void revoke(Issued issued, UUID caller, long revision) { throw new AssertionError(); }
    };

    private AccessTokenVerifier verifier(Instant now) {
        return new AccessTokenVerifier(ISSUER, Clock.fixed(now, ZoneOffset.UTC), Map.of(
                "previous", (RSAPublicKey) previous.getPublic(), "current", (RSAPublicKey) current.getPublic()), tokens);
    }

    private JWTClaimsSet.Builder claims() {
        return new JWTClaimsSet.Builder().issuer(ISSUER).audience("api").subject(SUBJECT.toString())
                .jwtID(JTI.toString()).issueTime(Date.from(NOW)).expirationTime(Date.from(NOW.plusSeconds(300)))
                .claim("client_id", "mobile").claim("scope", "read write");
    }

    private String signed(String kid, KeyPair pair, JWTClaimsSet.Builder claims) throws Exception {
        var jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(kid)
                .type(new JOSEObjectType("at+jwt")).build(), claims.build());
        jwt.sign(new RSASSASigner(pair.getPrivate()));
        return jwt.serialize();
    }

    @Test void confirmationMustMatchTheStoredGrantInBothDirections() throws Exception {
        var verifier = verifier(NOW);
        var key = "a".repeat(43);
        var bound = signed("previous", previous, claims().claim("cnf", Map.of("jkt", key)));
        assertThat(verifier.find(bound,"api")).isEmpty();
        binding = new GrantStore.Binding(key, "b".repeat(43), "lab", "v2");
        assertThat(verifier.find(bound,"api")).isPresent();
        assertThat(verifier.find(signed("previous", previous, claims()),"api")).isEmpty();
        assertThat(verifier.find(signed("previous", previous, claims().claim("cnf", Map.of("jkt", "other"))),"api"))
                .isEmpty();
    }

    @Test void authenticateBeforeReadingAnyGrant() throws Exception {
        var verifier = verifier(NOW);
        var valid = signed("previous", previous, claims());
        for (String invalid : List.of(JTI.toString(), valid + "=", "a.b.c", signed("random", previous, claims()),
                signed("previous", current, claims()), signed("previous", previous, claims().issuer("another")),
                signed("previous", previous, claims().audience(List.of("api", "extra"))),
                signed("previous", previous, claims().notBeforeTime(Date.from(NOW.plusSeconds(1)))))) {
            assertThat(verifier.find(invalid, "api")).isEmpty();
        }
        assertThat(verifier.find(valid, "API")).isEmpty();
        assertThat(verifier(NOW.minusSeconds(1)).find(valid, "api")).isEmpty();
        assertThat(verifier(NOW.plusSeconds(300)).find(valid, "api")).isEmpty();
        assertThat(reads).isZero();
        assertThat(verifier.find(valid, "api")).isPresent();
        unavailable = true;
        assertThatThrownBy(() -> verifier.find(valid, "api")).isInstanceOf(IllegalStateException.class);
    }

    @Test void routineOverlapEndsWhenThePreviousKeyIsRemoved() throws Exception {
        var jwt = signed("previous", previous, claims());
        assertThat(verifier(NOW).find(jwt, "api")).isPresent();
        var retired = new AccessTokenVerifier(ISSUER, Clock.fixed(NOW, ZoneOffset.UTC),
                Map.of("current", (RSAPublicKey) current.getPublic()), tokens);
        assertThat(retired.find(jwt, "api")).isEmpty();
        // Removing trust rejects even an otherwise matching Oracle row, before lookup.
        assertThat(reads).isOne();
    }

    @Test void evenTrustedSignaturesMustMatchTheOriginalIssuance() throws Exception {
        var verifier = verifier(NOW);
        for (var changed : List.of(claims().subject("other"), claims().claim("client_id", "other"),
                claims().claim("scope", "read"), claims().jwtID(UUID.randomUUID().toString()),
                claims().expirationTime(Date.from(NOW.plusSeconds(299))))) {
            assertThat(verifier.find(signed("previous", previous, changed), "api")).isEmpty();
        }
        assertThat(verifier.find(signed("current", current, claims()), "api")).isEmpty();
    }
}
