package com.khesam.server.security.authorization;

import com.khesam.dpop.ProofVerifier;
import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.jwk.*;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import org.junit.jupiter.api.Test;

import java.time.*;
import java.util.*;

import static org.assertj.core.api.Assertions.*;

class ProofVerifierTest {
    private static final long NOW = 1800000000;
    private static final String URL = "https://issuer.example/oauth2/token";
    private final ProofVerifier verifier = new ProofVerifier(Clock.fixed(Instant.ofEpochSecond(NOW), ZoneOffset.UTC));
    private final ECKey key = new ECKeyGenerator(Curve.P_256).generate();
    private final String nonce = verifier.challenge();
    private final String id = UUID.randomUUID().toString();

    ProofVerifierTest() throws JOSEException {}

    private String signed(long offset, String extra) throws JOSEException {
        var header = new JWSHeader.Builder(JWSAlgorithm.ES256).type(new JOSEObjectType("dpop+jwt"))
                .jwk(key.toPublicJWK()).build();
        var body = """
                {"jti":"%s","htm":"POST","htu":"%s","nonce":"%s","iat":%d%s}
                """.formatted(id, URL, nonce, NOW + offset, extra);
        var proof = new JWSObject(header, new Payload(body));
        proof.sign(new ECDSASigner(key));
        return proof.serialize();
    }

    @Test void timeAndServerNonceAreIndependentOfTheDatabaseClaim() throws Exception {
        for (long offset : List.of(-60L, 0L, 5L)) {
            var proof = verifier.verify(List.of(signed(offset, "")), "POST", URL, null);
            assertThat(proof.issued()).isEqualTo(NOW + offset);
            assertThat(proof.jkt()).isEqualTo(key.computeThumbprint().toString());
        }
        for (long offset : List.of(-61L, 6L)) {
            assertThatIllegalArgumentException().isThrownBy(() ->
                    verifier.verify(List.of(signed(offset, "")), "POST", URL, null));
        }
        var restarted = new ProofVerifier(Clock.fixed(Instant.ofEpochSecond(NOW), ZoneOffset.UTC));
        assertThatThrownBy(() -> restarted.verify(List.of(signed(0, "")), "POST", URL, null))
                .isInstanceOf(ProofVerifier.NonceRequired.class);
    }

    @Test void rejectAmbiguityAndWrongTargetsEvenWithValidSignatures() throws Exception {
        var valid = signed(0,"");
        for (String invalid : List.of(signed(0,",\"iat\":" + NOW), signed(0,",\"ath\":\"x\""),
                signed(0,",\"nonce\":\"" + nonce + "\""), valid + "=", valid.substring(0,valid.length() - 3))) {
            assertThatIllegalArgumentException().isThrownBy(() -> verifier.verify(List.of(invalid), "POST", URL, null));
        }
        assertThatIllegalArgumentException().isThrownBy(() -> verifier.verify(List.of(valid,valid), "POST", URL, null));
        assertThatIllegalArgumentException().isThrownBy(() -> verifier.verify(List.of(valid), "GET", URL, null));
        assertThatIllegalArgumentException().isThrownBy(() -> verifier.verify(List.of(valid), "POST", URL + "/", null));
        assertThatIllegalArgumentException().isThrownBy(() -> verifier.verify(List.of(valid), "POST", URL, "token"));
    }
}
