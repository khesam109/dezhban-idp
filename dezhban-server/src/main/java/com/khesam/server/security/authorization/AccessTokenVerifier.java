package com.khesam.server.security.authorization;

import com.khesam.grants.api.GrantStore;
import com.khesam.grants.api.TokenLifecycle;
import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jwt.SignedJWT;

import java.security.interfaces.RSAPublicKey;
import java.text.ParseException;
import java.time.*;
import java.util.*;

/** Single-issuer, single-audience at+jwt profile shared by introspection and revocation. */
public final class AccessTokenVerifier {
    private final String issuer;
    private final Clock clock;
    private final Map<String, RSAPublicKey> keys;
    private final TokenLifecycle tokens;

    public AccessTokenVerifier(String issuer, Clock clock, Map<String, RSAPublicKey> keys, TokenLifecycle tokens) {
        this.issuer = issuer;
        this.clock = clock;
        this.keys = Map.copyOf(keys);
        this.tokens = tokens;
    }

    private record Verified(GrantStore.Access token, String subject, String client, String audience, String scope, String jkt) {
        boolean matches(TokenLifecycle.Issued stored) {
            return Objects.equals(jkt, stored.binding() == null ? null : stored.binding().jkt())
                    && token.equals(stored.token()) && stored.proof().subject().toString().equals(subject)
                    && stored.client().equals(client) && stored.audience().equals(audience)
                    && String.join(" ", new TreeSet<>(stored.scopes())).equals(scope);
        }
    }

    public Optional<TokenLifecycle.Issued> find(String compact, String requiredAudience) {
        var proof = verify(compact);
        if (proof == null || (requiredAudience != null && !requiredAudience.equals(proof.audience()))) {
            return Optional.empty();
        }
        // Keep storage failures outside the malformed-input boundary. An outage must propagate.
        return tokens.find(proof.token().jti()).filter(proof::matches);
    }

    private Verified verify(String compact) {
        if (compact == null || compact.length() > 12288) return null;
        try {
            // Reject noncanonical base64url, including alternate encodings of the signature.
            // Nimbus also supports lenient decoding for other JOSE consumers.
            var parts = compact.split("\\.", 4);
            if (parts.length != 3) return null;
            for (var part : parts) {
                if (part.isEmpty() || !Base64.getUrlEncoder().withoutPadding()
                        .encodeToString(Base64.getUrlDecoder().decode(part)).equals(part)) return null;
            }
            var jwt = SignedJWT.parse(compact);
            var header = jwt.getHeader();
            var kid = header.getKeyID();
            if (kid == null || !keys.containsKey(kid) || !JWSAlgorithm.RS256.equals(header.getAlgorithm())
                    || !new JOSEObjectType("at+jwt").equals(header.getType())
                    || !Set.of("alg", "typ", "kid").containsAll(header.getIncludedParams())
                    || !jwt.verify(new RSASSAVerifier(keys.get(kid)))) return null;
            var claims = jwt.getJWTClaimsSet();
            var now = clock.instant();
            if (!issuer.equals(claims.getIssuer()) || claims.getAudience().size() != 1
                    || claims.getJWTID() == null || claims.getExpirationTime() == null || claims.getIssueTime() == null
                    || (claims.getNotBeforeTime() != null && now.isBefore(claims.getNotBeforeTime().toInstant())))
                return null;
            var issued = claims.getIssueTime().toInstant();
            var expires = claims.getExpirationTime().toInstant();
            var jti = UUID.fromString(claims.getJWTID());
            if (!jti.toString().equals(claims.getJWTID()) || now.isBefore(issued) || !now.isBefore(expires)
                    || expires.isAfter(issued.plusSeconds(300))) return null;
            String jkt = null;
            if (claims.getClaims().containsKey("cnf")) {
                var cnf = claims.getJSONObjectClaim("cnf");
                if (cnf == null || cnf.size() != 1 || !(cnf.get("jkt") instanceof String key)) return null;
                jkt = key;
            }
            return new Verified(new GrantStore.Access(jti, kid, issued, expires), claims.getSubject(),
                    claims.getStringClaim("client_id"), claims.getAudience().getFirst(), claims.getStringClaim("scope"), jkt);
        } catch (ParseException | IllegalArgumentException | DateTimeException malformed) {
            return null;
        } catch (JOSEException unavailable) {
            throw new IllegalStateException("Signature verification unavailable");
        }
    }
}
