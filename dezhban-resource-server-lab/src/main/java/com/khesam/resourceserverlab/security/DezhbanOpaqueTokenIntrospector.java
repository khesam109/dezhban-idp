package com.khesam.resourceserverlab.security;

import com.khesam.resourceserverlab.config.BankingApiProperties;
import com.khesam.dpop.ProofVerifier.Proof;
import org.springframework.http.MediaType;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.core.DefaultOAuth2AuthenticatedPrincipal;
import org.springframework.security.oauth2.core.OAuth2AuthenticatedPrincipal;
import org.springframework.security.oauth2.server.resource.introspection.*;
import org.springframework.web.client.RestClient;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.net.URLEncoder;
import java.time.Clock;
import java.time.Instant;
import java.util.*;

import static java.nio.charset.StandardCharsets.UTF_8;

/** The resource server treats the complete access JWT as opaque. Only Dezhban verifies it. */
public final class DezhbanOpaqueTokenIntrospector implements OpaqueTokenIntrospector {
    private static final int MAX_RESPONSE = 16_384;
    private static final Set<String> SCOPES = Set.of("accounts.read", "transactions.read", "transfers.write");
    private static final JsonMapper JSON = JsonMapper.builder()
            .enable(DeserializationFeature.FAIL_ON_READING_DUP_TREE_KEY, DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
            .build();

    private final BankingApiProperties api;
    private final RestClient client;
    private final Clock clock;

    public DezhbanOpaqueTokenIntrospector(BankingApiProperties api, RestClient client, Clock clock) {
        this.api = api;
        this.client = client;
        this.clock = clock;
    }

    @Override public OAuth2AuthenticatedPrincipal introspect(String token) {
        return introspect(token, null);
    }

    OAuth2AuthenticatedPrincipal introspect(String token, Proof proof) {
        try {
            // Phase 13 rejects chunked forms. Pre-encode once to obtain the exact byte length.
            // Only locally verified claims enter this private back channel. No forwarding headers.
            var tuple = proof == null ? "" : "&dpop_jkt=" + proof.jkt() + "&dpop_jti_digest="
                    + proof.digest() + "&dpop_iat=" + proof.issued();
            byte[] form = ("token=" + URLEncoder.encode(token, UTF_8) + tuple).getBytes(UTF_8);
            if (token.length() > 12_288 || form.length > 16_384) throw new BadOpaqueTokenException("Invalid bearer");
            return client.post().uri(api.endpoint())
                    .headers(headers -> headers.setBasicAuth(api.id(), api.secret()))
                    .contentType(MediaType.APPLICATION_FORM_URLENCODED).contentLength(form.length)
                    .accept(MediaType.APPLICATION_JSON).body(form)
                    .exchange((request, response) -> {
                        // Even an upstream 401 describes the API's Basic credential, not the bearer.
                        require(response.getStatusCode().value() == 200);
                        var type = response.getHeaders().getContentType();
                        require(type != null && "application".equalsIgnoreCase(type.getType())
                                && "json".equalsIgnoreCase(type.getSubtype()));
                        require(response.getHeaders().getContentLength() <= MAX_RESPONSE);
                        byte[] body = response.getBody().readNBytes(MAX_RESPONSE + 1);
                        require(body.length <= MAX_RESPONSE);
                        return principal(JSON.readTree(body), proof);
                    });
        } catch (BadOpaqueTokenException inactive) {
            throw inactive;
        } catch (RuntimeException unavailable) {
            // Some transport and parser exceptions retain headers or response fragments.
            // Never forward their message or cause through the authentication failure pipeline.
            throw new OAuth2IntrospectionException("Unable to obtain current token status");
        }
    }

    private OAuth2AuthenticatedPrincipal principal(JsonNode response, Proof proof) {
        require(response.isObject() && response.path("active").isBoolean());
        if (!response.get("active").asBoolean()) {
            require(response.size() == 1);
            throw new BadOpaqueTokenException("Inactive token");
        }
        require(api.issuer().toString().equals(text(response, "iss")));
        var audience = response.path("aud");
        if (audience.isArray() && audience.size() == 1) audience = audience.get(0);
        require(audience.isString() && api.audience().equals(audience.asString()));
        if (proof == null) {
            require("Bearer".equalsIgnoreCase(text(response, "token_type")) && !response.has("cnf"));
        } else {
            var cnf = response.path("cnf");
            require("DPoP".equalsIgnoreCase(text(response, "token_type")) && cnf.size() == 1
                    && proof.jkt().equals(text(cnf, "jkt")));
        }
        String subject = uuid(response, "sub");
        String jti = uuid(response, "jti");
        String clientId = text(response, "client_id");
        require(clientId.matches("[A-Za-z0-9][A-Za-z0-9._-]{0,99}"));

        Instant issued = instant(response, "iat");
        Instant expires = instant(response, "exp");
        Instant now = clock.instant();
        require(!now.isBefore(issued) && issued.isBefore(expires) && !expires.isAfter(issued.plusSeconds(300)));
        // The token could expire in transit after a genuine active decision.
        if (!now.isBefore(expires)) throw new BadOpaqueTokenException("Expired token");

        var values = text(response, "scope").split(" ", -1);
        require(values.length <= 32);
        Set<String> scopes = new HashSet<>();
        List<GrantedAuthority> authorities = new ArrayList<>();
        for (String scope : values) {
            require(scope.matches("[A-Za-z0-9][A-Za-z0-9._:-]{0,127}") && scopes.add(scope));
            if (SCOPES.contains(scope)) authorities.add(new SimpleGrantedAuthority("SCOPE_" + scope));
        }
        // Spring's opaque provider expects Instant values for iat and exp. Never promote roles
        // or other unrecognized response fields to authorities.
        return new DefaultOAuth2AuthenticatedPrincipal(subject, Map.of(
                "sub", subject, "jti", jti, "client_id", clientId, "iss", api.issuer().toString(),
                "aud", List.of(api.audience()), "iat", issued, "exp", expires, "scope", Set.copyOf(scopes)), authorities);
    }

    private static String text(JsonNode response, String field) {
        var value = response.path(field);
        require(value.isString());
        return value.asString();
    }

    private static String uuid(JsonNode response, String field) {
        var value = text(response, field);
        require(UUID.fromString(value).toString().equals(value));
        return value;
    }

    private static Instant instant(JsonNode response, String field) {
        var value = response.path(field);
        require(value.isIntegralNumber() && value.canConvertToLong());
        return Instant.ofEpochSecond(value.longValue());
    }

    private static void require(boolean valid) {
        if (!valid) throw new OAuth2IntrospectionException("Unexpected introspection response");
    }
}
