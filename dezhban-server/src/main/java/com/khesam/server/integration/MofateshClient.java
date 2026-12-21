package com.khesam.server.integration;

import com.khesam.authentication.api.Mofatesh;
import com.khesam.identity.api.PersonalDetails;
import com.khesam.identity.api.VerifiedMobileIdentity;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.io.IOException;
import java.net.URI;
import java.net.http.*;
import java.time.*;
import java.util.Map;

import static java.net.http.HttpResponse.BodyHandlers.*;

/** Provisional wire contract. The configured endpoint is fixed and receives no browser-supplied URL. */
public final class MofateshClient implements Mofatesh {
    private static final JsonMapper JSON = JsonMapper.builder()
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS).build();
    private final HttpClient http;
    private final URI endpoint;
    private final String token;

    public MofateshClient(HttpClient http, URI endpoint, String token) {
        if (!"https".equals(endpoint.getScheme()) || endpoint.getHost() == null || endpoint.getUserInfo() != null
                || endpoint.getFragment() != null || endpoint.getQuery() != null
                || http.followRedirects() != HttpClient.Redirect.NEVER) {
            throw new IllegalArgumentException("Expected a fixed HTTPS Mofatesh endpoint without redirects");
        }
        this.http = http;
        this.endpoint = endpoint;
        this.token = token;
    }

    @Override public Evidence retrieve(String correlationId) {
        var request = HttpRequest.newBuilder(endpoint).timeout(Duration.ofSeconds(5))
                .header("Authorization", "Bearer " + token)
                .header("Content-Type", "application/json").header("Accept", "application/json")
                .POST(HttpRequest.BodyPublishers.ofByteArray(JSON.writeValueAsBytes(Map.of("correlationId", correlationId))))
                .build();
        try {
            var response = http.send(request, limiting(ofByteArray(), 16_384));
            if (response.statusCode() == 404 || response.statusCode() == 410) throw new Rejected();
            String type = response.headers().firstValue("Content-Type").orElse("").split(";", 2)[0].strip();
            if (response.statusCode() != 200 || !"application/json".equalsIgnoreCase(type)) throw new Unavailable();
            return parse(response.body());
        } catch (IOException unavailable) {
            throw new Unavailable();
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new Unavailable();
        }
    }

    static Evidence parse(byte[] body) {
        try {
            var data = JSON.readTree(body);
            var identity = new VerifiedMobileIdentity(text(data, "nationalId"),
                    new PersonalDetails(text(data, "firstName"), text(data, "lastName"),
                            LocalDate.parse(text(data, "birthDate"))),
                    text(data, "mobile"), Instant.parse(text(data, "identityVerifiedAt")),
                    Instant.parse(text(data, "mobileVerifiedAt")));
            return new Evidence(text(data, "correlationId"), text(data, "purpose"), text(data, "status"),
                    Instant.parse(text(data, "startedAt")), Instant.parse(text(data, "expiresAt")), identity);
        } catch (RuntimeException invalid) {
            // Parser exceptions may contain a slice of the identity document.
            throw new Rejected();
        }
    }

    private static String text(JsonNode data, String field) {
        var value = data.path(field);
        if (!value.isString()) throw new Rejected();
        return value.asString();
    }
}
