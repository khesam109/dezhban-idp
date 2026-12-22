package com.khesam.server.integration;

import com.khesam.authentication.api.CertificateStatus;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.json.JsonMapper;

import java.io.IOException;
import java.net.URI;
import java.net.http.*;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;

import static java.net.http.HttpResponse.BodyHandlers.*;

/** Provisional contract. Authenticate the service over TLS and correlate every answer before use. */
public final class HardwareStatusClient implements CertificateStatus {
    private static final JsonMapper JSON = JsonMapper.builder().enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS).build();
    private final HttpClient http;
    private final URI endpoint;
    private final String token;

    public HardwareStatusClient(HttpClient http, URI endpoint, String token) {
        if (!"https".equals(endpoint.getScheme()) || endpoint.getHost() == null || endpoint.getUserInfo() != null
                || endpoint.getFragment() != null || endpoint.getQuery() != null
                || !token.matches("[A-Za-z0-9._~-]{32,2048}") || http.followRedirects() != HttpClient.Redirect.NEVER) {
            throw new IllegalArgumentException("Invalid hardware validator settings");
        }
        this.http = http;
        this.endpoint = endpoint;
        this.token = token;
    }

    @Override public Decision check(UUID requestId, String fingerprint, String profile) {
        var body = JSON.writeValueAsBytes(Map.of("requestId", requestId.toString(),
                "certificateSha256", fingerprint, "profile", profile));
        var request = HttpRequest.newBuilder(endpoint).timeout(Duration.ofSeconds(4))
                .header("Authorization", "Bearer " + token).header("Content-Type", "application/json")
                .header("Accept", "application/json").POST(HttpRequest.BodyPublishers.ofByteArray(body)).build();
        try {
            var response = http.send(request, limiting(ofByteArray(), 4096));
            var type = response.headers().firstValue("Content-Type").orElse("").split(";", 2)[0].strip();
            if (response.statusCode() != 200 || !"application/json".equalsIgnoreCase(type)) return null;
            var json = JSON.readTree(response.body());
            return new Decision(UUID.fromString(json.required("requestId").stringValue()),
                    json.required("certificateSha256").stringValue(), json.required("profile").stringValue(),
                    State.valueOf(json.required("status").stringValue()), Instant.parse(json.required("checkedAt").stringValue()),
                    Instant.parse(json.required("validUntil").stringValue()));
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            return null;
        } catch (IOException | RuntimeException invalid) {
            return null;
        }
    }
}
