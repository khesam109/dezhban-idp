package com.khesam.server.integration;

import com.khesam.authentication.api.Mofatesh;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.net.http.HttpClient;
import java.util.List;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.*;

class MofateshClientTest {
    private static final String DOCUMENT = """
            {"nationalId":"0123456789","firstName":"Example","lastName":"Person","birthDate":"1990-01-01",
             "mobile":"+12025550120","identityVerifiedAt":"2026-03-16T08:01:00Z","mobileVerifiedAt":"2026-03-16T08:03:00Z",
             "correlationId":"abc","purpose":"MOBILE_REGISTRATION","status":"VERIFIED",
             "startedAt":"2026-03-16T08:00:00Z","expiresAt":"2026-03-16T08:30:00Z"}
            """;

    @Test void rejectsAmbiguousMalformedAndMissingEvidence() {
        assertThat(MofateshClient.parse(DOCUMENT.getBytes(UTF_8)).identity().nationalId()).isEqualTo("0123456789");
        for (String invalid : List.of(DOCUMENT + "{}", DOCUMENT.replace("\"0123456789\"", "123456789"),
                DOCUMENT.replace("\"VERIFIED\"", "\"PENDING\",\"status\":\"VERIFIED\""),
                DOCUMENT.replace("mobileVerifiedAt", "unknown"), DOCUMENT.replace("1990-01-01", "1990-02-31"))) {
            assertThatThrownBy(() -> MofateshClient.parse(invalid.getBytes(UTF_8)))
                    .isInstanceOf(Mofatesh.Rejected.class).hasNoCause();
        }
    }

    @Test void rejectInsecureDestinationsAndRedirectFollowing() {
        try (var client = HttpClient.newHttpClient();
             var redirects = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NORMAL).build()) {
            for (String uri : List.of("http://example.test", "https://user@example.test", "https://example.test/?a=b")) {
                assertThatThrownBy(() -> new MofateshClient(client, URI.create(uri), "test"))
                        .isInstanceOf(IllegalArgumentException.class);
            }
            assertThatThrownBy(() -> new MofateshClient(redirects, URI.create("https://example.test"), "test"))
                    .isInstanceOf(IllegalArgumentException.class);
        }
    }
}
