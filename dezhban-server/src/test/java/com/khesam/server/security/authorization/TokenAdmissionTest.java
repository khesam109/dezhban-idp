package com.khesam.server.security.authorization;

import com.khesam.server.security.browser.BrowserPolicy;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.*;

import java.net.URI;
import java.time.*;
import java.util.List;
import java.util.function.Consumer;

import static org.assertj.core.api.Assertions.assertThat;

class TokenAdmissionTest {
    private final TokenAdmissionFilter admission = new TokenAdmissionFilter(URI.create("https://issuer.example"),
            Clock.systemUTC(), new BrowserPolicy(10, Duration.ofMinutes(5), 5, Duration.ofMinutes(10),
            Duration.ofHours(1), 10, 10, 10));

    private MockHttpServletRequest request() {
        var request = new MockHttpServletRequest("POST", "/oauth2/token");
        request.setScheme("https");
        request.setSecure(true);
        request.setServerName("issuer.example");
        request.setServerPort(443);
        request.setContentType("application/x-www-form-urlencoded");
        request.setContent(new byte[250]);
        request.addParameter("grant_type", "authorization_code");
        request.addParameter("client_id", "mobile");
        request.addParameter("code", "a".repeat(128));
        request.addParameter("redirect_uri", "https://mobile.example/callback");
        request.addParameter("code_verifier", "z".repeat(43));
        return request;
    }

    private int send(MockHttpServletRequest request) throws Exception {
        var response = new MockHttpServletResponse();
        admission.doFilter(request, response, (req, res) -> response.setStatus(204));
        assertThat(response.getHeader("Cache-Control")).isEqualTo("no-store");
        assertThat(request.getSession(false)).isNull();
        return response.getStatus();
    }

    @Test void onlyOneClientMethodAndNoQueryOrExcessFields() throws Exception {
        assertThat(send(request())).isEqualTo(204);
        var basic = request();
        basic.removeParameter("client_id");
        basic.addHeader("Authorization", "Basic YTpi");
        assertThat(send(basic)).isEqualTo(204);
        basic.addHeader("Authorization", "Basic YTpi");
        assertThat(send(basic)).isEqualTo(400);
        for (var mutate : List.<Consumer<MockHttpServletRequest>>of(
                r -> r.addHeader("Authorization", "Basic YTpi"),
                r -> r.addParameter("client_secret", "secret"),
                r -> r.setQueryString("code=leak"),
                r -> r.setContent(new byte[8193]),
                r -> r.setParameter("grant_type", "refresh_token"),
                r -> r.addParameter("code_verifier", "a".repeat(43)),
                r -> r.setParameter("code_verifier", "a".repeat(129)))) {
            var changed = request();
            mutate.accept(changed);
            assertThat(send(changed)).isEqualTo(400);
        }
        assertThat(send(request())).isEqualTo(429);
    }

    @Test void nativeGrantStaysClosedByDefault() throws Exception {
        var request = request();
        request.removeAllParameters();
        request.addParameter("grant_type", com.khesam.clients.api.ClientPolicy.NATIVE_GRANT);
        request.addParameter("client_id", "mobile");
        request.addParameter("flow_id", java.util.UUID.randomUUID().toString());
        request.addParameter("challenge_id", java.util.UUID.randomUUID().toString());
        request.addParameter("scope", "read");
        request.addParameter("device_handle", "A".repeat(43));
        request.addParameter("installation_signature", "ignored");
        request.addParameter("credential_signature", "ignored");
        assertThat(send(request)).isEqualTo(400);
    }

    @Test void forwardedHeadersCannotSelectAnIssuer() throws Exception {
        var other = request();
        other.setServerName("untrusted.example");
        other.addHeader("X-Forwarded-Host", "issuer.example");
        assertThat(send(other)).isEqualTo(403);
        var insecure = request();
        insecure.setSecure(false);
        insecure.setScheme("http");
        insecure.addHeader("X-Forwarded-Proto", "https");
        assertThat(send(insecure)).isEqualTo(403);
    }
}
