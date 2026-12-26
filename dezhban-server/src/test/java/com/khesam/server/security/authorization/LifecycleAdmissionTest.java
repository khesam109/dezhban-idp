package com.khesam.server.security.authorization;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.*;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;

import java.net.URI;
import java.time.*;
import java.util.List;
import java.util.function.Consumer;

import static org.assertj.core.api.Assertions.*;

class LifecycleAdmissionTest {
    private static final String PATH = "/oauth2/introspect";
    private final LifecycleAdmissionFilter filter = new LifecycleAdmissionFilter(URI.create("https://issuer.example"),
            PATH, Clock.fixed(Instant.EPOCH, ZoneOffset.UTC), 8, 1);

    private int send(Consumer<MockHttpServletRequest> change) throws Exception {
        var request = new MockHttpServletRequest("POST", PATH);
        request.setScheme("https");
        request.setSecure(true);
        request.setServerName("issuer.example");
        request.setServerPort(443);
        request.setContentType("application/x-www-form-urlencoded");
        request.setContent(new byte[256]);
        request.addHeader("Authorization", "Basic YTpi");
        request.addParameter("token", "bearer");
        change.accept(request);
        var response = new MockHttpServletResponse();
        filter.doFilter(request, response, (req, res) -> response.setStatus(204));
        assertThat(response.getHeader("Cache-Control")).isEqualTo("no-store");
        assertThat(request.getSession(false)).isNull();
        return response.getStatus();
    }

    @Test void rejectAmbiguityAndBrowserState() throws Exception {
        assertThat(send(r -> { r.setScheme("http"); r.setSecure(false); })).isEqualTo(403);
        assertThat(send(r -> r.addHeader("Authorization", "Basic YTpi"))).isEqualTo(401);
        for (var change : List.<Consumer<MockHttpServletRequest>>of(
                r -> r.addHeader("Cookie", "JSESSIONID=sample"),
                r -> r.setContent(new byte[16385]),
                r -> r.addHeader("Transfer-Encoding", "chunked"),
                r -> r.addParameter("client_secret", "value"),
                r -> r.addParameter("token", "second"),
                r -> r.setQueryString("token=leaked"))) {
            assertThat(send(change)).isEqualTo(400);
        }
    }

    @Test void independentSourceAndCallerBudgets() throws Exception {
        for (int i = 0; i < 8; i++) assertThat(send(r -> {})).isEqualTo(204);
        assertThat(send(r -> {})).isEqualTo(429);
        assertThat(send(r -> r.setRemoteAddr("192.0.2.1"))).isEqualTo(204);
        filter.admitCaller("rs-first");
        assertThatThrownBy(() -> filter.admitCaller("rs-first")).isInstanceOf(OAuth2AuthenticationException.class);
        filter.admitCaller("rs-second");
    }
}
