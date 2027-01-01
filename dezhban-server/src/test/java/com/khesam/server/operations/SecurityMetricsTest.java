package com.khesam.server.operations;

import com.khesam.authentication.api.AuditSignals;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.*;
import java.util.UUID;
import static org.assertj.core.api.Assertions.*;

class SecurityMetricsTest {
    @Test void arbitraryInputsCannotCreateSeriesOrPublishSessions() throws Exception {
        var registry = new SimpleMeterRegistry();
        try {
            registry.config().meterFilter(SecurityMetrics.allowlist());
            var signals = new SecurityMetrics(registry);
            var filter = new SecurityRequestMetricsFilter(signals);
            int baseline = registry.getMeters().size();
            for (int i = 0; i < 1000; i++) {
                String canary = UUID.randomUUID().toString();
                registry.counter("dezhban.requests", "operation", "AUTHORIZE", "outcome", canary);
                registry.counter("dezhban.introspection", "decision", "active", "user", canary);
                registry.counter("http.server.requests", "uri", canary);
                filter.doFilter(new MockHttpServletRequest("GET", "/" + canary), new MockHttpServletResponse(),
                        new MockFilterChain());
            }
            assertThat(registry.getMeters()).hasSize(baseline);
            var response = new MockHttpServletResponse();
            response.setStatus(303);
            filter.doFilter(new MockHttpServletRequest("POST", "/login"), response, new MockFilterChain());
            assertThat(registry.get("dezhban.requests").tag("operation", "LOGIN").tag("outcome", "REJECTED").timer().count()).isOne();
            signals.decision(true);
            signals.decision(false);
            signals.failed(AuditSignals.Failure.MARKER_FAILED);
            assertThat(registry.getMeters()).hasSize(baseline + 2);
            assertThat(registry.get("dezhban.introspection").tag("decision", "active").counter().count()).isOne();
            assertThat(registry.get("dezhban.introspection").tag("decision", "inactive").counter().count()).isOne();
            signals.request(SecurityMetrics.Operation.INTROSPECT, 429, false, 1);
            assertThat(registry.get("dezhban.requests").tag("operation", "INTROSPECT")
                    .tag("outcome", "THROTTLED").timer().count()).isOne();
        } finally { registry.close(); }
    }

    @Test void recorderOutageCannotChangeTheResponse() throws Exception {
        var registry = new SimpleMeterRegistry();
        try {
            registry.config().onMeterAdded(meter -> { throw new IllegalStateException("registry offline"); });
            var signals = new SecurityMetrics(registry);
            signals.decision(false);
            signals.failed(AuditSignals.Failure.LOGIN_UNCONFIRMED);
            var response = new MockHttpServletResponse();
            new SecurityRequestMetricsFilter(signals).doFilter(new MockHttpServletRequest("POST", "/oauth2/token"),
                    response, (request, res) -> response.setStatus(429));
            assertThat(response.getStatus()).isEqualTo(429);
        } finally { registry.close(); }
    }
}
