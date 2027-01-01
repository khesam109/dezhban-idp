package com.khesam.authentication.application;

import com.khesam.authentication.api.AuditSignals;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.support.DefaultListableBeanFactory;
import org.springframework.boot.test.system.*;

import java.nio.file.*;
import java.time.Instant;
import java.util.*;

import static com.khesam.authentication.api.AuditSignals.Failure.*;
import static org.assertj.core.api.Assertions.*;

@ExtendWith(OutputCaptureExtension.class)
class AuditFallbackTest {
    @Test void preserveRestrictedEvidenceEvenIfMarkerAndTelemetryFail(@TempDir Path temp, CapturedOutput logs) throws Exception {
        var signals = new ArrayList<AuditSignals.Failure>();
        var beans = new DefaultListableBeanFactory();
        beans.registerSingleton("broken", (AuditSignals) failure -> {
            signals.add(failure);
            throw new IllegalStateException("telemetry-canary");
        });
        var restricted = Files.createDirectory(temp.resolve("protected"));
        var primary = temp.resolve("missing");
        var fallback = new AuditFallback(primary.toString(), restricted.toString(), beans.getBeanProvider(AuditSignals.class));
        var attempt = UUID.randomUUID();
        var flow = UUID.randomUUID();
        fallback.sessionUnconfirmed(attempt, flow, Instant.now());
        assertThat(Files.readString(restricted.resolve(attempt + ".session.log")))
                .contains(attempt.toString(), flow.toString());
        assertThat(signals).containsExactly(SESSION_UNCONFIRMED, MARKER_FAILED);
        // Same immutable name in the restricted directory and missing primary.
        fallback.sessionUnconfirmed(attempt, flow, Instant.now());
        assertThat(signals).endsWith(SESSION_UNCONFIRMED, MARKER_FAILED, RESTRICTED_LOG_FAILED);
        Files.createDirectory(primary);
        fallback.unconfirmed(attempt, flow, Instant.now());
        assertThat(Files.readString(primary.resolve(attempt + ".log"))).contains(flow.toString());
        assertThat(logs.getAll()).contains("SESSION_AUDIT_UNCONFIRMED", "LOGIN_AUDIT_SPOOL_FAILED",
                "RESTRICTED_AUDIT_LOG_FAILED").doesNotContain(attempt.toString(), flow.toString(), "telemetry-canary");
    }
}
