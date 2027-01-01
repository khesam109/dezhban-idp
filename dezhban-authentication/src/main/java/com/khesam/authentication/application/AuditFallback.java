package com.khesam.authentication.application;

import com.khesam.authentication.api.AuditSignals;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.UUID;

import static com.khesam.authentication.api.AuditSignals.Failure.*;
import static java.nio.file.StandardOpenOption.CREATE_NEW;
import static java.nio.file.StandardOpenOption.SYNC;

/** Escalate an uncertain audit commit without trusting another write to the same database. */
@Component
class AuditFallback {
    private static final System.Logger LOG = System.getLogger(AuditFallback.class.getName());
    private final Path directory;
    private final Path restricted;
    private final ObjectProvider<AuditSignals> signals;

    AuditFallback(@Value("${dezhban.audit.emergency-directory:${user.home}/.dezhban-audit}") String directory,
                  @Value("${dezhban.audit.restricted-directory:}") String restricted,
                  ObjectProvider<AuditSignals> signals) {
        this.directory = Path.of(directory);
        this.restricted = restricted.isBlank() ? null : Path.of(restricted);
        this.signals = signals;
    }

    void unconfirmed(UUID attemptId, UUID flowId, Instant startedAt) {
        write(LOGIN_UNCONFIRMED, "LOGIN_AUDIT_UNCONFIRMED", attemptId + ".log", attemptId, flowId, startedAt);
    }

    void sessionUnconfirmed(UUID attemptId, UUID flowId, Instant time) {
        write(SESSION_UNCONFIRMED, "SESSION_AUDIT_UNCONFIRMED", attemptId + ".session.log", attemptId, flowId, time);
    }

    private void write(AuditSignals.Failure failure, String kind, String file, UUID attemptId, UUID flowId, Instant time) {
        // Only the two protected sinks receive reconciliation IDs. Each file is
        // immutable to this writer. Neither sink depends on Oracle or the registry.
        String event = kind + " attempt=" + attemptId + " flow=" + flowId + " time=" + time + "\n";
        boolean saved = persist(directory.resolve(file), event);
        boolean copied = restricted == null || persist(restricted.resolve(file), event);
        LOG.log(System.Logger.Level.ERROR, kind);
        if (!saved) LOG.log(System.Logger.Level.ERROR, "LOGIN_AUDIT_SPOOL_FAILED");
        if (!copied) LOG.log(System.Logger.Level.ERROR, "RESTRICTED_AUDIT_LOG_FAILED");
        signal(failure);
        if (!saved) signal(MARKER_FAILED);
        if (!copied) signal(RESTRICTED_LOG_FAILED);
    }

    private static boolean persist(Path file, String event) {
        try {
            Files.writeString(file, event, CREATE_NEW, SYNC);
            return true;
        } catch (IOException | SecurityException unavailable) {
            return false;
        }
    }

    private void signal(AuditSignals.Failure failure) {
        try {
            signals.ifAvailable(sink -> sink.failed(failure));
        } catch (RuntimeException ignored) {
            // Telemetry must not obscure the original authentication failure.
        }
    }
}
