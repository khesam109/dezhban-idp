package com.khesam.authentication.application;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.UUID;

import static java.nio.file.StandardOpenOption.CREATE_NEW;
import static java.nio.file.StandardOpenOption.SYNC;

/** Escalate an uncertain audit commit without trusting another write to the same database. */
@Component
class AuditFallback {
    private static final System.Logger LOG = System.getLogger(AuditFallback.class.getName());
    private final Path directory;

    AuditFallback(@Value("${dezhban.audit.emergency-directory:${user.home}/.dezhban-audit}") String directory) {
        this.directory = Path.of(directory);
    }

    void unconfirmed(UUID attemptId, UUID flowId, Instant startedAt) {
        write("LOGIN_AUDIT_UNCONFIRMED", attemptId + ".log", attemptId, flowId, startedAt);
    }

    void sessionUnconfirmed(UUID attemptId, UUID flowId, Instant time) {
        write("SESSION_AUDIT_UNCONFIRMED", attemptId + ".session.log", attemptId, flowId, time);
    }

    private void write(String kind, String file, UUID attemptId, UUID flowId, Instant startedAt) {
        // The operator owns this directory and ships the markers to a restricted audit sink.
        // Never record usernames, verifier data, request parameters or the Oracle exception.
        String event = kind + " attempt=" + attemptId + " flow=" + flowId + " time=" + startedAt;
        LOG.log(System.Logger.Level.ERROR, event);
        try {
            Files.writeString(directory.resolve(file), event + "\n", CREATE_NEW, SYNC);
        } catch (IOException | SecurityException unavailable) {
            LOG.log(System.Logger.Level.ERROR, "LOGIN_AUDIT_SPOOL_FAILED attempt={0}", attemptId);
        }
    }
}
