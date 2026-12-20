package com.khesam.authentication.application;

import com.khesam.authentication.api.PasswordPrincipal;
import com.khesam.authentication.api.SessionResults;
import com.khesam.authentication.data.entity.LoginSessionResultEntity;
import com.khesam.authentication.data.repository.SessionResultStore;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Clock;
import java.time.temporal.ChronoUnit;

@Service
class SessionResultService implements SessionResults {
    private final SessionResultStore store;
    private final Clock clock;
    private final AuditFallback fallback;
    private final TransactionTemplate transaction;

    SessionResultService(SessionResultStore store, Clock clock, AuditFallback fallback,
                         PlatformTransactionManager manager) {
        this.store = store;
        this.clock = clock;
        this.fallback = fallback;
        this.transaction = new TransactionTemplate(manager);
        transaction.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
    }

    @Override
    public void record(PasswordPrincipal proof, Reason reason) {
        var now = clock.instant().truncatedTo(ChronoUnit.MICROS);
        try {
            // Catch failures from commit too. A timeout may mean the row already exists.
            transaction.executeWithoutResult(tx -> store.append(
                    new LoginSessionResultEntity(proof.attemptId(), now, reason)));
        } catch (RuntimeException uncertain) {
            fallback.sessionUnconfirmed(proof.attemptId(), proof.correlationId(), now);
            throw new IllegalStateException("Session audit unconfirmed");
        }
    }
}
