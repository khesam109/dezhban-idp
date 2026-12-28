package com.khesam.authentication.application;

import com.khesam.authentication.api.*;
import com.khesam.authentication.data.entity.*;
import com.khesam.authentication.data.repository.HardwareStore;
import com.khesam.authentication.domain.HardwareDenial;
import com.khesam.authentication.domain.LoginReason;
import com.khesam.authentication.security.hardware.*;
import com.khesam.identity.api.AccountType;
import com.khesam.identity.api.Accounts;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Optional;
import java.util.UUID;

import static com.khesam.authentication.domain.LoginReason.*;

@Service
@Profile("hardware & !migrate & !hardware-provision")
class HardwareLogin implements HardwareTokens {
    private final Accounts accounts;
    private final Authenticators registry;
    private final HardwareStore store;
    private final HardwarePolicy policy;
    private final HardwareTrust trust;
    private final Clock clock;
    private final TransactionTemplate tx;
    private final AuditFallback fallback;

    HardwareLogin(Accounts accounts, Authenticators registry, HardwareStore store, HardwarePolicy policy,
                  HardwareTrust trust, Clock clock, PlatformTransactionManager manager, AuditFallback fallback) {
        this.accounts = accounts;
        this.registry = registry;
        this.store = store;
        this.policy = policy;
        this.trust = trust;
        this.clock = clock;
        this.fallback = fallback;
        tx = new TransactionTemplate(manager);
        tx.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
    }

    private Instant now() { return clock.instant().truncatedTo(ChronoUnit.MICROS); }

    @Override public Challenge issue(UUID flow, byte[] binding) {
        var row = new HardwareChallenge(flow, binding, policy.format(), policy.revision(), now());
        tx.executeWithoutResult(status -> store.issue(row));
        return policy.login(row);
    }

    private HardwareChallenge claim(String id, UUID flow, byte[] binding) {
        if (id == null || id.length() != 36) throw new HardwareDenial(INVALID_CHALLENGE);
        return tx.execute(status -> {
            var row = store.lock(id);
            if (row == null) throw new HardwareDenial(INVALID_CHALLENGE);
            row.consume(flow, binding, policy.format(), policy.revision(), now());
            return row;
        });
    }

    private record Bound(HardwareCredential key, AuthenticatorView registration) {}

    private Bound bound(HardwareCredential key) {
        if (key == null) throw new HardwareDenial(UNKNOWN_CREDENTIAL);
        var registration = store.registration(key.id());
        if (registration.status() != AuthenticatorStatus.ACTIVE || registration.userType() != AccountType.SOKAN_USER
                || registration.method() != AuthenticatorMethod.HARDWARE_TOKEN) throw new HardwareDenial(INELIGIBLE);
        return new Bound(key, registration);
    }

    private HardwareTrust.Leaf inspect(Bound bound) {
        if (!now().isBefore(bound.key().notAfter())) {
            retire(bound.registration());
            throw new HardwareDenial(CERTIFICATE_INVALID);
        }
        return trust.registered(bound.key());
    }

    private Instant status(Bound bound, HardwareTrust.Leaf leaf) {
        try {
            return trust.requireStatus(leaf);
        } catch (HardwareDenial denied) {
            // A trustworthy revocation is terminal. A timeout only denies this use.
            if (denied.reason() == CERTIFICATE_REVOKED) retire(bound.registration());
            throw denied;
        }
    }

    private void retire(AuthenticatorView registration) {
        tx.executeWithoutResult(status -> {
            var user = accounts.lockForDecision(registration.userId());
            var current = store.registration(registration.id());
            if (current.status() != AuthenticatorStatus.REVOKED) {
                registry.revoke(user.id(), user.version(), current.id(), current.version());
            }
        });
    }

    @Override public boolean current(HardwarePrincipal proof) {
        try {
            return trustedUntil(proof).isPresent();
        } catch (StatusUnavailable unavailable) {
            return false;
        }
    }

    @Override public boolean currentForIntrospection(HardwarePrincipal proof) {
        return trustedUntil(proof).isPresent();
    }

    private static final class StatusUnavailable extends IllegalStateException {}

    @Override public Optional<Instant> trustedUntil(HardwarePrincipal proof) {
        try {
            var bound = tx.execute(status -> bound(store.key(proof.authenticatorId())));
            if (bound.registration().userId() != proof.userId()) return Optional.empty();
            var leaf = inspect(bound);
            var deadline = status(bound, leaf);
            var limit = deadline.isBefore(leaf.expires()) ? deadline : leaf.expires();
            return Optional.of(limit).filter(now()::isBefore);
        } catch (HardwareDenial rejected) {
            if (rejected.reason() == STATUS_UNAVAILABLE) throw new StatusUnavailable();
            return Optional.empty();
        }
    }

    @Override public HardwarePrincipal verify(LoginContext context, byte[] binding, Submission response) {
        var start = now();
        var attempt = UUID.randomUUID();
        AuthenticatorView proven = null;
        HardwareChallenge row;
        HardwareTrust.Leaf leaf;
        Instant deadline;
        try {
            // Consume in a separate commit. No DB lock spans signature validation or the external service.
            row = claim(response.id(), context.correlationId(), binding);
            if (!row.format().name().equals(response.format())) throw new HardwareDenial(FORMAT_MISMATCH);
            byte[] fingerprint = HardwareSignatures.decode(response.certificateSha256(), 32);
            if (fingerprint.length != 32) throw new HardwareDenial(UNKNOWN_CREDENTIAL);
            var bound = tx.execute(status -> bound(store.lookup(fingerprint)));
            if (bound.key().created().isAfter(row.created())) throw new HardwareDenial(STALE_PROOF);
            leaf = inspect(bound);
            HardwareSignatures.verify(policy.login(row), response, leaf.certificate());
            proven = bound.registration();
            deadline = status(bound, leaf);
        } catch (HardwareDenial rejected) {
            failure(attempt, context, start, proven, rejected.reason());
            throw rejected;
        } catch (RuntimeException unavailable) {
            failure(attempt, context, start, proven, SYSTEM_ERROR);
            throw unavailable;
        }

        var registration = proven;
        try {
            return tx.execute(status -> {
                var account = accounts.lockForDecision(registration.userId());
                var active = store.registration(registration.id());
                var time = now();
                if (account.type() != AccountType.SOKAN_USER || !account.acceptsEvidenceAt(row.created())
                        || !active.equals(registration) || !time.isBefore(row.expires())
                        || !time.isBefore(deadline) || !time.isBefore(leaf.expires())) {
                    throw new HardwareDenial(STALE_PROOF);
                }
                store.append(LoginAttemptEntity.hardware(attempt, context, start, time, account.id(), active.id(), VERIFIED));
                return new HardwarePrincipal(account.subject(), account.id(), active.id(), time,
                        attempt, context.correlationId());
            });
        } catch (HardwareDenial rejected) {
            failure(attempt, context, start, registration, rejected.reason());
            throw rejected;
        } catch (RuntimeException uncertain) {
            // Never retry a success insert after an ambiguous commit.
            fallback.unconfirmed(attempt, context.correlationId(), start);
            throw uncertain;
        }
    }

    private void failure(UUID attempt, LoginContext context, Instant start, AuthenticatorView proof, LoginReason reason) {
        try {
            tx.executeWithoutResult(status -> store.append(LoginAttemptEntity.hardware(attempt, context, start, now(),
                    proof == null ? null : proof.userId(), proof == null ? null : proof.id(), reason)));
        } catch (RuntimeException uncertain) {
            fallback.unconfirmed(attempt, context.correlationId(), start);
            throw uncertain;
        }
    }
}
