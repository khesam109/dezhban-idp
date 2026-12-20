package com.khesam.authentication.application;

import com.khesam.authentication.api.*;
import com.khesam.authentication.data.entity.LoginAttemptEntity;
import com.khesam.authentication.data.repository.AuthenticatorRepository;
import com.khesam.authentication.data.repository.PasswordStore;
import com.khesam.authentication.domain.FailureWindow;
import com.khesam.authentication.domain.LoginReason;
import com.khesam.authentication.security.encoding.PasswordHashes;
import com.khesam.identity.api.*;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Optional;
import java.util.UUID;

import static com.khesam.authentication.api.AuthenticatorMethod.PASSWORD;
import static com.khesam.authentication.api.AuthenticatorStatus.*;
import static com.khesam.authentication.domain.LoginReason.*;
import static com.khesam.identity.api.AccountType.MOBILE_USER;

@Service
public class PasswordLogin {
    private static final System.Logger LOG = System.getLogger(PasswordLogin.class.getName());

    private final Accounts accounts;
    private final AuthenticatorRepository registrations;
    private final PasswordStore store;
    private final PasswordHashes hashes;
    private final TransactionTemplate transaction;
    private final Clock clock;
    private final AuditFallback fallback;

    public PasswordLogin(Accounts accounts, AuthenticatorRepository registrations, PasswordStore store,
                         PasswordHashes hashes, PlatformTransactionManager manager, Clock clock, AuditFallback fallback) {
        this.accounts = accounts;
        this.registrations = registrations;
        this.store = store;
        this.hashes = hashes;
        this.transaction = new TransactionTemplate(manager);
        this.clock = clock;
        this.fallback = fallback;
    }

    private record Attempt(UUID id, LoginContext context, Instant startedAt) {}

    private record Snapshot(AccountView owner, AuthenticatorView registration, LoginReason denial,
                            String verifier, long version) {
        @Override public String toString() { return "Password snapshot [redacted]"; }
    }

    private record Decision(LoginReason reason, PasswordPrincipal principal) {}

    // A caller's rollback cannot erase a failed attempt. Each template block commits
    // independently and CPU-intensive verification holds no database transaction.
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public Optional<PasswordPrincipal> authenticate(String username, String raw, LoginContext context) {
        var attempt = new Attempt(UUID.randomUUID(), context, now());
        Decision result;
        try {
            result = decide(attempt, username, raw);
        } catch (RuntimeException failure) {
            // Never log the original database diagnostic, request or encoder input.
            LOG.log(System.Logger.Level.ERROR, "Password decision failed for {0} ({1})",
                    attempt.id(), failure.getClass().getSimpleName());
            try {
                // Reuse the primary key. If the first commit was ambiguous, an existing
                // audit record wins. Never replay the counter change or grant a login.
                transaction.executeWithoutResult(tx -> record(attempt, null, SYSTEM_ERROR));
            } catch (RuntimeException unavailable) {
                fallback.unconfirmed(attempt.id(), context.correlationId(), attempt.startedAt());
            }
            throw new Unavailable();
        }
        // Throw only after the history insert and any counter changes have committed.
        if (result.reason() == SYSTEM_ERROR || result.reason() == CAPACITY) throw new Unavailable();
        return Optional.ofNullable(result.principal());
    }

    private Decision decide(Attempt attempt, String username, String raw) {
        Snapshot snapshot = null;
        try {
            AccountView owner;
            try {
                owner = accounts.findByUsername(username).orElse(null);
            } catch (IdentityException invalid) {
                if (invalid.reason() != IdentityException.Reason.INVALID_IDENTITY) throw invalid;
                owner = null;
            }
            if (owner == null) {
                hashes.dummyCheck(raw);
                return deny(attempt, null, UNKNOWN_USER);
            }
            final AccountView account = owner;
            snapshot = transaction.execute(tx -> snapshot(account, attempt.startedAt()));
            for (int pass = 0; pass < 2; pass++) {
                if (snapshot.denial() != null || !PasswordHashes.validInput(raw)) {
                    hashes.dummyCheck(raw);
                    return deny(attempt, snapshot, snapshot.denial() == null ? INVALID_INPUT : snapshot.denial());
                }
                boolean valid = hashes.matches(raw, snapshot.verifier());
                String upgrade = valid && hashes.upgradeRequired(snapshot.verifier()) ? hashes.encode(raw) : null;
                var checked = snapshot;
                var decision = transaction.execute(tx -> finish(attempt, checked, valid, upgrade));
                if (decision != null) return decision;

                // Only the verifier version changed. Recheck the SAME registration once
                // against the winning hash. A change of password always gets a new ID.
                if (pass == 1) break;
                snapshot = transaction.execute(tx -> snapshot(account, attempt.startedAt()));
                if (!checked.registration().equals(snapshot.registration())) break;
            }
            return deny(attempt, snapshot, STALE_PROOF);
        } catch (PasswordHashes.Busy busy) {
            return deny(attempt, snapshot, CAPACITY);
        }
    }

    private Snapshot snapshot(AccountView owner, Instant startedAt) {
        if (owner.type() != MOBILE_USER || !owner.acceptsEvidenceAt(startedAt)) {
            return new Snapshot(owner, null, INELIGIBLE, null, 0);
        }
        var row = registrations.findByUserIdAndMethodAndStatusNot(owner.id(), PASSWORD, REVOKED)
                .map(entity -> entity.view()).orElse(null);
        if (row == null) return new Snapshot(owner, null, NO_PASSWORD, null, 0);
        if (row.status() != ACTIVE) return new Snapshot(owner, row, INELIGIBLE, null, 0);
        var guard = store.guard(owner.id(), false);
        if (guard == null) return new Snapshot(owner, row, INVALID_CREDENTIAL, null, 0);
        if (guard.window().lockedAt(now())) return new Snapshot(owner, row, LOCKED, null, 0);
        var credential = store.credential(row.id(), false);
        if (credential == null || !hashes.supported(credential.verifier())) {
            return new Snapshot(owner, row, INVALID_CREDENTIAL, null, 0);
        }
        return new Snapshot(owner, row, null, credential.verifier(), credential.version());
    }

    private Decision finish(Attempt attempt, Snapshot checked, boolean valid, String upgrade) {
        // Serialize the decision across application instances. Always lock account,
        // guard, registration and verifier in that order. A lock can start mid-hash.
        var owner = accounts.lockForDecision(checked.owner().id());
        if (!owner.equals(checked.owner()) || !owner.acceptsEvidenceAt(attempt.startedAt())) {
            return record(attempt, checked, STALE_PROOF);
        }
        var guard = store.guard(owner.id(), true);
        if (guard == null) return record(attempt, checked, INVALID_CREDENTIAL);
        if (guard.window().lockedAt(now())) return record(attempt, checked, LOCKED);
        var registration = store.lockRegistration(checked.registration().id());
        if (registration == null || !registration.view().equals(checked.registration())) {
            return record(attempt, checked, STALE_PROOF);
        }
        var credential = store.credential(checked.registration().id(), true);
        if (credential == null) return record(attempt, checked, INVALID_CREDENTIAL);
        if (credential.version() != checked.version()) return null;
        if (!credential.verifier().equals(checked.verifier())) return record(attempt, checked, STALE_PROOF);
        if (!valid) {
            guard.apply(guard.window().failedAt(now()));
            return record(attempt, checked, WRONG_PASSWORD);
        }
        if (upgrade != null) credential.upgrade(upgrade);
        guard.apply(FailureWindow.CLEAR);
        return record(attempt, checked, upgrade == null ? VERIFIED : UPGRADED);
    }

    private Decision deny(Attempt attempt, Snapshot snapshot, LoginReason reason) {
        return transaction.execute(tx -> record(attempt, snapshot, reason));
    }

    private Decision record(Attempt attempt, Snapshot snapshot, LoginReason reason) {
        Long userId = snapshot == null ? null : snapshot.owner().id();
        Long registrationId = snapshot == null || snapshot.registration() == null ? null : snapshot.registration().id();
        Instant decidedAt = now();
        store.append(new LoginAttemptEntity(attempt.id(), attempt.context(), attempt.startedAt(), decidedAt,
                userId, registrationId, reason));
        var principal = reason == VERIFIED || reason == UPGRADED
                ? new PasswordPrincipal(snapshot.owner().subject(), userId, registrationId, attempt.startedAt(),
                        attempt.id(), attempt.context().correlationId())
                : null;
        return new Decision(reason, principal);
    }

    private Instant now() {
        return clock.instant().truncatedTo(ChronoUnit.MICROS);
    }

    public static final class Unavailable extends RuntimeException {}
}
