package com.khesam.authentication.application;

import com.khesam.authentication.api.Enrollments;
import com.khesam.authentication.api.Mofatesh;
import com.khesam.authentication.data.entity.EnrollmentEventEntity.Reason;
import com.khesam.authentication.data.entity.MobileEnrollmentEntity;
import com.khesam.authentication.data.repository.EnrollmentStore;
import com.khesam.authentication.domain.EnrollmentPolicy;
import com.khesam.authentication.security.encoding.PasswordHashes;
import com.khesam.identity.api.Accounts;
import com.khesam.identity.api.IdentityException;
import org.springframework.context.annotation.Profile;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.UUID;

import static com.khesam.authentication.api.Mofatesh.*;
import static com.khesam.authentication.data.entity.EnrollmentEventEntity.Reason.*;
import static com.khesam.authentication.domain.EnrollmentPolicy.*;

@Service
@Profile("enrollment & !migrate")
@Transactional(propagation = Propagation.NOT_SUPPORTED)
class EnrollmentService implements Enrollments {
    private final Accounts accounts;
    private final PasswordService passwords;
    private final PasswordHashes hashes;
    private final EnrollmentStore store;
    private final EnrollmentPolicy policy;
    private final Mofatesh authority;
    private final Clock clock;
    private final TransactionTemplate tx;

    EnrollmentService(Accounts accounts, PasswordService passwords, PasswordHashes hashes, EnrollmentStore store,
                      EnrollmentPolicy policy, Mofatesh authority, Clock clock, PlatformTransactionManager manager) {
        this.accounts = accounts;
        this.passwords = passwords;
        this.hashes = hashes;
        this.store = store;
        this.policy = policy;
        this.authority = authority;
        this.clock = clock;
        this.tx = new TransactionTemplate(manager);
        tx.setTimeout(10);
    }

    private Instant now() { return clock.instant().truncatedTo(ChronoUnit.MICROS); }

    private Evidence verified(String correlation) {
        checkLocator(correlation);
        return validate(correlation, authority.retrieve(correlation), now());
    }

    @Override public Handoff issue(String correlation) {
        var proof = verified(correlation);
        var id = UUID.randomUUID();
        var ticket = policy.secret();
        var code = policy.code();
        var key = policy.keyId();
        var now = now();
        var expiry = deadline(proof);
        if (!now.isBefore(expiry)) throw new Rejected();
        var limit = now.plusSeconds(300);
        var until = limit.isBefore(expiry) ? limit : expiry;
        var row = new MobileEnrollmentEntity(id, now, correlation, proof.startedAt().truncatedTo(ChronoUnit.MICROS),
                expiry, until, digest(ticket), policy.codeTag(key, id.toString(), code), policy.evidenceTag(key, proof), key);
        try {
            tx.executeWithoutResult(status -> {
                store.insert(row);
                store.event(row, VERIFIED, now);
                store.flush();
                if (!now().isBefore(until)) throw new Rejected();
            });
        } catch (DataIntegrityViolationException conflict) {
            // Only a duplicate attempt is a normal refusal. Never retrieve or reissue the ticket.
            if (store.alreadyIssued(correlation)) throw new Rejected();
            throw new Unavailable();
        }
        return new Handoff(ticket, code, until);
    }

    @Override public Binding claim(String ticket, String code) {
        if (ticket == null || !ticket.matches("[A-Za-z0-9_-]{43}") || code == null || !code.matches("[0-9]{8}")) {
            throw new Rejected();
        }
        var digest = digest(ticket);
        Binding claim = tx.execute(status -> {
            var row = store.lockTicket(digest);
            var time = now();
            if (row == null || !row.matchesTicket(digest) || expired(row, time)) return null;
            if (!row.matchesCode(policy.codeTag(row.keyId(), row.id(), code))) {
                boolean cancelled = row.wrongCode(time);
                store.event(row, WRONG_CODE, time);
                if (cancelled) store.event(row, BUDGET_EXHAUSTED, time);
                return null;
            }
            String nonce = policy.secret();
            row.claim(digest(nonce), time);
            store.event(row, CODE_CONFIRMED, time);
            return new Binding(UUID.fromString(row.id()), nonce, row.expires());
        });
        // Throw only after the wrong-code counter, cancellation or expiry event commits.
        if (claim == null) throw new Rejected();
        return claim;
    }

    @Override public Result complete(Binding binding, String password) {
        var id = binding.id().toString();
        var digest = digest(binding.nonce());
        var row = tx.execute(status -> store.find(id));
        if (row == null || !row.boundTo(digest)) return Result.REJECTED;
        if (!now().isBefore(row.expires())) return close(id, digest, DEADLINE);
        if (!policy.strong(password)) return Result.WEAK_PASSWORD;

        // Work outside every transaction. Only a fresh, matching decision may authorize the write.
        Evidence proof;
        try {
            proof = verified(row.correlation());
        } catch (Rejected refused) {
            return close(id, digest, EVIDENCE_REJECTED);
        }
        var evidence = policy.evidenceTag(row.keyId(), proof);
        if (!row.matchesEvidence(evidence)) return close(id, digest, EVIDENCE_REJECTED);
        String verifier = hashes.encode(password);
        try {
            return tx.execute(status -> {
                var current = store.lock(id);
                if (current == null || !current.boundTo(digest) || expired(current, now())
                        || !current.matchesEvidence(evidence)) return Result.REJECTED;
                var account = accounts.provisionMobile(proof.identity());
                passwords.bind(account.id(), verifier, now());
                accounts.activate(account.id(), account.version());
                var time = now();
                if (!time.isBefore(current.expires())) throw new LateDecision();
                current.complete(account.id(), time);
                store.event(current, ACCOUNT_CREATED, time);
                store.flush();
                // Roll back every insert on a late decision. Allow two seconds for commit latency.
                if (!now().plusSeconds(2).isBefore(current.expires())) throw new LateDecision();
                return Result.COMPLETED;
            });
        } catch (LateDecision late) {
            return close(id, digest, DEADLINE);
        } catch (IdentityException conflict) {
            if (conflict.reason() != IdentityException.Reason.DUPLICATE_IDENTITY
                    && conflict.reason() != IdentityException.Reason.DUPLICATE_CONTACT) throw conflict;
            return close(id, digest, IDENTITY_CONFLICT);
        } catch (RuntimeException uncertain) {
            // Never replay writes after a lost commit response. A fresh read can confirm the
            // outcome for operators, but no failure path creates a browser login.
            var outcome = tx.execute(status -> store.find(id));
            if (outcome != null && outcome.completed()) return Result.COMPLETED;
            throw new Unavailable();
        }
    }

    private static final class LateDecision extends RuntimeException {}

    private Result close(String id, byte[] binding, Reason reason) {
        tx.executeWithoutResult(status -> {
            var row = store.lock(id);
            if (row == null || !row.boundTo(binding)) return;
            var time = now();
            if (reason == DEADLINE || !time.isBefore(row.expires())) {
                row.expireClaim(time);
                store.event(row, DEADLINE, time);
            } else {
                row.cancel(time);
                store.event(row, reason, time);
            }
        });
        return Result.REJECTED;
    }

    private boolean expired(MobileEnrollmentEntity row, Instant time) {
        if (!row.expire(time)) return false;
        store.event(row, DEADLINE, time);
        return true;
    }

    @Override public void expireBatch() {
        // Cleanup is bounded and best effort. Authorization always checks its own deadline.
        for (String id : store.due(now())) {
            tx.executeWithoutResult(status -> {
                var row = store.lock(id);
                if (row != null) expired(row, now());
            });
        }
    }
}
