package com.khesam.authentication.application;

import com.khesam.authentication.api.*;
import com.khesam.authentication.data.entity.*;
import com.khesam.authentication.data.repository.WebAuthnStore;
import com.khesam.authentication.domain.LoginReason;
import com.khesam.authentication.security.webauthn.AttestationPolicy;
import com.khesam.authentication.security.webauthn.DeviceVerifier;
import com.khesam.identity.api.AccountType;
import com.khesam.identity.api.AccountView;
import com.khesam.identity.api.Accounts;
import org.springframework.context.annotation.Profile;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;
import java.util.function.BooleanSupplier;
import java.util.function.Supplier;

import static com.khesam.authentication.api.AuthenticatorMethod.*;
import static com.khesam.authentication.api.AuthenticatorStatus.*;
import static com.khesam.authentication.security.webauthn.DeviceVerifier.decode;

@Service
@Profile("webauthn & !migrate")
class WebAuthnService implements WebAuthn {
    private final Accounts accounts;
    private final AuthenticatorService registry;
    private final WebAuthnStore store;
    private final AttestationPolicy policy;
    private final DeviceVerifier verifier;
    private final Clock clock;
    private final TransactionTemplate tx;
    private final AuditFallback fallback;

    WebAuthnService(Accounts accounts, AuthenticatorService registry, WebAuthnStore store, AttestationPolicy policy,
                    DeviceVerifier verifier, Clock clock, PlatformTransactionManager manager, AuditFallback fallback) {
        this.accounts = accounts;
        this.registry = registry;
        this.store = store;
        this.policy = policy;
        this.verifier = verifier;
        this.clock = clock;
        this.fallback = fallback;
        tx = new TransactionTemplate(manager);
        // A bad signature or uniqueness conflict must never roll back the consumed challenge.
        tx.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
    }

    private Instant now() { return clock.instant().truncatedTo(ChronoUnit.MICROS); }

    private void event(MobilePrincipal owner, Long id, String reason) {
        store.append(new WebAuthnEvent(owner, id, policy.version(), reason, now()));
    }

    private AccountView owner(MobilePrincipal proof, boolean enrolling) {
        var account = accounts.lockForDecision(proof.userId());
        var at = proof.authenticatedAt();
        if (account.type() != AccountType.MOBILE_USER || !account.subject().equals(proof.subject())
                || !account.acceptsEvidenceAt(at) || at.isAfter(now())
                || (enrolling && (proof.method() != PASSWORD || !now().isBefore(at.plusSeconds(300))))) {
            throw new Denied();
        }
        var registration = store.registration(proof.authenticatorId());
        if (registration.status() != ACTIVE || registration.userId() != account.id()
                || registration.method() != proof.method()) throw new Denied();
        return account;
    }

    private WebAuthnCeremony issue(String purpose, MobilePrincipal proof, UUID flow, byte[] binding) {
        policy.current();
        var row = new WebAuthnCeremony(purpose, proof, flow, binding, policy.version(), now());
        store.issue(row);
        return row;
    }

    private WebAuthnCeremony claim(String id, String purpose, MobilePrincipal proof, UUID flow, byte[] binding) {
        if (id == null || id.length() != 36) throw new Denied();
        return tx.execute(status -> {
            var row = store.lock(id);
            if (row == null) throw new Denied();
            row.consume(purpose, proof, flow, binding, policy.version(), now());
            return row;
        });
    }

    private Options options(WebAuthnCeremony ceremony, byte[] user, byte[] allow) {
        return new Options(ceremony.id(), ceremony.challenge(), policy.rpId(), user, allow);
    }

    private <T> T registration(MobilePrincipal proof, Supplier<T> action) {
        try {
            return action.get();
        } catch (Denied | DataIntegrityViolationException rejected) {
            tx.executeWithoutResult(status -> event(proof, null, "DENIED"));
            throw new Denied();
        }
    }

    @Override public Options beginRegistration(MobilePrincipal proof, byte[] binding) {
        return registration(proof, () -> tx.execute(status -> {
            owner(proof, true);
            var row = issue("REGISTER", proof, proof.correlationId(), binding);
            event(proof, null, "ISSUED");
            return options(row, WebAuthn.handle(proof.subject()), null);
        }));
    }

    @Override public Candidate verifyRegistration(MobilePrincipal proof, byte[] binding, Creation response) {
        return registration(proof, () -> {
            var row = claim(response.id(), "REGISTER", proof, proof.correlationId(), binding);
            var attestation = decode(response.attestation(), 16384);
            var client = decode(response.clientData(), 2048);
            var key = verifier.create(row.challenge(), response, attestation, client);
            return tx.execute(status -> {
                owner(proof, true);
                if (!now().isBefore(row.expires())) throw new Denied();
                var confirmation = issue("CONFIRM", proof, proof.correlationId(), binding);
                return new Candidate(options(confirmation, null, key.id()), attestation, client, confirmation.expires());
            });
        });
    }

    @Override public void confirm(MobilePrincipal proof, byte[] binding, Candidate candidate, Assertion assertion,
                          BooleanSupplier sessionActive) {
        registration(proof, () -> {
            if (candidate == null || !candidate.confirmation().id().equals(assertion.id())) throw new Denied();
            var row = claim(assertion.id(), "CONFIRM", proof, proof.correlationId(), binding);
            var key = verifier.restore(candidate.attestation());
            var count = verifier.verify(row.challenge(), assertion, key, key.count(), WebAuthn.handle(proof.subject()), false);
            return tx.execute(status -> {
                owner(proof, true);
                policy.current();
                // Logout can invalidate the session while this request waits on the account lock.
                if (!sessionActive.getAsBoolean() || !now().isBefore(row.expires())) throw new Denied();
                return registry.register(proof.userId(), WEBAUTHN, registration -> {
                    var id = registration.id();
                    store.activate(new WebAuthnCredential(id, now(), key.id(), key.fingerprint(), key.cose(),
                                    key.model(), policy.profile(), policy.version(), count),
                            new WebAuthnEvidence(id, candidate.attestation(), candidate.clientData(),
                                    policy.rootDigest(), policy.metadata()));
                    event(proof, id, "CONFIRMED");
                    return true;
                });
            });
        });
    }

    @Override public List<Device> devices(MobilePrincipal proof) {
        return tx.execute(status -> registry.list(proof.userId()).stream().filter(r -> r.method() == WEBAUTHN)
                .map(r -> {
                    var key = store.key(r.id());
                    return new Device(r.id(), key.label(), key.created(), key.lastUsed(), r.status());
                }).toList());
    }

    @Override public void revoke(MobilePrincipal proof, long id) {
        tx.executeWithoutResult(status -> {
            var account = owner(proof, false);
            var row = registry.list(account.id()).stream().filter(r -> r.id() == id && r.method() == WEBAUTHN
                    && r.status() != REVOKED).findFirst().orElseThrow(Denied::new);
            registry.revoke(account.id(), account.version(), row.id(), row.version());
            event(proof, id, "REVOKED");
        });
    }

    @Override public Options beginLogin(UUID correlation, byte[] binding) {
        return tx.execute(status -> options(issue("AUTHENTICATE", null, correlation, binding), null, null));
    }

    private record Snapshot(WebAuthnCredential credential, WebAuthnEvidence evidence, AuthenticatorView registration) {}

    private Snapshot snapshot(WebAuthnCredential credential) {
        if (credential == null || !policy.profile().equals(credential.profile())) throw new Denied();
        return new Snapshot(credential, store.evidence(credential.id()), store.registration(credential.id()));
    }

    private DeviceVerifier.Key restore(Snapshot stored) {
        if (!Arrays.equals(stored.evidence().root(), policy.rootDigest())) throw new Denied();
        var key = verifier.restore(stored.evidence().attestation());
        if (!Arrays.equals(key.fingerprint(), stored.credential().fingerprint())) throw new Denied();
        return key;
    }

    @Override public boolean trusted(long id) {
        try {
            restore(tx.execute(status -> snapshot(store.key(id))));
            return true;
        } catch (Denied invalid) {
            return false;
        }
    }

    @Override public WebAuthnPrincipal login(LoginContext context, byte[] binding, Assertion response) {
        var start = now();
        var attempt = UUID.randomUUID();
        try {
            try {
                var row = claim(response.id(), "AUTHENTICATE", null, context.correlationId(), binding);
                var rawId = decode(response.rawId(), 1023);
                var stored = tx.execute(status -> snapshot(store.lookup(rawId)));
                var registration = stored.registration();
                var account = accounts.findById(registration.userId()).orElseThrow(Denied::new);
                var count = verifier.verify(row.challenge(), response, restore(stored), stored.credential().count(),
                        WebAuthn.handle(account.subject()), true);
                // No account or counter lock spans certificate validation or signature verification.
                return tx.execute(status -> {
                    var current = accounts.lockForDecision(account.id());
                    var credential = store.lock(registration.id());
                    var active = store.registration(registration.id());
                    var time = now();
                    policy.current();
                    if (current.type() != AccountType.MOBILE_USER || !current.subject().equals(account.subject())
                            || !current.acceptsEvidenceAt(row.created()) || active.userId() != current.id()
                            || active.status() != ACTIVE || active.version() != registration.version()
                            || !time.isBefore(row.expires())) throw new Denied();
                    credential.advance(count, time);
                    store.append(LoginAttemptEntity.webAuthn(attempt, context, start, time, current.id(),
                            registration.id(), LoginReason.VERIFIED));
                    return new WebAuthnPrincipal(current.subject(), current.id(), registration.id(), time,
                            attempt, context.correlationId());
                });
            } catch (Denied rejected) {
                // A failed discoverable assertion does not establish an identity or spend password guesses.
                tx.executeWithoutResult(status -> store.append(LoginAttemptEntity.webAuthn(attempt, context, start,
                        now(), null, null, LoginReason.INVALID_ASSERTION)));
                throw rejected;
            }
        } catch (Denied rejected) {
            throw rejected;
        } catch (RuntimeException uncertain) {
            fallback.unconfirmed(attempt, context.correlationId(), start);
            throw uncertain;
        }
    }
}
