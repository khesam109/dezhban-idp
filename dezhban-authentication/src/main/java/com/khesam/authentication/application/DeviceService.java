package com.khesam.authentication.application;

import com.khesam.authentication.api.*;
import com.khesam.authentication.data.entity.*;
import com.khesam.authentication.data.repository.DeviceStore;
import com.khesam.authentication.domain.DeviceDenied;
import com.khesam.authentication.domain.LoginReason;
import com.khesam.authentication.security.devicebound.DeviceProfile;
import com.khesam.authentication.security.devicebound.DeviceProof;
import org.hibernate.exception.ConstraintViolationException;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import com.khesam.identity.api.AccountView;
import com.khesam.identity.api.Accounts;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.*;

import static com.khesam.authentication.api.AuthenticatorMethod.*;
import static com.khesam.authentication.api.AuthenticatorStatus.*;
import static com.khesam.authentication.api.DeviceBound.Purpose.*;
import static com.khesam.authentication.domain.DeviceDenied.require;
import static com.khesam.authentication.domain.LoginReason.*;
import static com.khesam.authentication.security.devicebound.DeviceProof.*;
import static com.khesam.identity.api.AccountType.MOBILE_USER;
import static java.util.function.Function.identity;
import static java.util.stream.Collectors.toUnmodifiableMap;

// Suspend any transaction inherited from an adapter. Crypto and external attestation must
// never retain a caller's database locks. Each short decision below owns its commit.
@Service
@Transactional(propagation = Propagation.NOT_SUPPORTED)
class DeviceService implements DeviceBound {
    private final Accounts accounts;
    private final AuthenticatorService registry;
    private final DeviceStore store;
    private final Clients clients;
    private final Map<String, DeviceProfile> profiles;
    private final Clock clock;
    private final TransactionTemplate tx;
    private final DeviceLimits limits;
    private final AuditFallback fallback;

    DeviceService(Accounts accounts, AuthenticatorService registry, DeviceStore store, Clients clients,
                  List<DeviceProfile> profiles, Clock clock, PlatformTransactionManager manager,
                  DeviceLimits limits, AuditFallback fallback) {
        this.accounts = accounts;
        this.registry = registry;
        this.store = store;
        this.clients = clients;
        this.profiles = profiles.stream().collect(toUnmodifiableMap(DeviceProfile::id, identity()));
        this.clock = clock;
        this.limits = limits;
        this.fallback = fallback;
        tx = new TransactionTemplate(manager);
        tx.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
    }

    private Instant now() { return clock.instant().truncatedTo(ChronoUnit.MICROS); }

    private DeviceProfile admit(Handoff flow, Purpose purpose) {
        require(flow != null && flow.issuer() != null && !flow.issuer().isBlank()
                && flow.transaction() != null && flow.registration() != null && flow.context() != null
                && flow.context().oauthClientId() != null && flow.profile() != null
                && flow.installationTag() != null && flow.installationSpki() != null && flow.installationSpki().length() == 122
                && flow.deadline() != null && now().isBefore(flow.deadline())
                && (purpose == ENROLL) == (flow.password() != null), INVALID_CHALLENGE);
        limits.request(flow);
        var profile = profiles.get(flow.profile());
        require(profile != null && profile.version().equals(flow.policyVersion())
                && decode(flow.requestDigest(), 32).length == 32, INELIGIBLE);
        key(decode(flow.installationSpki(), 91));
        return profile;
    }

    private AccountView owner(long id, Instant issued) {
        var account = accounts.lockForDecision(id);
        require(account.type() == MOBILE_USER && account.acceptsEvidenceAt(issued), INELIGIBLE);
        return account;
    }

    private AccountView fresh(PasswordPrincipal proof, String clientId) {
        require(proof != null, INELIGIBLE);
        var account = owner(proof.userId(), proof.authenticatedAt());
        var saved = store.proof(proof.attemptId());
        var row = store.registration(proof.authenticatorId());
        var current = now();
        require(saved != null && saved.matches(proof, clientId) && proof.subject().equals(account.subject())
                && !current.isBefore(proof.authenticatedAt()) && current.isBefore(proof.authenticatedAt().plusSeconds(300))
                && row != null && row.userId() == account.id() && row.method() == PASSWORD && row.status() == ACTIVE,
                STALE_PROOF);
        return account;
    }

    @Override public Challenge enroll(Handoff flow) {
        var profile = admit(flow, ENROLL);
        limits.account(flow.password().userId());
        try {
            return tx.execute(status -> {
                fresh(flow.password(), flow.context().oauthClientId());
                require(clients.current(flow, flow.password().authenticatedAt()), INELIGIBLE);
                var row = new DeviceChallenge(flow, profile.version(), null, now());
                // Oracle's unique FK arbitrates concurrent starts, including on separate application nodes.
                store.issue(row);
                return row.challenge(null);
            });
        } catch (DataIntegrityViolationException duplicate) {
            throw new DeviceDenied(INVALID_CHALLENGE);
        }
    }

    private DeviceCredential resolve(String handle) {
        var bytes = decode(handle, 32);
        require(bytes.length == 32, INVALID_CHALLENGE);
        var key = store.lookup(bytes);
        require(key != null, INELIGIBLE);
        return key;
    }

    private AuthenticatorView active(DeviceCredential key, Handoff flow, DeviceProfile profile) {
        require(key != null && key.client().equals(flow.registration()) && key.trusted(profile), INELIGIBLE);
        var row = store.registration(key.id());
        require(row != null && row.method() == DEVICE_BOUND && row.status() == ACTIVE, INELIGIBLE);
        return row;
    }

    @Override public Challenge authenticate(Handoff flow, String handle) {
        var profile = admit(flow, AUTHENTICATE);
        return tx.execute(status -> {
            var key = resolve(handle);
            var registered = active(key, flow, profile);
            limits.account(registered.userId());
            var start = now();
            owner(registered.userId(), start);
            require(clients.current(flow, start), INELIGIBLE);
            var row = new DeviceChallenge(flow, profile.version(), registered, start);
            store.issue(row);
            return row.challenge(handle);
        });
    }

    private record Pending(DeviceChallenge row, DeviceCredential key, long user, String transcript) {}

    @Override public void checkInstallation(Handoff flow, Response response) {
        inspect(flow, response, AUTHENTICATE, null);
    }

    @Override @Transactional(propagation = Propagation.MANDATORY)
    public void lockForGrant(Handoff flow, Decision decision) {
        var account = owner(decision.userId(), decision.authenticatedAt());
        var profile = profiles.get(flow.profile());
        require(profile != null && profile.version().equals(flow.policyVersion())
                && account.subject().equals(decision.subject()) && now().isBefore(flow.deadline())
                && decision.binding().equals(encode(binding(flow))), STALE_PROOF);
        var current = active(store.key(decision.authenticator()), flow, profile);
        require(current.userId() == account.id() && current.version() == decision.keyVersion(), STALE_PROOF);
    }

    private Pending inspect(Handoff flow, Response response, Purpose purpose, Enrollment enrollment) {
        require(response != null && response.challenge() != null, INVALID_CHALLENGE);
        var pending = tx.execute(status -> {
            var row = store.challenge(response.challenge(), false);
            require(row != null, INVALID_CHALLENGE);
            row.check(flow, purpose, now());
            var key = row.enrolling() ? null : store.key(row.key());
            long user = row.enrolling() ? flow.password().userId() : store.registration(row.key()).userId();
            return new Pending(row, key, user, row.challenge(key == null ? null : key.handle()).transcript());
        });

        // Prove control of the initiating installation before allowing anyone to burn a challenge.
        // Sign the submitted response too, so a substituted payload cannot consume a valid attempt.
        require(response.credentialSignature() != null && response.credentialSignature().length() <= 128,
                INVALID_CHALLENGE);
        if (purpose == ENROLL) {
            require(enrollment != null && enrollment.publicKey() != null && enrollment.publicKey().length() <= 256
                    && enrollment.evidence() != null && enrollment.evidence().length() <= 87382
                    && enrollment.label() != null && enrollment.label().length() <= 64, INVALID_CHALLENGE);
        }
        byte[] message = fields("installation", pending.transcript(), response.credentialSignature(),
                enrollment == null ? "" : enrollment.publicKey(), enrollment == null ? "" : enrollment.evidence(),
                enrollment == null ? "" : enrollment.label());
        DeviceProof.verify(
                key(decode(flow.installationSpki(), 91)), message, response.installationSignature());

        return pending;
    }

    private Pending claim(Handoff flow, Response response, Purpose purpose, Enrollment enrollment) {
        var pending = inspect(flow, response, purpose, enrollment);
        // Re-read under lock in a new persistence context. The claim survives all subsequent failures.
        tx.executeWithoutResult(status -> {
            var locked = store.challenge(response.challenge(), true);
            require(locked != null, INVALID_CHALLENGE);
            locked.consume(flow, purpose, now());
        });
        return pending;
    }

    @Override public Device confirm(Handoff flow, Response response, Enrollment enrollment) {
        var profile = admit(flow, ENROLL);
        var pending = claim(flow, response, ENROLL, enrollment);
        var row = pending.row();
        try {
            require(profile.version().equals(row.version()), STALE_PROOF);
            require(!enrollment.label().isBlank() && enrollment.label().codePoints().noneMatch(
                    c -> Character.isISOControl(c) || Character.getType(c) == Character.FORMAT), INELIGIBLE);
            var spki = decode(enrollment.publicKey(), 91);
            require(!enrollment.publicKey().equals(flow.installationSpki()), INELIGIBLE);
            var publicKey = key(spki);
            var evidence = decode(enrollment.evidence(), 65536);
            var anchor = profile.attest(evidence, fields("attest", pending.transcript()), publicKey);
            require(anchor != null && anchor.length == 32 && profile.trusted(anchor), INELIGIBLE);
            DeviceProof.verify(publicKey,
                    fields("enroll", pending.transcript(), spki), response.credentialSignature());
            var evidenceDigest = digest(evidence);
            return tx.execute(status -> {
                var account = fresh(flow.password(), flow.context().oauthClientId());
                require(profile.version().equals(row.version()) && profile.trusted(anchor)
                        && clients.current(flow, flow.password().authenticatedAt()), STALE_PROOF);
                row.checkTime(now());
                var registered = registry.register(account.id(), DEVICE_BOUND, registration -> {
                    store.bind(new DeviceCredential(registration, flow.registration(), enrollment.label(), spki,
                            profile, evidenceDigest, anchor));
                    return true;
                });
                store.append(event(flow, row, registered.id(), "ENROLLED", "VERIFIED"));
                row.checkTime(now());
                return store.key(registered.id()).view(registered);
            });
        } catch (RuntimeException failure) {
            throw deny(flow, pending, failure, false);
        }
    }

    @Override public boolean trusted(long authenticator, UUID registration, String profile, String policyVersion) {
        var policy = profiles.get(profile);
        if (policy == null || policy.platform() != Platform.ANDROID || !policy.version().equals(policyVersion)) return false;
        var credential = tx.execute(status -> store.key(authenticator));
        return credential != null && credential.client().equals(registration) && credential.trusted(policy);
    }

    @Override public Decision verify(Handoff flow, Response response) {
        var profile = admit(flow, AUTHENTICATE);
        var pending = claim(flow, response, AUTHENTICATE, null);
        var row = pending.row();
        boolean proven = false;
        try {
            DeviceProof.verify(key(pending.key().spki()),
                    fields("authenticate", pending.transcript()), response.credentialSignature());
            proven = true;
            return tx.execute(status -> {
                // Never reuse a pre-verification managed entity. A concurrent revoke may have won.
                var account = owner(pending.user(), row.created());
                var key = store.key(row.key());
                var current = active(key, flow, profile);
                require(current.userId() == account.id() && current.version() == row.keyVersion()
                        && profile.version().equals(row.version()) && clients.current(flow, row.created()), STALE_PROOF);
                var time = now();
                row.checkTime(time);
                key.used(time);
                store.append(LoginAttemptEntity.device(row.id(), flow.context(), row.created(), time,
                        account.id(), key.id(), VERIFIED));
                return new Decision(account.id(), account.subject(), flow.registration(), flow.revision(),
                        key.id(), current.version(), row.created(), row.id(), encode(binding(flow)));
            });
        } catch (RuntimeException failure) {
            throw deny(flow, pending, failure, proven);
        }
    }

    private DeviceEvent event(Handoff flow, DeviceChallenge row, Long key, String type, String reason) {
        return new DeviceEvent(row.id(), now(), flow.password().userId(), key, flow.context().correlationId(),
                flow.password().subject(), type, reason, flow.registration(), row.version());
    }

    private static boolean duplicateKey(Throwable failure) {
        for (Throwable cause = failure; cause != null; cause = cause.getCause()) {
            if (cause instanceof ConstraintViolationException violation && violation.getErrorCode() == 1
                    && violation.getConstraintName() != null
                    && violation.getConstraintName().endsWith("DEVICE_FINGERPRINT_UK")) return true;
        }
        return false;
    }

    private DeviceDenied deny(Handoff flow, Pending pending, RuntimeException failure, boolean proven) {
        var row = pending.row();
        LoginReason reason = failure instanceof DeviceDenied denied ? denied.reason() : SYSTEM_ERROR;
        try {
            tx.executeWithoutResult(status -> {
                if (row.enrolling()) {
                    store.append(event(flow, row, null, "ENROLL_DENIED",
                            duplicateKey(failure) ? "DUPLICATE_KEY" : reason.name()));
                } else {
                    store.append(LoginAttemptEntity.device(row.id(), flow.context(), row.created(), now(),
                            proven ? pending.user() : null, proven ? row.key() : null, reason));
                }
            });
        } catch (RuntimeException uncertain) {
            // Terminal IDs are unique. Never overwrite an earlier success after an ambiguous commit.
            fallback.unconfirmed(row.id(), flow.context().correlationId(), row.created());
        }
        return new DeviceDenied(reason);
    }

    @Override public List<Device> devices(PasswordPrincipal proof) {
        return tx.execute(status -> {
            var account = fresh(proof, null);
            return registry.list(account.id()).stream().filter(r -> r.method() == DEVICE_BOUND)
                    .map(r -> store.key(r.id()).view(r)).toList();
        });
    }

    @Override public void remove(PasswordPrincipal proof, String handle, long version) {
        tx.executeWithoutResult(status -> {
            var account = fresh(proof, null);
            var key = resolve(handle);
            require(store.registration(key.id()).userId() == account.id(), INELIGIBLE);
            registry.changeDevice(account.id(), account.version(), key.id(), version, REVOKED,
                    account.subject(), proof.correlationId(), false);
        });
    }

    @Override public void reset(PasswordPrincipal proof) {
        tx.executeWithoutResult(status -> {
            var account = fresh(proof, null);
            for (var row : registry.list(account.id())) {
                if (row.method() == DEVICE_BOUND && row.status() != REVOKED) {
                    registry.changeDevice(account.id(), account.version(), row.id(), row.version(), REVOKED,
                            account.subject(), proof.correlationId(), true);
                }
            }
            accounts.invalidateEvidence(account.id(), account.version());
            store.append(new DeviceEvent(UUID.randomUUID(), now(), account.id(), null, proof.correlationId(),
                    account.subject(), "ACCOUNT_RESET", "ACCOUNT_COMPROMISE", null, null));
        });
    }
}
