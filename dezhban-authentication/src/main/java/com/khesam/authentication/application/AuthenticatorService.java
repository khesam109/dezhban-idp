package com.khesam.authentication.application;

import com.khesam.authentication.api.*;
import com.khesam.authentication.data.entity.AuthenticatorEntity;
import com.khesam.authentication.data.repository.AuthenticatorRepository;
import com.khesam.authentication.data.entity.DeviceEvent;
import com.khesam.authentication.data.repository.DeviceStore;
import com.khesam.authentication.data.repository.PasswordStore;
import com.khesam.identity.api.Accounts;
import org.hibernate.exception.ConstraintViolationException;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.UUID;
import java.util.function.Predicate;

import static com.khesam.authentication.api.AuthenticatorException.Reason.*;
import static com.khesam.authentication.api.AuthenticatorStatus.*;

@Service
@Transactional(readOnly = true)
class AuthenticatorService implements Authenticators {
    private final AuthenticatorRepository registry;
    private final Accounts accounts;
    private final Clock clock;
    private final PasswordStore passwords;
    private final DeviceStore devices;

    AuthenticatorService(AuthenticatorRepository registry, Accounts accounts, Clock clock, PasswordStore passwords,
                         DeviceStore devices) {
        this.registry = registry;
        this.accounts = accounts;
        this.clock = clock;
        this.passwords = passwords;
        this.devices = devices;
    }

    @Override
    public List<AuthenticatorView> list(long userId) {
        return registry.findByUserIdOrderById(userId).stream().map(AuthenticatorEntity::view).toList();
    }

    @FunctionalInterface
    interface CredentialBinding {
        boolean persistFor(AuthenticatorView registration);
    }

    // Package-private by design. Only the method's trusted enrollment service may bind
    // a credential. It must persist the matching child using this same transaction.
    @Transactional
    AuthenticatorView register(long userId, AuthenticatorMethod method, CredentialBinding credential) {
        var owner = accounts.findById(userId).orElseThrow(() -> new AuthenticatorException(NOT_FOUND));
        var row = new AuthenticatorEntity(owner, method);
        try {
            // The unique index arbitrates concurrent password registrations. Flush the
            // parent before writing its child, without committing either one independently.
            registry.saveAndFlush(row);
        } catch (DataIntegrityViolationException failure) {
            if (failure.getCause() instanceof ConstraintViolationException violation
                    && violation.getErrorCode() == 1 && violation.getConstraintName() != null) {
                String name = violation.getConstraintName();
                if ("AUTHENTICATOR_PASSWORD_UK".equals(name.substring(name.lastIndexOf('.') + 1))) {
                    throw new AuthenticatorException(PASSWORD_ALREADY_REGISTERED);
                }
            }
            throw failure;
        }
        var registered = row.view();
        if (!credential.persistFor(registered)) throw new AuthenticatorException(INVALID_CREDENTIAL);
        if (method == AuthenticatorMethod.DEVICE_BOUND && devices.key(registered.id()) == null) {
            throw new AuthenticatorException(INVALID_CREDENTIAL);
        }
        if (method == AuthenticatorMethod.PASSWORD && (passwords.guard(userId, false) == null
                || passwords.credential(registered.id(), false) == null)) {
            throw new AuthenticatorException(INVALID_CREDENTIAL);
        }
        return registered;
    }

    @Transactional
    AuthenticatorView reenable(long userId, long id, long expectedVersion, AuthenticatorMethod method,
                               Predicate<AuthenticatorView> credentialStillValid) {
        var row = current(userId, id, expectedVersion);
        var view = row.view();
        if (view.status() != DISABLED) throw new AuthenticatorException(INVALID_TRANSITION);
        if (method == AuthenticatorMethod.DEVICE_BOUND || view.method() != method || !credentialStillValid.test(view)) {
            throw new AuthenticatorException(INVALID_CREDENTIAL);
        }
        // Enabling a method cannot undo an account suspension or restore old evidence.
        return change(row, ACTIVE);
    }

    @Override
    @Transactional
    public AuthenticatorView disable(long userId, long accountVersion, long authenticatorId, long authenticatorVersion) {
        return invalidate(userId, accountVersion, authenticatorId, authenticatorVersion, DISABLED);
    }

    @Override
    @Transactional
    public AuthenticatorView revoke(long userId, long accountVersion, long authenticatorId, long authenticatorVersion) {
        return invalidate(userId, accountVersion, authenticatorId, authenticatorVersion, REVOKED);
    }

    private AuthenticatorView invalidate(long userId, long accountVersion, long id, long expectedVersion,
                                         AuthenticatorStatus target) {
        var row = current(userId, id, expectedVersion);
        if (row.view().method() == AuthenticatorMethod.DEVICE_BOUND) {
            return changeDevice(userId, accountVersion, id, expectedVersion, target, null, UUID.randomUUID(), false);
        }
        // The read above takes no write lock. Flush the account first, before dirtying
        // the registry row. A failed transition or version conflict rolls both back.
        accounts.invalidateEvidence(userId, accountVersion);
        var result = change(row, target);
        // Administrative revocation and password replacement share this cleanup path.
        if (target == REVOKED && result.method() == AuthenticatorMethod.PASSWORD) {
            passwords.removeVerifier(result.id());
        }
        return result;
    }

    // A native registration has its own lifecycle revision. Advancing the account cutoff
    // here would sign the customer out on every other device. Only compromise resets do that.
    @Transactional
    AuthenticatorView changeDevice(long userId, long accountVersion, long id, long expectedVersion,
                                   AuthenticatorStatus target, UUID owner, UUID correlation, boolean reset) {
        var account = accounts.lockForDecision(userId);
        if (account.version() != accountVersion) throw new AuthenticatorException(STALE_VERSION);
        var row = current(userId, id, expectedVersion);
        if (row.view().method() != AuthenticatorMethod.DEVICE_BOUND || target == ACTIVE) {
            throw new AuthenticatorException(INVALID_TRANSITION);
        }
        var key = devices.key(id);
        if (key == null) throw new AuthenticatorException(INVALID_CREDENTIAL);
        var result = change(row, target);
        devices.append(new DeviceEvent(UUID.randomUUID(), clock.instant(), userId, id, correlation, owner,
                target.name(), reset ? "ACCOUNT_COMPROMISE" : "MANAGEMENT", key.client(), key.policyVersion()));
        return result;
    }

    private AuthenticatorEntity current(long userId, long id, long expectedVersion) {
        var row = registry.findByUserIdAndId(userId, id)
                .orElseThrow(() -> new AuthenticatorException(NOT_FOUND));
        if (row.view().version() != expectedVersion) throw new AuthenticatorException(STALE_VERSION);
        return row;
    }

    private AuthenticatorView change(AuthenticatorEntity row, AuthenticatorStatus target) {
        row.transition(target, clock.instant().truncatedTo(ChronoUnit.MICROS));
        // Hibernate checks the version again at UPDATE and increments it before we return.
        registry.flush();
        return row.view();
    }
}
