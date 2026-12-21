package com.khesam.authentication.application;

import com.khesam.authentication.api.*;
import com.khesam.authentication.data.entity.PasswordCredentialEntity;
import com.khesam.authentication.data.repository.PasswordStore;
import com.khesam.authentication.security.encoding.PasswordHashes;
import com.khesam.identity.api.Accounts;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;

import static com.khesam.authentication.api.AuthenticatorException.Reason.*;
import static com.khesam.authentication.api.AuthenticatorMethod.PASSWORD;
import static com.khesam.identity.api.AccountType.MOBILE_USER;

@Service
class PasswordService implements Passwords {
    private final Accounts accounts;
    private final AuthenticatorService registry;
    private final PasswordStore store;
    private final PasswordHashes hashes;
    private final TransactionTemplate writes;
    private final Clock clock;

    PasswordService(Accounts accounts, AuthenticatorService registry, PasswordStore store, PasswordHashes hashes,
                    PlatformTransactionManager manager, Clock clock) {
        this.accounts = accounts;
        this.registry = registry;
        this.store = store;
        this.hashes = hashes;
        this.writes = new TransactionTemplate(manager);
        this.clock = clock;
    }

    @Override
    public AuthenticatorView enroll(long userId, long accountVersion, String newPassword) {
        String verifier = hashes.encode(newPassword);
        return writes.execute(tx -> {
            lockOwner(userId, accountVersion);
            return bind(userId, verifier, now());
        });
    }

    @Override
    public AuthenticatorView replace(long userId, long accountVersion, long registrationId, long version,
                                     String newPassword) {
        String verifier = hashes.encode(newPassword);
        return writes.execute(tx -> {
            lockOwner(userId, accountVersion);
            if (store.guard(userId, true) == null) throw new AuthenticatorException(INVALID_CREDENTIAL);
            var current = store.lockRegistration(registrationId);
            if (current == null || current.view().userId() != userId || current.view().method() != PASSWORD) {
                throw new AuthenticatorException(NOT_FOUND);
            }
            // Revoke flushes before insertion because Oracle enforces the unique slot immediately.
            registry.revoke(userId, accountVersion, registrationId, version);
            return bind(userId, verifier, now());
        });
    }

    @Override
    @Transactional
    public AuthenticatorView reenable(long userId, long registrationId, long version) {
        accounts.lockForDecision(userId);
        if (store.guard(userId, true) == null) throw new AuthenticatorException(INVALID_CREDENTIAL);
        return registry.reenable(userId, registrationId, version, PASSWORD, row -> {
            var credential = store.credential(row.id(), false);
            return credential != null && hashes.supported(credential.verifier());
        });
    }

    private void lockOwner(long userId, long expectedVersion) {
        var account = accounts.lockForDecision(userId);
        if (account.type() != MOBILE_USER) throw new AuthenticatorException(METHOD_NOT_ALLOWED);
        if (account.version() != expectedVersion) throw new AuthenticatorException(STALE_VERSION);
    }

    // The enrollment coordinator prepares the verifier before taking the grant lock.
    @Transactional(propagation = org.springframework.transaction.annotation.Propagation.MANDATORY)
    AuthenticatorView bind(long userId, String verifier, Instant setAt) {
        return registry.register(userId, PASSWORD, row -> {
            store.bind(userId, new PasswordCredentialEntity(row.id(), verifier, setAt));
            return true;
        });
    }

    private Instant now() {
        return clock.instant().truncatedTo(ChronoUnit.MICROS);
    }
}
