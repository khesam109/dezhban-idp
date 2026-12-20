package com.khesam.authentication.application;

import com.khesam.authentication.data.entity.PasswordCredentialEntity;
import com.khesam.authentication.data.repository.PasswordStore;
import com.khesam.authentication.security.encoding.PasswordHashes;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;

import static com.khesam.authentication.api.AuthenticatorMethod.PASSWORD;

/** Packaged only in the offline executable. Keeps the registry binding API package-private. */
@Service
public class ImportedPassword {
    private final AuthenticatorService registry;
    private final PasswordStore store;
    private final PasswordHashes hashes;

    ImportedPassword(AuthenticatorService registry, PasswordStore store, PasswordHashes hashes) {
        this.registry = registry;
        this.store = store;
        this.hashes = hashes;
    }

    private boolean accepts(String verifier) {
        return verifier.startsWith("{kc-pbkdf2-") && hashes.supported(verifier);
    }

    @Transactional(propagation = Propagation.MANDATORY)
    public void bind(long userId, String verifier, Instant setAt) {
        if (!accepts(verifier)) throw new IllegalArgumentException("Invalid imported credential");
        registry.register(userId, PASSWORD, registration -> {
            store.bind(userId, new PasswordCredentialEntity(registration.id(), verifier, setAt));
            return true;
        });
    }
}
