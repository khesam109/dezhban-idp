package com.khesam.authentication.data.repository;

import com.khesam.authentication.data.entity.*;
import jakarta.persistence.EntityManager;
import org.springframework.stereotype.Repository;

import static com.khesam.authentication.api.AuthenticatorMethod.PASSWORD;
import static jakarta.persistence.LockModeType.NONE;
import static jakarta.persistence.LockModeType.PESSIMISTIC_WRITE;

/** Primary-key access in the caller's transaction. Lock only during the final decision. */
@Repository
public class PasswordStore {
    private final EntityManager em;

    public PasswordStore(EntityManager em) {
        this.em = em;
    }

    public PasswordCredentialEntity credential(long id, boolean lock) {
        return em.find(PasswordCredentialEntity.class, id, lock ? PESSIMISTIC_WRITE : NONE);
    }

    public LoginGuardEntity guard(long userId, boolean lock) {
        return em.find(LoginGuardEntity.class, new LoginGuardEntity.Key(userId, PASSWORD),
                lock ? PESSIMISTIC_WRITE : NONE);
    }

    public AuthenticatorEntity lockRegistration(long id) {
        return em.find(AuthenticatorEntity.class, id, PESSIMISTIC_WRITE);
    }

    public void bind(long userId, PasswordCredentialEntity credential) {
        // A new password must never give a locked account a fresh allowance.
        if (guard(userId, true) == null) {
            em.persist(new LoginGuardEntity(new LoginGuardEntity.Key(userId, PASSWORD)));
        }
        em.persist(credential);
    }

    public void removeVerifier(long id) {
        var existing = credential(id, true);
        // An incomplete imported registration must still be revocable.
        if (existing != null) em.remove(existing);
    }

    public void append(LoginAttemptEntity attempt) {
        // Assigned UUID and INSERT-only runtime grants. Never merge or pre-read this row.
        em.persist(attempt);
    }
}
