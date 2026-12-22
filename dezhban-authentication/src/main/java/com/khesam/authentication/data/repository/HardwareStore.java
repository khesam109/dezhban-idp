package com.khesam.authentication.data.repository;

import com.khesam.authentication.api.AuthenticatorView;
import com.khesam.authentication.data.entity.*;
import jakarta.persistence.EntityManager;
import org.springframework.stereotype.Repository;

import static jakarta.persistence.LockModeType.PESSIMISTIC_WRITE;

@Repository
public class HardwareStore {
    private final EntityManager em;

    public HardwareStore(EntityManager em) { this.em = em; }

    public void issue(HardwareChallenge row) { em.persist(row); }
    public HardwareChallenge lock(String id) { return em.find(HardwareChallenge.class, id, PESSIMISTIC_WRITE); }
    public void append(LoginAttemptEntity row) { em.persist(row); }
    public void bind(HardwareCredential row) { em.persist(row); }
    public HardwareCredential key(long id) { return em.find(HardwareCredential.class, id); }

    public AuthenticatorView registration(long id) {
        return em.find(AuthenticatorEntity.class, id).view();
    }

    public HardwareCredential lookup(byte[] fingerprint) {
        return em.createQuery("select k from HardwareCredential k where k.fingerprint = :fingerprint",
                HardwareCredential.class).setParameter("fingerprint", fingerprint).getSingleResultOrNull();
    }
}
