package com.khesam.authentication.data.repository;

import com.khesam.authentication.api.AuthenticatorView;
import com.khesam.authentication.data.entity.*;
import jakarta.persistence.EntityManager;
import org.springframework.stereotype.Repository;

import java.util.UUID;

import static jakarta.persistence.LockModeType.*;

@Repository
public class DeviceStore {
    private final EntityManager em;

    public DeviceStore(EntityManager em) { this.em = em; }

    public void issue(DeviceChallenge row) { em.persist(row); }
    public void bind(DeviceCredential key) { em.persist(key); }
    public void append(DeviceEvent event) { em.persist(event); }
    public void append(LoginAttemptEntity row) { em.persist(row); }

    public DevicePasswordProof proof(UUID attempt) {
        return em.find(DevicePasswordProof.class, attempt.toString());
    }

    public DeviceChallenge challenge(UUID id, boolean lock) {
        return em.find(DeviceChallenge.class, id.toString(), lock ? PESSIMISTIC_WRITE : NONE);
    }

    public AuthenticatorView registration(long id) {
        var row = em.find(AuthenticatorEntity.class, id);
        return row == null ? null : row.view();
    }

    public DeviceCredential key(long id) { return em.find(DeviceCredential.class, id); }

    public DeviceCredential lookup(byte[] handle) {
        return em.createQuery("select d from DeviceCredential d where d.handle = :handle", DeviceCredential.class)
                .setParameter("handle", handle).getSingleResultOrNull();
    }
}
