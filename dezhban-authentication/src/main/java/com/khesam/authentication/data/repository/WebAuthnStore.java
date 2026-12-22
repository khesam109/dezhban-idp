package com.khesam.authentication.data.repository;

import com.khesam.authentication.api.AuthenticatorView;
import com.khesam.authentication.api.WebAuthn.Denied;
import com.khesam.authentication.data.entity.*;
import jakarta.persistence.EntityManager;
import org.springframework.stereotype.Repository;

import static jakarta.persistence.LockModeType.PESSIMISTIC_WRITE;

@Repository
public class WebAuthnStore {
    private final EntityManager em;

    public WebAuthnStore(EntityManager em) { this.em = em; }

    public WebAuthnCeremony lock(String id) { return em.find(WebAuthnCeremony.class, id, PESSIMISTIC_WRITE); }
    public WebAuthnCredential lock(long id) { return em.find(WebAuthnCredential.class, id, PESSIMISTIC_WRITE); }
    public WebAuthnCredential key(long id) { return em.find(WebAuthnCredential.class, id); }
    public WebAuthnEvidence evidence(long id) { return em.find(WebAuthnEvidence.class, id); }
    public AuthenticatorView registration(long id) { return em.find(AuthenticatorEntity.class, id).view(); }

    public WebAuthnCredential lookup(byte[] rawId) {
        return em.createQuery("select k from WebAuthnCredential k where k.credentialId = :rawId",
                        WebAuthnCredential.class).setParameter("rawId", rawId)
                .getResultList().stream().findFirst().orElseThrow(Denied::new);
    }

    public void activate(WebAuthnCredential credential, WebAuthnEvidence evidence) {
        em.persist(credential);
        em.flush(); // Scalar foreign keys are invisible to Hibernate's insert ordering.
        em.persist(evidence);
    }

    public void issue(WebAuthnCeremony ceremony) { em.persist(ceremony); }
    public void append(WebAuthnEvent event) { em.persist(event); }
    public void append(LoginAttemptEntity attempt) { em.persist(attempt); }
}
