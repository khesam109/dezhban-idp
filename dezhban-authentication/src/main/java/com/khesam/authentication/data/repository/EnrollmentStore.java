package com.khesam.authentication.data.repository;

import com.khesam.authentication.data.entity.EnrollmentEventEntity;
import com.khesam.authentication.data.entity.MobileEnrollmentEntity;
import jakarta.persistence.EntityManager;
import jakarta.persistence.LockModeType;
import org.springframework.stereotype.Repository;

import java.time.Instant;
import java.util.List;

import static com.khesam.authentication.data.entity.MobileEnrollmentEntity.Status.*;

@Repository
public class EnrollmentStore {
    private final EntityManager em;

    public EnrollmentStore(EntityManager em) { this.em = em; }

    public boolean alreadyIssued(String correlation) {
        return !em.createQuery("select e.id from MobileEnrollmentEntity e where e.correlation = :value", String.class)
                .setParameter("value", correlation).getResultList().isEmpty();
    }

    public void insert(MobileEnrollmentEntity row) { em.persist(row); }

    public void event(MobileEnrollmentEntity row, EnrollmentEventEntity.Reason reason, Instant time) {
        em.persist(new EnrollmentEventEntity(row.id(), reason, time));
    }

    public MobileEnrollmentEntity find(String id) { return em.find(MobileEnrollmentEntity.class, id); }

    public MobileEnrollmentEntity lock(String id) {
        return em.find(MobileEnrollmentEntity.class, id, LockModeType.PESSIMISTIC_WRITE);
    }

    public MobileEnrollmentEntity lockTicket(byte[] digest) {
        // Lock by immutable ID and recheck the digest after waiting for a competing claimant.
        var ids = em.createQuery("select e.id from MobileEnrollmentEntity e where e.ticket = :ticket", String.class)
                .setParameter("ticket", digest).getResultList();
        return ids.isEmpty() ? null : lock(ids.getFirst());
    }

    public List<String> due(Instant now) {
        return em.createQuery("""
                select e.id from MobileEnrollmentEntity e
                where (e.status = :issued and e.ticketExpires <= :now)
                   or (e.status = :claimed and e.expires <= :now)
                order by e.id
                """, String.class).setParameter("issued", ISSUED).setParameter("claimed", CLAIMED)
                .setParameter("now", now).setMaxResults(100).getResultList();
    }

    public void flush() { em.flush(); }
}
