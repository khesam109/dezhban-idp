package com.khesam.authentication.data.repository;

import com.khesam.authentication.data.entity.LoginSessionResultEntity;
import jakarta.persistence.EntityManager;
import org.springframework.stereotype.Repository;

@Repository
public class SessionResultStore {
    private final EntityManager em;

    public SessionResultStore(EntityManager em) { this.em = em; }

    public void append(LoginSessionResultEntity result) {
        // Assigned attempt ID. A merge would require SELECT on insert-only audit history.
        em.persist(result);
    }
}
