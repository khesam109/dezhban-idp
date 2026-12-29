package com.khesam.identity.data.repository;

import com.khesam.identity.api.AccountType;
import com.khesam.identity.data.entity.EndUserEntity;
import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;

import java.util.Optional;
import java.util.UUID;

public interface UserRepository extends JpaRepository<EndUserEntity, Long> {
    Optional<EndUserEntity> findBySubject(UUID subject);
    Optional<EndUserEntity> findByUsername(String username);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    Optional<EndUserEntity> findLockedBySubjectAndType(UUID subject, AccountType type);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    Optional<EndUserEntity> findLockedById(long id);
}
