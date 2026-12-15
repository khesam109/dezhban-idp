package com.khesam.identity.data.repository;

import com.khesam.identity.api.ContactType;
import com.khesam.identity.data.entity.UserContactEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;

public interface ContactRepository extends JpaRepository<UserContactEntity, Long> {
    List<UserContactEntity> findByUserIdOrderById(long userId);
    Optional<UserContactEntity> findByIdAndUserId(long id, long userId);
    Optional<UserContactEntity> findByUserIdAndTypeAndPrimaryContactTrue(long userId, ContactType type);
}
