package com.khesam.authentication.data.repository;

import com.khesam.authentication.data.entity.AuthenticatorEntity;
import org.springframework.data.repository.Repository;

import java.util.List;
import java.util.Optional;

// No delete operation. A replacement retains the previous row and its revocation timestamp.
public interface AuthenticatorRepository extends Repository<AuthenticatorEntity, Long> {
    Optional<AuthenticatorEntity> findByUserIdAndId(long userId, long id);
    List<AuthenticatorEntity> findByUserIdOrderById(long userId);
    AuthenticatorEntity saveAndFlush(AuthenticatorEntity entity);
    void flush();
}
