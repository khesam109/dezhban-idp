package com.khesam.identity.data.repository;

import com.khesam.identity.data.entity.UserProfileEntity;
import org.springframework.data.jpa.repository.JpaRepository;

public interface ProfileRepository extends JpaRepository<UserProfileEntity, Long> {
}
