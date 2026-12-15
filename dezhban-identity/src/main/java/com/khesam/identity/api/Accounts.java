package com.khesam.identity.api;

import java.util.Optional;
import java.util.UUID;

public interface Accounts {
    AccountView provisionMobile(VerifiedMobileIdentity identity);
    Optional<AccountView> findById(long id);
    Optional<AccountView> findBySubject(UUID subject);
    Optional<AccountView> findByUsername(String username);
    AccountView activate(long id, long expectedVersion);
    AccountView suspend(long id, long expectedVersion);
    AccountView invalidateEvidence(long id, long expectedVersion);
}
