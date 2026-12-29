package com.khesam.identity.api;

import java.util.Optional;
import java.util.UUID;

public interface Accounts {
    AccountView provisionMobile(VerifiedMobileIdentity identity);
    Optional<AccountView> findById(long id);
    Optional<AccountView> findBySubject(UUID subject);
    Optional<AccountView> findByUsername(String username);
    /** Hold the account write lock until the calling transaction completes. */
    AccountView lockForDecision(long id);
    /** Lock by immutable public identity without loading a stale entity before the wait. */
    Optional<AccountView> lockMobile(UUID subject);
    /** Caller must first prove the suspension against the locked version and cutoff. */
    Optional<AccountView> restoreMobile(long id, long expectedVersion);
    AccountView activate(long id, long expectedVersion);
    AccountView suspend(long id, long expectedVersion);
    AccountView invalidateEvidence(long id, long expectedVersion);
}
