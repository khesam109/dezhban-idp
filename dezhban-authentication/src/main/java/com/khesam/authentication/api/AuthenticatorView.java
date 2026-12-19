package com.khesam.authentication.api;

import com.khesam.identity.api.AccountType;

import java.time.Instant;

/** Registry metadata only. Even an ACTIVE row carries no proof of possession. */
public record AuthenticatorView(long id, long userId, AccountType userType, AuthenticatorMethod method,
                                AuthenticatorStatus status, Instant createdAt, Instant modifiedAt,
                                Instant revokedAt, long version) {
}
