package com.khesam.authentication.api;

import java.util.List;

/** Trusted management use cases. Enrollment and reactivation require a method-specific credential service. */
public interface Authenticators {
    List<AuthenticatorView> list(long userId);

    AuthenticatorView disable(long userId, long accountVersion, long authenticatorId, long authenticatorVersion);

    AuthenticatorView revoke(long userId, long accountVersion, long authenticatorId, long authenticatorVersion);
}
