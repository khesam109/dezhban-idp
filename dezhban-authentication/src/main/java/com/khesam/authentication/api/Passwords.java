package com.khesam.authentication.api;

/** Internal operations for trusted enrollment and authorized changes. No HTTP binding. */
public interface Passwords {
    AuthenticatorView enroll(long userId, long accountVersion, String newPassword);
    AuthenticatorView replace(long userId, long accountVersion, long registrationId, long version, String newPassword);
    AuthenticatorView reenable(long userId, long registrationId, long version);
}
