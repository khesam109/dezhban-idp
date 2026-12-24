package com.khesam.authentication.domain;

import com.khesam.authentication.api.AuthenticatorException;
import com.khesam.authentication.api.AuthenticatorMethod;
import com.khesam.authentication.api.AuthenticatorStatus;
import com.khesam.identity.api.AccountType;

import static com.khesam.authentication.api.AuthenticatorException.Reason.*;
import static com.khesam.authentication.api.AuthenticatorMethod.*;
import static com.khesam.authentication.api.AuthenticatorStatus.*;

public final class AuthenticatorPolicy {
    private AuthenticatorPolicy() {}

    public static void requireAllowed(AccountType type, AuthenticatorMethod method) {
        boolean allowed = switch (type) {
            case MOBILE_USER -> method == PASSWORD || method == WEBAUTHN || method == DEVICE_BOUND;
            case SOKAN_USER -> method == HARDWARE_TOKEN;
        };
        if (!allowed) throw new AuthenticatorException(METHOD_NOT_ALLOWED);
    }

    public static void requireTransition(AuthenticatorStatus current, AuthenticatorStatus target) {
        boolean allowed = switch (current) {
            case ACTIVE -> target == DISABLED || target == REVOKED;
            case DISABLED -> target == ACTIVE || target == REVOKED;
            case REVOKED -> false;
        };
        if (!allowed) throw new AuthenticatorException(INVALID_TRANSITION);
    }
}
