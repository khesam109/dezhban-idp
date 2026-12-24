package com.khesam.authentication.domain;

import com.khesam.authentication.api.AuthenticatorException;
import com.khesam.authentication.api.AuthenticatorMethod;
import com.khesam.authentication.api.AuthenticatorStatus;
import com.khesam.identity.api.AccountType;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import static com.khesam.authentication.api.AuthenticatorException.Reason.*;
import static org.assertj.core.api.Assertions.*;

class AuthenticatorPolicyTest {
    @ParameterizedTest
    @CsvSource({
            "MOBILE_USER, PASSWORD, true",
            "MOBILE_USER, WEBAUTHN, true",
            "MOBILE_USER, DEVICE_BOUND, true",
            "SOKAN_USER, DEVICE_BOUND, false",
            "MOBILE_USER, HARDWARE_TOKEN, false",
            "SOKAN_USER, PASSWORD, false",
            "SOKAN_USER, WEBAUTHN, false",
            "SOKAN_USER, HARDWARE_TOKEN, true"
    })
    void eligibility(AccountType type, AuthenticatorMethod method, boolean allowed) {
        if (allowed) {
            AuthenticatorPolicy.requireAllowed(type, method);
        } else {
            assertThatThrownBy(() -> AuthenticatorPolicy.requireAllowed(type, method))
                    .isInstanceOfSatisfying(AuthenticatorException.class,
                            failure -> assertThat(failure.reason()).isEqualTo(METHOD_NOT_ALLOWED));
        }
    }

    @ParameterizedTest
    @CsvSource({
            "ACTIVE, ACTIVE, false",
            "ACTIVE, DISABLED, true",
            "ACTIVE, REVOKED, true",
            "DISABLED, ACTIVE, true",
            "DISABLED, DISABLED, false",
            "DISABLED, REVOKED, true",
            "REVOKED, ACTIVE, false",
            "REVOKED, DISABLED, false",
            "REVOKED, REVOKED, false"
    })
    void lifecycle(AuthenticatorStatus current, AuthenticatorStatus target, boolean allowed) {
        if (allowed) {
            AuthenticatorPolicy.requireTransition(current, target);
        } else {
            assertThatThrownBy(() -> AuthenticatorPolicy.requireTransition(current, target))
                    .isInstanceOfSatisfying(AuthenticatorException.class,
                            failure -> assertThat(failure.reason()).isEqualTo(INVALID_TRANSITION));
        }
    }
}
