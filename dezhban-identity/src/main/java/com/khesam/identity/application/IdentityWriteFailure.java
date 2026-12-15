package com.khesam.identity.application;

import com.khesam.identity.api.IdentityException;
import org.hibernate.exception.ConstraintViolationException;
import org.springframework.dao.DataIntegrityViolationException;

import static com.khesam.identity.api.IdentityException.Reason.DUPLICATE_CONTACT;
import static com.khesam.identity.api.IdentityException.Reason.DUPLICATE_IDENTITY;

final class IdentityWriteFailure {
    private IdentityWriteFailure() {}

    static RuntimeException translate(DataIntegrityViolationException failure) {
        // Hibernate extracts the constraint name. Never parse or return the raw
        // Oracle diagnostic, which can contain the user's national ID or phone.
        if (failure.getCause() instanceof ConstraintViolationException violation
                && violation.getErrorCode() == 1 && violation.getConstraintName() != null) {
            String name = violation.getConstraintName();
            return switch (name.substring(name.lastIndexOf('.') + 1)) {
                case "END_USER_USERNAME_UK", "USER_PROFILE_NATIONAL_ID_UK" ->
                        new IdentityException(DUPLICATE_IDENTITY);
                case "USER_CONTACT_VALUE_UK" -> new IdentityException(DUPLICATE_CONTACT);
                default -> failure;
            };
        }
        return failure;
    }
}
