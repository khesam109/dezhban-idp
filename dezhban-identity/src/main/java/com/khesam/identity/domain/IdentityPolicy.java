package com.khesam.identity.domain;

import com.khesam.identity.api.ContactType;
import com.khesam.identity.api.IdentityException;
import com.khesam.identity.api.PersonalDetails;

import java.time.Instant;
import java.time.LocalDate;
import java.time.temporal.ChronoUnit;
import java.util.Locale;

import static com.khesam.identity.api.IdentityException.Reason.*;

/** Account and identifier rules have no dependency on servlet, persistence or security APIs. */
public final class IdentityPolicy {

    private IdentityPolicy() {}

    public static String username(String raw) {
        if (raw == null) throw new IdentityException(INVALID_IDENTITY);
        return text(raw.strip().toLowerCase(Locale.ROOT), 100);
    }

    public static String mobileUsername(String nationalId) {
        if (nationalId == null || !nationalId.matches("[0-9]{10}")) {
            throw new IdentityException(INVALID_IDENTITY);
        }
        // This mapping may change without changing the representation of national ID.
        return username(nationalId);
    }

    public static PersonalDetails details(PersonalDetails input, LocalDate today) {
        if (input == null || input.birthDate() == null || input.birthDate().isAfter(today)) {
            throw new IdentityException(INVALID_IDENTITY);
        }
        return new PersonalDetails(text(input.firstName(), 100), text(input.lastName(), 150), input.birthDate());
    }

    private static String text(String raw, int limit) {
        if (raw == null || raw.isBlank() || raw.codePoints().anyMatch(Character::isISOControl)) {
            throw new IdentityException(INVALID_IDENTITY);
        }
        String value = raw.strip();
        if (value.codePointCount(0, value.length()) > limit) throw new IdentityException(INVALID_IDENTITY);
        return value;
    }

    public static String contact(ContactType type, String raw) {
        if (type == null || raw == null) throw new IdentityException(INVALID_CONTACT);
        String value = raw.strip();
        if (type == ContactType.MOBILE) {
            // Accept only canonical international input. Guessing a country could bind the wrong number.
            if (!value.matches("\\+[1-9][0-9]{1,14}")) throw new IdentityException(INVALID_CONTACT);
            return value;
        }
        if (value.length() > 320 || !value.matches("[^@\\s\\p{Cntrl}]+@[^@\\s\\p{Cntrl}]+")) {
            throw new IdentityException(INVALID_CONTACT);
        }
        int at = value.indexOf('@');
        return value.substring(0, at) + value.substring(at).toLowerCase(Locale.ROOT);
    }

    public static Instant evidence(Instant time, Instant now) {
        if (time == null || time.isAfter(now)) throw new IdentityException(MISSING_VERIFICATION);
        return time.truncatedTo(ChronoUnit.MICROS);
    }

    public static void checkVersion(long current, long expected) {
        if (current != expected) throw new IdentityException(STALE_VERSION);
    }
}
