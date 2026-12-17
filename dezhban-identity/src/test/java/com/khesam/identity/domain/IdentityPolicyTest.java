package com.khesam.identity.domain;

import com.khesam.identity.api.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

import java.time.Instant;
import java.time.LocalDate;
import java.util.UUID;

import static org.assertj.core.api.Assertions.*;

class IdentityPolicyTest {
    private static final LocalDate TODAY = LocalDate.of(2026, 12, 15);
    private static final Instant NOW = Instant.parse("2026-12-15T00:00:00Z");

    @Test
    void usernameRulesAreSeparateFromNationalIdRules() {
        assertThat(IdentityPolicy.mobileUsername("0123456789")).isEqualTo("0123456789");
        assertThat(IdentityPolicy.username(" Admin123 ")).isEqualTo("admin123");
        assertThat(IdentityPolicy.username("Future-Name")).isEqualTo("future-name");
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"123", "12345678901", "123456789X", "۰۱۲۳۴۵۶۷۸۹", "0123456789 "})
    void nationalIdHasTenAsciiDigits(String value) {
        assertThatThrownBy(() -> IdentityPolicy.mobileUsername(value)).isInstanceOf(IdentityException.class);
    }

    @Test
    void rejectInvalidNamesAndFutureBirthDates() {
        assertThatThrownBy(() -> IdentityPolicy.details(new PersonalDetails(" ", "B", TODAY), TODAY))
                .isInstanceOf(IdentityException.class);
        assertThatThrownBy(() -> IdentityPolicy.details(new PersonalDetails("A", "B", TODAY.plusDays(1)), TODAY))
                .isInstanceOf(IdentityException.class);
        assertThat(IdentityPolicy.details(new PersonalDetails(" علی ", "آزمایشی", TODAY), TODAY).firstName())
                .isEqualTo("علی");
    }

    @Test
    void contactNormalizationNeverInfersACountryOrChangesTheEmailLocalPart() {
        assertThat(IdentityPolicy.contact(ContactType.EMAIL, "User@EXAMPLE.ORG")).isEqualTo("User@example.org");
        assertThatThrownBy(() -> IdentityPolicy.contact(ContactType.MOBILE, "001234"))
                .isInstanceOf(IdentityException.class);
    }

    @Test
    void cutoffIsInclusiveButSuspensionIsUnconditional() {
        var subject = UUID.randomUUID();
        var view = new AccountView(1, subject, AccountType.MOBILE_USER, true, NOW, 1);
        assertThat(view.acceptsEvidenceAt(NOW.minusNanos(1))).isFalse();
        assertThat(view.acceptsEvidenceAt(NOW)).isTrue();
        assertThat(new AccountView(1, subject, AccountType.MOBILE_USER, false, null, 2)
                .acceptsEvidenceAt(NOW)).isFalse();
        assertThatThrownBy(() -> IdentityPolicy.evidence(NOW.plusSeconds(1), NOW))
                .isInstanceOf(IdentityException.class);
    }

    @Test
    void sensitiveRecordsDoNotExposeInputInDiagnostics() {
        var input = new VerifiedMobileIdentity("0123456789", new PersonalDetails("A", "B", TODAY),
                "+12025550101", NOW, NOW);
        assertThat(input.toString()).doesNotContain(input.nationalId(), input.mobile());
    }
}
