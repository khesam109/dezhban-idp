package com.khesam.identity.api;

import java.time.LocalDate;

public record PersonalDetails(String firstName, String lastName, LocalDate birthDate) {
    @Override
    public String toString() {
        return "PersonalDetails[redacted]";
    }
}
