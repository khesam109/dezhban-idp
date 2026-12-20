package com.khesam.importer;

import com.khesam.authentication.security.encoding.PasswordHashes;
import com.khesam.identity.api.ContactType;
import com.khesam.identity.api.IdentityException;
import com.khesam.identity.api.PersonalDetails;
import com.khesam.identity.api.VerifiedMobileIdentity;
import com.khesam.identity.domain.IdentityPolicy;
import org.springframework.stereotype.Component;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;

import java.time.*;
import java.util.Set;

import static com.khesam.importer.RowPolicy.Reason.*;
import static com.khesam.importer.Snapshot.*;

@Component
final class RowPolicy {
    enum Reason {
        SOKAN_ACCOUNT, SERVICE_ACCOUNT, INVALID_SOURCE_ID, UNKNOWN_ACCOUNT_TYPE,
        INVALID_PROFILE, MISSING_EVIDENCE, IDENTITY_CONFLICT, UNSUPPORTED_PASSWORD,
        AMBIGUOUS_PASSWORD, MISSING_PASSWORD, RESTRICTED_ACCOUNT, UNKNOWN_RESTRICTIONS, SOURCE_CONFLICT;

        String outcome() {
            return this == SOKAN_ACCOUNT || this == SERVICE_ACCOUNT ? "EXCLUDED" : "QUARANTINED";
        }
    }

    record Candidate(String id, VerifiedMobileIdentity identity, String verifier, Instant setAt, Reason reason) {
        @Override public String toString() { return "Candidate[redacted]"; }
    }

    private final PasswordHashes passwords;

    RowPolicy(PasswordHashes passwords) {
        this.passwords = passwords;
    }

    private static Candidate rejected(String id, Reason reason) {
        return new Candidate(id, null, null, null, reason);
    }

    Candidate inspect(JsonNode user, JsonNode evidence, Instant frozenAt) {
        String id = text(user, "id");
        if (!validId(id, 255)) return rejected(null, INVALID_SOURCE_ID);
        String type = text(evidence, "type");
        if (user.hasNonNull("serviceAccountClientId") || "SERVICE_ACCOUNT".equals(type)) {
            return rejected(id, SERVICE_ACCOUNT);
        }
        if ("SOKAN_USER".equals(type)) return rejected(id, SOKAN_ACCOUNT);
        if (!"MOBILE_USER".equals(type)) return rejected(id, UNKNOWN_ACCOUNT_TYPE);

        // Keycloak's exported enabled flag cannot attest to lockout, password age
        // or realm-level MFA. Require an independent frozen policy decision as well.
        var enabled = user.path("enabled");
        var actions = user.path("requiredActions");
        String state = text(evidence, "restrictions");
        if (enabled.isBoolean() && !enabled.booleanValue() || actions.isArray() && !actions.isEmpty()
                || "RESTRICTED".equals(state) || user.hasNonNull("federationLink")
                || user.path("totp").booleanValue(false)) return rejected(id, RESTRICTED_ACCOUNT);
        if (!enabled.isBoolean() || !actions.isArray() || !"CLEAR".equals(state)
                || user.hasNonNull("totp") && !user.path("totp").isBoolean()) {
            return rejected(id, UNKNOWN_RESTRICTIONS);
        }

        // Trust the separately attested identity, never editable account attributes.
        Instant identityAt;
        Instant phoneAt;
        try {
            identityAt = verified(evidence, "identityVerifiedAt", frozenAt);
            phoneAt = verified(evidence, "mobileVerifiedAt", frozenAt);
        } catch (DateTimeException | IdentityException invalid) {
            return rejected(id, MISSING_EVIDENCE);
        }
        VerifiedMobileIdentity identity;
        try {
            String nationalId = text(evidence, "nationalId");
            IdentityPolicy.mobileUsername(nationalId);
            String birth = text(evidence, "birthDate");
            if (birth == null || !birth.matches("[0-9]{4}-[0-9]{2}-[0-9]{2}") || birth.startsWith("0000")) {
                return rejected(id, INVALID_PROFILE);
            }
            var details = IdentityPolicy.details(new PersonalDetails(text(evidence, "firstName"),
                    text(evidence, "lastName"), LocalDate.parse(birth)), LocalDate.ofInstant(frozenAt, ZoneOffset.UTC));
            identity = new VerifiedMobileIdentity(nationalId, details,
                    IdentityPolicy.contact(ContactType.MOBILE, text(evidence, "mobile")), identityAt, phoneAt);
        } catch (DateTimeException | IdentityException invalid) {
            return rejected(id, INVALID_PROFILE);
        }

        var credentials = user.path("credentials");
        if (!credentials.isArray()) return rejected(id, MISSING_PASSWORD);
        JsonNode current = null;
        for (var entry : credentials) {
            if ("password-history".equals(text(entry, "type"))) continue;
            // Do not turn a second factor or an unknown mechanism into password-only access.
            if (!"password".equals(text(entry, "type"))) return rejected(id, RESTRICTED_ACCOUNT);
            if (current != null) return rejected(id, AMBIGUOUS_PASSWORD);
            current = entry;
        }
        if (current == null) return rejected(id, MISSING_PASSWORD);
        if (current.hasNonNull("temporary") && (!current.path("temporary").isBoolean()
                || current.path("temporary").booleanValue())) return rejected(id, RESTRICTED_ACCOUNT);
        try {
            Instant setAt = null;
            if (current.hasNonNull("createdDate")) {
                var date = current.path("createdDate");
                require(date.isIntegralNumber() && date.canConvertToLong() && date.longValue() > 0);
                setAt = Instant.ofEpochMilli(date.longValue());
                require(!setAt.isAfter(frozenAt));
            }
            return new Candidate(id, identity, verifier(current), setAt, null);
        } catch (JacksonException | IllegalArgumentException invalid) {
            return rejected(id, UNSUPPORTED_PASSWORD);
        }
    }

    private static Instant verified(JsonNode evidence, String key, Instant frozenAt) {
        String value = text(evidence, key);
        return IdentityPolicy.evidence(value == null ? null : Instant.parse(value), frozenAt);
    }

    private String verifier(JsonNode credential) {
        var params = fields(credential, "credentialData", Set.of("algorithm", "hashIterations", "additionalParameters"));
        var secret = fields(credential, "secretData", Set.of("salt", "value", "additionalParameters"));
        String algorithm = text(params, "algorithm");
        require("pbkdf2-sha512".equals(algorithm) || "pbkdf2-sha256".equals(algorithm));
        var iterations = params.path("hashIterations");
        require(iterations.isIntegralNumber() && iterations.canConvertToInt());
        String salt = text(secret, "salt");
        String value = text(secret, "value");
        require(salt != null && value != null && !salt.contains("$") && !value.contains("$"));
        String encoded = "{kc-" + algorithm + "-v1}" + iterations.intValue() + "$" + salt + "$" + value;
        // The same allowlist and canonical Base64 rules must apply at login and import.
        require(passwords.supported(encoded));
        return encoded;
    }

    private static JsonNode fields(JsonNode credential, String key, Set<String> allowed) {
        String body = text(credential, key);
        require(body != null && body.length() <= 2048);
        var node = JSON.readTree(body);
        require(node.isObject() && allowed.containsAll(node.propertyNames()));
        var extra = node.path("additionalParameters");
        require(extra.isMissingNode() || extra.isObject() && extra.isEmpty());
        return node;
    }
}
