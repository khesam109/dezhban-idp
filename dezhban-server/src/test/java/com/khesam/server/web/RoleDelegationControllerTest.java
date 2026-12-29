package com.khesam.server.web;

import org.junit.jupiter.api.Test;

import java.util.*;

import static org.assertj.core.api.Assertions.*;

class RoleDelegationControllerTest {
    private final Map<String, String[]> fields = new HashMap<>();

    RoleDelegationControllerTest() {
        fields.put("subject", new String[]{UUID.randomUUID().toString()});
        fields.put("command", new String[]{UUID.randomUUID().toString()});
        fields.put("role", new String[]{"BASIC_1"});
        fields.put("action", new String[]{"GRANT"});
        fields.put("reason", new String[]{"ACCESS_APPROVED"});
        fields.put("version", new String[]{"9007199254740993"});
    }

    private void invalid(String key, String... values) {
        var before = fields.put(key, values);
        assertThatIllegalArgumentException().isThrownBy(() -> RoleDelegationController.parse(fields));
        if (before == null) fields.remove(key);
        else fields.put(key, before);
    }

    @Test void grantRequiresExactFieldsAndCanonicalIdentifiers() {
        var grant = RoleDelegationController.parse(fields);
        assertThat(grant.expectedVersion()).isEqualTo(9007199254740993L);
        assertThat(grant.expectedAssignment()).isNull();
        invalid("assignment", "1");
        invalid("actor", UUID.randomUUID().toString());
        invalid("subject", "1-1-1-1-1");
        invalid("version", "01");
        invalid("version", "9223372036854775808");
        invalid("reason", "SECURITY_REVIEW");
        invalid("role", "BASIC", "BASIC");
        invalid("role", "A".repeat(129));
        invalid("role", "basic");
    }

    @Test void revokeBindsAPositiveAssignmentAndRemovalReason() {
        fields.put("action", new String[]{"REVOKE"});
        fields.put("reason", new String[]{"ACCESS_REMOVED"});
        assertThatIllegalArgumentException().isThrownBy(() -> RoleDelegationController.parse(fields));
        invalid("assignment", "0");
        invalid("assignment", "-1");
        fields.put("assignment", new String[]{"9223372036854775807"});
        assertThat(RoleDelegationController.parse(fields).expectedAssignment()).isEqualTo(Long.MAX_VALUE);
        invalid("reason", "ACCESS_APPROVED");
        invalid("action", "GRANT");
    }
}
