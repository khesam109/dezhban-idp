package com.khesam.server.web;

import org.junit.jupiter.api.Test;

import java.util.*;

import static org.assertj.core.api.Assertions.*;

class ClientAdministrationControllerTest {
    private final Map<String,String[]> form = new HashMap<>();

    ClientAdministrationControllerTest() {
        Map.of("action","CREATE", "clientId","app", "command", UUID.randomUUID().toString(),
                "version","0", "category","FIRST_PARTY_MOBILE", "name","Mobile", "audience","urn:test",
                "tokenSeconds","300", "codeSeconds","90", "consent","true")
                .forEach((key, value) -> form.put(key, new String[]{value}));
        form.put("redirect", new String[]{"https://app.example.org/cb"});
        form.put("scope", new String[]{"read", "write"});
    }

    @Test void acceptsOnlyExplicitCollectionsAndNoSensitiveSettings() {
        var parsed = ClientAdministrationController.parse(form);
        assertThat(parsed.profile().scopes()).containsExactlyInAnyOrder("read", "write");
        for (var field : List.of("actor", "secret", "secretHash", "grant", "target", "method")) {
            form.put(field, new String[]{"x"});
            assertThatIllegalArgumentException().isThrownBy(() -> ClientAdministrationController.parse(form));
            form.remove(field);
        }
        form.put("scope", new String[]{"read","read"});
        assertThatIllegalArgumentException().isThrownBy(() -> ClientAdministrationController.parse(form));
    }

    @Test void rejectsAmbiguousFieldsAndPublicCredentialExpiry() {
        form.put("version", new String[]{"0", "0"});
        assertThatIllegalArgumentException().isThrownBy(() -> ClientAdministrationController.parse(form));
        form.put("version", new String[]{"0"});
        form.put("secretExpiresAt", new String[]{"2030-01-01T00:00:00Z"});
        assertThatIllegalArgumentException().isThrownBy(() -> ClientAdministrationController.parse(form));
    }
}
