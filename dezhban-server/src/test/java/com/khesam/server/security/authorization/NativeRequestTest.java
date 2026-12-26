package com.khesam.server.security.authorization;

import com.khesam.clients.api.*;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import java.util.*;
import static org.assertj.core.api.Assertions.*;

class NativeRequestTest {
    private static final String ZERO = "A".repeat(43);
    private static final UUID FLOW = new UUID(0, 1);

    private ClientPolicy client(long version, String audience) {
        return new ClientPolicy(new UUID(0, 2), "mobile", ClientCategory.FIRST_PARTY_MOBILE, audience, null,
                version, Set.of("https://example.org/return"), Set.of("a", "b"), true);
    }

    @Test void independentVersionTwoVectorAndContextBinding() {
        var p = client(9, "urn:api");
        var request = new NativeRequest("mobile", Set.of("b", "a"), null, null, null, ZERO);
        String issuer = "https://example.org";
        String vector = "E0omQNmyoBZcfs4etcK2gKhgsXLta2uaiPX_mmdmRVc";
        assertThat(request.commitment(issuer, FLOW, ZERO, p)).isEqualTo(vector);
        assertThat(request.commitment(issuer, FLOW, ZERO, client(10, "urn:api"))).isNotEqualTo(vector);
        assertThat(request.commitment(issuer, FLOW, ZERO, client(9, "urn:other"))).isNotEqualTo(vector);
        assertThat(request.commitment(issuer, UUID.randomUUID(), ZERO, p)).isNotEqualTo(vector);
        assertThat(request.commitment("https://other.example", FLOW, ZERO, p)).isNotEqualTo(vector);
        var other = new NativeRequest("mobile", Set.of("a", "b"), null, null, null, "B" + ZERO.substring(1));
        assertThat(other.commitment(issuer, FLOW, ZERO, p)).isNotEqualTo(vector);
    }

    @Test void rejectMixedFieldsAliasesAndRepeatedScopes() {
        var request = new MockHttpServletRequest();
        request.addParameter("client_id", "mobile");
        request.addParameter("scope", "read read");
        request.addParameter("device_handle", ZERO);
        assertThatThrownBy(() -> NativeForm.read(request, "prepare")).isInstanceOf(IllegalArgumentException.class);
        request.setParameter("scope", "read write");
        assertThat(NativeForm.read(request, "prepare").request().scopes()).containsExactlyInAnyOrder("read","write");
        request.addParameter("state_digest", ZERO);
        assertThatThrownBy(() -> NativeForm.read(request, "prepare")).isInstanceOf(IllegalArgumentException.class);
        request.removeParameter("state_digest");
        request.addParameter("client_id", "mobile");
        assertThatThrownBy(() -> NativeForm.read(request, "prepare")).isInstanceOf(IllegalArgumentException.class);
    }
}
