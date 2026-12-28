package com.khesam.server.security.admin;

import com.khesam.access.api.MobileAccountReads;
import com.khesam.grants.api.GrantStore;
import com.khesam.grants.api.TokenLifecycle.Issued;
import com.khesam.server.security.authorization.TokenActivity;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.security.oauth2.core.*;
import org.springframework.security.oauth2.server.authorization.client.*;
import org.springframework.security.oauth2.server.authorization.settings.*;
import org.springframework.security.oauth2.server.resource.introspection.BadOpaqueTokenException;

import java.time.*;
import java.util.*;

import static com.khesam.clients.security.DezhbanRegisteredClients.*;
import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;

/** Isolate the admin boundary, including combinations our issuer would already reject. */
class SupportIntrospectorTest {
    private final UUID registration = UUID.randomUUID();
    private final Instant issued = Instant.parse("2026-03-03T09:07:00Z");
    private final TokenActivity activity = mock(TokenActivity.class);
    private final RegisteredClientRepository clients = mock(RegisteredClientRepository.class);
    private final SupportIntrospector admin = new SupportIntrospector(activity, clients, "panel");

    private void active(String method) {
        var proof = new GrantStore.Proof(UUID.randomUUID(), 1, 2, method, UUID.randomUUID(),
                UUID.randomUUID(), issued.minusSeconds(420), true);
        var access = new GrantStore.Access(UUID.randomUUID(), "key", issued, issued.plusSeconds(300));
        var row = new Issued(UUID.randomUUID(), registration, "panel", 3, "urn:dezhban:admin",
                Set.of(MobileAccountReads.SCOPE), proof, null, "https://panel.example/cb", access, true, true, null);
        when(activity.inspect("token", "urn:dezhban:admin")).thenReturn(Optional.of(row));
    }

    private RegisteredClient.Builder panel(long version) {
        return RegisteredClient.withId(registration.toString()).clientId("panel")
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("https://panel.example/cb").scope(MobileAccountReads.SCOPE)
                .tokenSettings(TokenSettings.builder().accessTokenTimeToLive(Duration.ofMinutes(5)).build())
                .clientSettings(ClientSettings.builder().setting(CATEGORY, "SOKAN").setting(REVISION, version).build());
    }

    @Test void reusedHardwareEvidenceMayPredateTheTokenLifetime() {
        active("HARDWARE_TOKEN");
        when(clients.findById(registration.toString())).thenReturn(panel(3).build());
        MobileAccountReads.Operator operator = admin.introspect("token").getAttribute("operator");
        assertThat(operator.authenticatedAt()).isEqualTo(issued.minusSeconds(420));
        assertThat(operator.readScope()).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {"PASSWORD", "DEVICE_BOUND", "WEBAUTHN", "CLIENT_CREDENTIALS"})
    void anotherProofCannotStandInForAnOperator(String method) {
        active(method);
        assertThatThrownBy(() -> admin.introspect("token")).isInstanceOf(BadOpaqueTokenException.class);
        verifyNoInteractions(clients);
    }

    @Test void changedRevisionExtraScopeOrRenewalCannotWidenTheSupportClient() {
        active("HARDWARE_TOKEN");
        for (var client : List.of(panel(4), panel(3).scope("accounts.read"),
                panel(3).authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN))) {
            when(clients.findById(registration.toString())).thenReturn(client.build());
            assertThatThrownBy(() -> admin.introspect("token")).isInstanceOf(BadOpaqueTokenException.class);
        }
    }
}
