package com.khesam.server.security.admin;

import com.khesam.access.api.MobileAccountReads;
import com.khesam.access.api.MobileAccountReads.Operator;
import com.khesam.server.security.authorization.TokenActivity;
import com.khesam.grants.api.TokenLifecycle.Issued;
import org.springframework.security.oauth2.core.*;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.resource.introspection.*;

import java.time.Duration;
import java.util.*;

import static com.khesam.clients.security.DezhbanRegisteredClients.*;

/** The same live check as online introspection, without an HTTP call to our own issuer. */
public record SupportIntrospector(TokenActivity activity, RegisteredClientRepository clients,
                                  String clientId) implements OpaqueTokenIntrospector {
    public static final String PROFILE =
            "hardware & authorization-code & token-lifecycle & !authorization-lab & !migrate & !hardware-provision";

    @Override
    public OAuth2AuthenticatedPrincipal introspect(String token) {
        try {
            var row = activity.inspect(token, "urn:dezhban:admin")
                    .filter(r -> clientId.equals(r.client()) && "HARDWARE_TOKEN".equals(r.proof().method()))
                    .orElseThrow(() -> new BadOpaqueTokenException("Inactive token"));
            requireRegistration(clients, clientId, row, MobileAccountReads.SCOPE);
            var p = row.proof();
            var actor = new Operator(p.user(), p.subject(), p.authenticatedAt(), row.registration(), row.client(),
                    row.revision(), row.grant(), row.token().jti(), row.scopes().contains(MobileAccountReads.SCOPE));
            // An authenticated principal may still be denied. The lookup transaction owns that decision and audit.
            return new DefaultOAuth2AuthenticatedPrincipal(p.subject().toString(), Map.of(
                    "operator", actor, "iat", row.token().issued(), "exp", row.token().expires()), List.of());
        } catch (BadOpaqueTokenException invalid) {
            throw invalid;
        } catch (RuntimeException unavailable) {
            throw new OAuth2IntrospectionException("Token status unavailable", unavailable);
        }
    }

    static void requireRegistration(RegisteredClientRepository clients, String clientId, Issued row, String scope) {
        var client = clients.findById(row.registration().toString());
        // Reuse normal Sokan session lifetime. A new registration revision still invalidates old tokens.
        if (client == null || !clientId.equals(client.getClientId())
                || !Long.valueOf(row.revision()).equals(client.getClientSettings().getSetting(REVISION))
                || !"SOKAN".equals(client.getClientSettings().getSetting(CATEGORY))
                || !client.getClientAuthenticationMethods().equals(Set.of(ClientAuthenticationMethod.CLIENT_SECRET_BASIC))
                || !client.getAuthorizationGrantTypes().equals(Set.of(AuthorizationGrantType.AUTHORIZATION_CODE))
                || !client.getScopes().equals(Set.of(scope))
                || client.getTokenSettings().getAccessTokenTimeToLive().compareTo(Duration.ofMinutes(5)) > 0) {
            throw new BadOpaqueTokenException("Invalid registration");
        }
    }
}
