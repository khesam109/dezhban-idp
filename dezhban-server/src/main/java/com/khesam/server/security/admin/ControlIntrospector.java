package com.khesam.server.security.admin;

import com.khesam.access.api.AccountChanges;
import com.khesam.server.security.authorization.TokenActivity;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.core.*;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.resource.introspection.*;

import java.util.*;

public record ControlIntrospector(TokenActivity activity, RegisteredClientRepository clients,
                                  String clientId, String scope) implements OpaqueTokenIntrospector {
    public static final String AUTHORITY = "SCOPE_" + AccountChanges.SCOPE;

    public ControlIntrospector(TokenActivity activity, RegisteredClientRepository clients, String clientId) {
        this(activity, clients, clientId, AccountChanges.SCOPE);
    }

    @Override
    public OAuth2AuthenticatedPrincipal introspect(String token) {
        try {
            var evidence = activity.inspectHardware(token, "urn:dezhban:admin", clientId, scope)
                    .orElseThrow(() -> new BadOpaqueTokenException("Inactive support proof"));
            var row = evidence.row();
            SupportIntrospector.requireRegistration(clients, clientId, row, scope);
            return new DefaultOAuth2AuthenticatedPrincipal(row.proof().subject().toString(),
                    Map.of("control", evidence, "iat", row.token().issued(), "exp", row.token().expires()),
                    List.of(new SimpleGrantedAuthority("SCOPE_" + scope)));
        } catch (BadOpaqueTokenException invalid) {
            throw invalid;
        } catch (RuntimeException unavailable) {
            throw new OAuth2IntrospectionException("Token status unavailable", unavailable);
        }
    }
}
