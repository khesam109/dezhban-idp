package com.khesam.server.security.authorization;

import com.khesam.server.security.browser.AuthorizationFlow;
import com.khesam.authentication.api.*;
import com.khesam.clients.api.ClientPolicy;
import com.khesam.clients.api.ClientRegistry;
import com.khesam.server.security.browser.BrowserAccess;
import org.springframework.security.core.Authentication;

import java.time.Clock;

import static com.khesam.clients.api.ClientPolicy.Proof.*;

/** A local policy decision carries no authority to mint a code, issue a token or enroll a phone. */
public final class DelegationDecision {
    private final ClientRegistry clients;
    private final BrowserAccess access;
    private final Clock clock;

    public DelegationDecision(ClientRegistry clients, BrowserAccess access, Clock clock) {
        this.clients = clients;
        this.access = access;
        this.clock = clock;
    }

    public boolean current(AuthorizationFlow flow) {
        return clients.active(flow.clientId()).filter(p -> flow.current(p, clock.instant())).isPresent();
    }

    public boolean permits(AuthorizationFlow flow, Authentication authentication) {
        return permits(flow, authentication, null);
    }

    boolean permits(AuthorizationFlow flow, Authentication authentication, String expectedAudience) {
        if (authentication == null || !(authentication.getPrincipal() instanceof BrowserPrincipal principal)) return false;
        ClientPolicy.Proof proof = switch (principal) {
            case PasswordPrincipal p -> MOBILE_PASSWORD;
            case WebAuthnPrincipal p -> MOBILE_WEBAUTHN;
            case HardwarePrincipal p -> SOKAN_HARDWARE;
        };
        // BrowserAccess checks live factor evidence, account cutoff and effective permissions.
        // Read the client again after potentially slow hardware certificate verification.
        var user = access.current(authentication);
        return clients.active(flow.clientId()).filter(p -> flow.current(p, clock.instant())
                && (expectedAudience == null || p.audience().equals(expectedAudience))
                && p.acceptsEvidenceAt(principal.authenticatedAt())
                && p.permitsDelegation(proof, flow.redirect(), flow.scopes(), user)).isPresent();
    }
}
