package com.khesam.server.security.browser;

import com.khesam.access.api.AccessPolicy;
import com.khesam.access.api.EffectiveAccess;
import com.khesam.authentication.api.BrowserPrincipal;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;
import org.springframework.stereotype.Component;

/** Combines live evidence with live entitlements. Endpoint-specific factor requirements still apply. */
@Component
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
public final class BrowserAccess {
    private final SessionEvidenceGuard evidence;
    private final AccessPolicy policy;

    public BrowserAccess(SessionEvidenceGuard evidence, AccessPolicy policy) {
        this.evidence = evidence;
        this.policy = policy;
    }

    public EffectiveAccess current(Authentication authentication) {
        if (authentication == null || !(authentication.getPrincipal() instanceof BrowserPrincipal proof)
                || !evidence.accepts(authentication)) {
            return EffectiveAccess.NONE;
        }
        // IDs come from the server-created proof. Never take the target subject from a request parameter.
        return policy.evaluate(proof.userId(), proof.subject(), proof.authenticatedAt());
    }

    /** The route owner supplies the exact permission. A scope name or factor authority cannot satisfy it. */
    public AuthorizationManager<RequestAuthorizationContext> requires(String permission) {
        if (permission == null || permission.isBlank()) throw new IllegalArgumentException("Permission required");
        return (authentication, request) ->
                new AuthorizationDecision(current(authentication.get()).permissions().contains(permission));
    }
}
