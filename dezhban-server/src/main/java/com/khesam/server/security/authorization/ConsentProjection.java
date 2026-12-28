package com.khesam.server.security.authorization;

import com.khesam.grants.api.ConsentStore.Approval;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsent;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService;

/** Visible only to a single SAS provider invocation. Never accumulates past approvals. */
final class ConsentProjection implements OAuth2AuthorizationConsentService {
    private final OAuth2AuthorizationConsent consent;

    ConsentProjection(Approval approval) {
        var pair = approval.request().pair();
        var builder = OAuth2AuthorizationConsent.withId(pair.registration().toString(), pair.subject().toString());
        approval.selected().forEach(builder::scope);
        consent = builder.build();
    }

    @Override public OAuth2AuthorizationConsent findById(String registration, String principal) {
        if (!consent.getRegisteredClientId().equals(registration) || !consent.getPrincipalName().equals(principal))
            throw new IllegalStateException("Unexpected consent lookup");
        return consent;
    }

    @Override public void save(OAuth2AuthorizationConsent value) { throw new UnsupportedOperationException(); }
    @Override public void remove(OAuth2AuthorizationConsent value) { throw new UnsupportedOperationException(); }
}
