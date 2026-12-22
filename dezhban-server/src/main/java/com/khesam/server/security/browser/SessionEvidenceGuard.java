package com.khesam.server.security.browser;

import com.khesam.authentication.api.*;
import com.khesam.identity.api.AccountType;
import com.khesam.identity.api.Accounts;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.stereotype.Component;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;

import java.time.Clock;

@Component
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
public final class SessionEvidenceGuard {
    private final Accounts accounts;
    private final Authenticators registrations;
    private final BrowserPolicy policy;
    private final Clock clock;

    public SessionEvidenceGuard(Accounts accounts, Authenticators registrations, BrowserPolicy policy, Clock clock) {
        this.accounts = accounts;
        this.registrations = registrations;
        this.policy = policy;
        this.clock = clock;
    }

    private WebAuthn devices;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    void devices(WebAuthn devices) { this.devices = devices; }

    boolean accepts(Authentication auth) {
        if (!auth.isAuthenticated() || !(auth.getPrincipal() instanceof MobilePrincipal proof)) return false;
        String required = proof instanceof PasswordPrincipal ? FactorGrantedAuthority.PASSWORD_AUTHORITY
                : FactorGrantedAuthority.WEBAUTHN_AUTHORITY;
        if (auth.getAuthorities().stream().noneMatch(a -> required.equals(a.getAuthority()))) return false;
        if (proof instanceof WebAuthnPrincipal && (devices == null || !devices.trusted(proof.authenticatorId()))) {
            return false;
        }
        var now = clock.instant();
        if (proof.authenticatedAt().isAfter(now) || !now.isBefore(proof.authenticatedAt().plus(policy.absolute()))) {
            return false;
        }
        var account = accounts.findById(proof.userId()).orElse(null);
        if (account == null || account.type() != AccountType.MOBILE_USER || !account.subject().equals(proof.subject())
                || !account.acceptsEvidenceAt(proof.authenticatedAt())) return false;
        // A later guessing lockout does not invalidate a previously accepted login.
        return registrations.list(account.id()).stream().anyMatch(row -> row.id() == proof.authenticatorId()
                && row.userId() == account.id() && row.userType() == account.type()
                && row.method() == proof.method() && row.status() == AuthenticatorStatus.ACTIVE);
    }
}
