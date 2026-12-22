package com.khesam.authentication.security.webauthn;

import com.khesam.authentication.api.WebAuthn;
import com.khesam.authentication.api.WebAuthnPrincipal;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.core.authority.FactorGrantedAuthority;

import java.util.List;

public final class DeviceAuthentication extends AbstractAuthenticationToken {
    private final WebAuthnPrincipal principal;
    private WebAuthn.Assertion assertion;
    private byte[] binding;

    public DeviceAuthentication(WebAuthn.Assertion assertion, byte[] binding) {
        super(List.of());
        this.assertion = assertion;
        this.binding = binding;
        this.principal = null;
    }

    private DeviceAuthentication(WebAuthnPrincipal proof) {
        super(List.of(FactorGrantedAuthority.withAuthority(FactorGrantedAuthority.WEBAUTHN_AUTHORITY)
                .issuedAt(proof.authenticatedAt()).build()));
        this.principal = proof;
        super.setAuthenticated(true);
    }

    public static DeviceAuthentication authenticated(WebAuthnPrincipal proof) {
        return new DeviceAuthentication(proof);
    }

    @Override public void setAuthenticated(boolean authenticated) {
        if (authenticated) throw new IllegalArgumentException("Provider proof required");
        super.setAuthenticated(false);
    }

    @Override public WebAuthnPrincipal getPrincipal() { return principal; }
    @Override public WebAuthn.Assertion getCredentials() { return assertion; }
    byte[] binding() { return binding; }

    @Override public void eraseCredentials() {
        super.eraseCredentials();
        assertion = null;
        binding = null;
    }
}
