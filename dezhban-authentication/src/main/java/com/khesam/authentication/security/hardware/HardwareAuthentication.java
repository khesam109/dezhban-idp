package com.khesam.authentication.security.hardware;

import com.khesam.authentication.api.HardwareTokens;
import com.khesam.authentication.api.HardwarePrincipal;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.core.authority.FactorGrantedAuthority;

import java.util.List;

public final class HardwareAuthentication extends AbstractAuthenticationToken {
    public static final String FACTOR = "FACTOR_HARDWARE_TOKEN";
    private final HardwarePrincipal principal;
    private HardwareTokens.Submission assertion;
    private byte[] binding;

    public HardwareAuthentication(HardwareTokens.Submission assertion, byte[] binding) {
        super(List.of());
        this.assertion = assertion;
        this.binding = binding;
        this.principal = null;
    }

    private HardwareAuthentication(HardwarePrincipal proof) {
        super(List.of(FactorGrantedAuthority.withAuthority(FACTOR)
                .issuedAt(proof.authenticatedAt()).build()));
        this.principal = proof;
        super.setAuthenticated(true);
    }

    public static HardwareAuthentication authenticated(HardwarePrincipal proof) {
        return new HardwareAuthentication(proof);
    }

    @Override public void setAuthenticated(boolean authenticated) {
        if (authenticated) throw new IllegalArgumentException("Provider proof required");
        super.setAuthenticated(false);
    }

    @Override public HardwarePrincipal getPrincipal() { return principal; }
    @Override public HardwareTokens.Submission getCredentials() { return assertion; }
    byte[] binding() { return binding; }

    @Override public void eraseCredentials() {
        super.eraseCredentials();
        assertion = null;
        binding = null;
    }
}
