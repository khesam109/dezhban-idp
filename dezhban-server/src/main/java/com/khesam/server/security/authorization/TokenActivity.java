package com.khesam.server.security.authorization;

import com.khesam.access.api.AccessPolicy;
import com.khesam.authentication.api.*;
import com.khesam.clients.api.*;
import com.khesam.grants.api.TokenLifecycle;
import com.khesam.grants.api.TokenLifecycle.Issued;
import com.khesam.identity.api.*;
import org.springframework.beans.factory.ObjectProvider;

import java.time.Clock;
import java.util.Optional;
import static com.khesam.clients.api.ClientPolicy.Proof.*;

/** A bearer check has no browser session, browser idle timeout or authorization code deadline. */
public final class TokenActivity {
    private final AccessTokenVerifier verifier;
    private final TokenLifecycle tokens;
    private final ClientRegistry clients;
    private final Accounts accounts;
    private final Authenticators factors;
    private final AccessPolicy permissions;
    private final ObjectProvider<HardwareTokens> hardware;
    private final ObjectProvider<WebAuthn> webAuthn;
    private final ObjectProvider<InstallationVerifier> installations;
    private final DeviceBound devices;
    private final Clock clock;

    public TokenActivity(AccessTokenVerifier verifier, TokenLifecycle tokens, ClientRegistry clients, Accounts accounts,
                         Authenticators factors, AccessPolicy permissions, ObjectProvider<HardwareTokens> hardware,
                         ObjectProvider<WebAuthn> webAuthn, ObjectProvider<InstallationVerifier> installations,
                         DeviceBound devices, Clock clock) {
        this.verifier = verifier;
        this.tokens = tokens;
        this.clients = clients;
        this.accounts = accounts;
        this.factors = factors;
        this.permissions = permissions;
        this.hardware = hardware;
        this.webAuthn = webAuthn;
        this.installations = installations;
        this.devices = devices;
        this.clock = clock;
    }

    public Optional<Issued> inspect(String compact, String audience) {
        return verifier.find(compact, audience).filter(Issued::familyValid).filter(Issued::consentValid).filter(this::trusted).filter(this::permitted)
                // No transaction spans remote certificate checks. Read again after the slow path.
                .filter(row -> tokens.find(row.token().jti()).filter(row::equals).isPresent()
                        && clock.instant().isBefore(row.token().expires()));
    }

    private boolean trusted(Issued row) {
        var proof = row.proof();
        if (row.binding() != null) {
            var b = row.binding();
            if (!new InstallationVerifier.Policy(b.profile(), b.policy()).equals(required(installations).current(row.registration())))
                return false;
        }
        return switch (proof.method()) {
            case "PASSWORD" -> true;
            case "WEBAUTHN" -> required(webAuthn).trusted(proof.authenticator());
            case "HARDWARE_TOKEN" -> required(hardware).currentForIntrospection(new HardwarePrincipal(
                    proof.subject(), proof.user(), proof.authenticator(), proof.authenticatedAt(),
                    proof.attempt(), proof.correlation()));
            case "DEVICE_BOUND" -> {
                var policy = required(installations).current(row.registration());
                yield policy != null && devices.trusted(proof.authenticator(), row.registration(),
                        policy.profile(), policy.version());
            }
            default -> false;
        };
    }

    private static <T> T required(ObjectProvider<T> services) {
        var service = services.getIfAvailable();
        if (service == null) throw new IllegalStateException("Required trust provider unavailable");
        return service;
    }

    private boolean permitted(Issued row) {
        var p = row.proof();
        var account = accounts.findById(p.user()).orElse(null);
        var type = p.method().equals("HARDWARE_TOKEN") ? AccountType.SOKAN_USER : AccountType.MOBILE_USER;
        if (account == null || account.type() != type || !account.subject().equals(p.subject())
                || !account.acceptsEvidenceAt(p.authenticatedAt())) return false;
        var client = clients.active(row.client()).orElse(null);
        if (client == null || !client.id().equals(row.registration()) || client.version() != row.revision()
                || !client.audience().equals(row.audience()) || !client.acceptsEvidenceAt(p.authenticatedAt())) return false;
        if ((client.category() == ClientCategory.FIRST_PARTY_MOBILE && client.refresh() != null)
                != (row.binding() != null)) return false;
        if (factors.list(p.user()).stream().noneMatch(f -> f.id() == p.authenticator() && f.userId() == p.user()
                && f.userType() == type && f.status() == AuthenticatorStatus.ACTIVE && f.method().name().equals(p.method())
                && (row.deviceVersion() == null || f.version() == row.deviceVersion()))) return false;
        var effective = permissions.evaluate(p.user(), p.subject(), p.authenticatedAt());
        return switch (p.method()) {
            case "PASSWORD" -> client.permitsDelegation(MOBILE_PASSWORD, row.redirect(), row.scopes(), effective);
            case "WEBAUTHN" -> client.permitsDelegation(MOBILE_WEBAUTHN, row.redirect(), row.scopes(), effective);
            case "HARDWARE_TOKEN" -> client.permitsDelegation(SOKAN_HARDWARE, row.redirect(), row.scopes(), effective);
            case "DEVICE_BOUND" -> row.deviceVersion() != null && client.permitsNative(row.scopes(), effective);
            default -> false;
        };
    }
}
