package com.khesam.server.security.authorization;

import com.khesam.access.api.AccessPolicy;
import com.khesam.authentication.api.*;
import com.khesam.clients.api.*;
import com.khesam.grants.api.TokenLifecycle;
import com.khesam.grants.api.TokenLifecycle.Issued;
import com.khesam.identity.api.*;
import org.springframework.beans.factory.ObjectProvider;

import java.time.Clock;
import java.time.Instant;
import java.util.Optional;
import java.util.Set;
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

    /** Carry the external trust deadline across a possible Oracle account lock wait. */
    public record HardwareEvidence(Issued row, Instant trustedUntil) {
        public boolean validAt(Instant now) {
            var login = row.proof().authenticatedAt();
            return !now.isBefore(login) && now.isBefore(login.plusSeconds(300))
                    && now.isBefore(row.token().expires()) && now.isBefore(trustedUntil);
        }
    }

    public Optional<HardwareEvidence> inspectHardware(String compact, String audience, String client, String scope) {
        return verifier.find(compact, audience)
                .filter(row -> row.familyValid() && row.consentValid() && row.binding() == null
                        && row.client().equals(client) && row.scopes().equals(Set.of(scope))
                        && "HARDWARE_TOKEN".equals(row.proof().method()))
                .flatMap(row -> {
                    var p = row.proof();
                    return required(hardware).trustedUntil(new HardwarePrincipal(p.subject(), p.user(),
                            p.authenticator(), p.authenticatedAt(), p.attempt(), p.correlation()))
                            .map(deadline -> new HardwareEvidence(row, deadline));
                }).filter(proof -> currentHardware(proof, null));
    }

    /** Local checks only. The caller must never wait for the remote validator under the target lock. */
    public boolean currentHardware(HardwareEvidence evidence, String requiredPermission) {
        var row = evidence.row();
        return permitted(row, requiredPermission) && tokens.find(row.token().jti()).filter(row::equals).isPresent()
                && evidence.validAt(clock.instant());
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
        return permitted(row, null);
    }

    private boolean permitted(Issued row, String requiredPermission) {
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
        // The direct permission and scope mapping must come from the same access snapshot.
        if (requiredPermission != null && !effective.permissions().contains(requiredPermission)) return false;
        return switch (p.method()) {
            case "PASSWORD" -> client.permitsDelegation(MOBILE_PASSWORD, row.redirect(), row.scopes(), effective);
            case "WEBAUTHN" -> client.permitsDelegation(MOBILE_WEBAUTHN, row.redirect(), row.scopes(), effective);
            case "HARDWARE_TOKEN" -> client.permitsDelegation(SOKAN_HARDWARE, row.redirect(), row.scopes(), effective);
            case "DEVICE_BOUND" -> row.deviceVersion() != null && client.permitsNative(row.scopes(), effective);
            default -> false;
        };
    }
}
