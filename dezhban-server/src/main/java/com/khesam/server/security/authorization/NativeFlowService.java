package com.khesam.server.security.authorization;

import com.khesam.access.api.AccessPolicy;
import com.khesam.authentication.api.*;
import com.khesam.authentication.api.DeviceBound.*;
import com.khesam.authentication.security.devicebound.DeviceProfile;
import com.khesam.clients.api.*;
import com.khesam.clients.security.DezhbanRegisteredClients;
import com.khesam.grants.api.*;
import com.khesam.grants.api.NativeFlowStore.*;
import com.khesam.server.security.browser.AuthorizationFlow;
import org.springframework.security.oauth2.core.*;
import org.springframework.security.oauth2.server.authorization.client.*;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.*;
import java.util.*;

import static com.khesam.authentication.security.devicebound.DeviceProof.*;
import static com.khesam.grants.api.NativeFlowStore.Purpose.*;
import static com.khesam.server.security.authorization.NativeRequest.check;
import static java.time.temporal.ChronoUnit.MICROS;

/** A browser proof can authorize enrollment only. A device decision can authorize one native grant only. */
public final class NativeFlowService {
    private final String issuer;
    private final ClientRegistry registry;
    private final RegisteredClientRepository clients;
    private final NativeFlowStore store;
    private final DeviceBound devices;
    private final AccessPolicy access;
    private final InstallationVerifier verifier;
    private final List<DeviceProfile> profiles;
    private final Clock clock;
    private final TransactionTemplate tx;

    public NativeFlowService(AuthorizationServerSettings settings, ClientRegistry registry, RegisteredClientRepository clients,
                             NativeFlowStore store, DeviceBound devices, AccessPolicy access, InstallationVerifier verifier,
                             List<DeviceProfile> profiles, Clock clock, PlatformTransactionManager transactions) {
        issuer = settings.getIssuer();
        this.registry = registry;
        this.clients = clients;
        this.store = store;
        this.devices = devices;
        this.access = access;
        this.verifier = verifier;
        this.profiles = List.copyOf(profiles);
        this.clock = clock;
        tx = new TransactionTemplate(transactions);
    }

    public boolean available() {
        return verifier != null && profiles.stream().anyMatch(p -> p.platform() == Platform.ANDROID);
    }

    private InstallationVerifier.Policy policy(UUID registration) {
        check(available());
        var policy = verifier.current(registration);
        check(policy != null && profiles.stream().anyMatch(p -> p.platform() == Platform.ANDROID
                && p.id().equals(policy.profile()) && p.version().equals(policy.version())));
        return policy;
    }

    private ClientPolicy client(NativeRequest request) {
        var p = registry.active(request.client()).orElseThrow(IllegalArgumentException::new);
        check(!p.consentRequired() && p.nativeEnabled() && p.category() == ClientCategory.FIRST_PARTY_MOBILE
                && p.scopes().containsAll(request.scopes()));
        if (request.callback() != null) {
            check(p.redirects().contains(request.callback()) && CodeIssuer.supported(registered(p), request.callback()));
        }
        return p;
    }

    private RegisteredClient registered(ClientPolicy p) {
        var client = clients.findById(p.id().toString());
        check(client != null && p.id().toString().equals(client.getId()) && p.clientId().equals(client.getClientId())
                && client.getClientSettings().isRequireProofKey() && !client.getClientSettings().isRequireAuthorizationConsent()
                && client.getAuthorizationGrantTypes().contains(AuthorizationGrantType.AUTHORIZATION_CODE)
                && client.getTokenSettings().getAccessTokenTimeToLive().compareTo(Duration.ofMinutes(5)) <= 0
                && org.springframework.security.oauth2.server.authorization.settings.OAuth2TokenFormat.SELF_CONTAINED
                        .equals(client.getTokenSettings().getAccessTokenFormat())
                && Long.valueOf(p.version()).equals(client.getClientSettings().getSetting(DezhbanRegisteredClients.REVISION))
                && client.getClientAuthenticationMethods().equals(Set.of(ClientAuthenticationMethod.NONE))
                && client.getAuthorizationGrantTypes().contains(new AuthorizationGrantType(ClientPolicy.NATIVE_GRANT)));
        return client;
    }

    public record Prepared(UUID flow, String issuer, UUID registration, long revision, String audience, String nonce,
                           String profile, String policy, Instant expires, String commitment) {}

    public Prepared prepare(NativeRequest request) {
        var p = client(request);
        var selected = policy(p.id());
        var start = clock.instant().truncatedTo(MICROS);
        var id = UUID.randomUUID();
        var nonce = encode(random());
        var digest = request.commitment(issuer, id, nonce, p);
        var expiry = start.plusSeconds(request.purpose() == ENROLL ? 600 : 120);
        store.create(new Flow(id, start, expiry, request.purpose(), p.id(), p.version(), nonce, digest,
                selected.profile(), selected.version(), null, null, null, false, null));
        return new Prepared(id, issuer, p.id(), p.version(), p.audience(), nonce, selected.profile(),
                selected.version(), expiry, digest);
    }

    private ClientPolicy current(Flow f, NativeRequest request) {
        var p = client(request);
        check(f.purpose() == request.purpose() && f.registration().equals(p.id()) && f.revision() == p.version()
                && p.acceptsEvidenceAt(f.created()) && clock.instant().isBefore(f.expires())
                && policy(p.id()).equals(new InstallationVerifier.Policy(f.profile(), f.policy()))
                && f.digest().equals(request.commitment(issuer, f.id(), f.nonce(), p)));
        return p;
    }

    private Flow load(UUID id, NativeRequest request) {
        var flow = store.find(id).orElseThrow(IllegalArgumentException::new);
        current(flow, request);
        return flow;
    }

    static byte[] intent(Flow f, String stage, String value) {
        return fields("native-v2", stage, f.id(), f.nonce(), f.digest(), f.profile(), f.policy(), f.expires(), value);
    }

    public void attest(UUID id, NativeRequest request, String spki, String evidence, String signature) {
        var f = load(id, request);
        check(f.tag() == null && clock.instant().isBefore(f.created().plusSeconds(60)));
        var key = key(decode(spki, 91));
        var bytes = decode(evidence, 65536);
        verify(key, intent(f, "possession", spki), signature);
        var tag = verifier.attest(f.registration(), policy(f.registration()), intent(f, "attest", ""), key, bytes);
        check(tag != null);
        current(f, request);
        store.verify(f, tag, spki, encode(digest(bytes)));
    }

    Flow browser(AuthorizationFlow flow) {
        var f = load(flow.binding().enrollment(), NativeRequest.browser(flow));
        check(!flow.reused() && f.tag() != null && f.browserGrant() == null && !f.reserved()
                && flow.registration().equals(f.registration()) && flow.revision() == f.revision());
        return f;
    }

    void link(AuthorizationFlow flow, GrantStore.Grant grant, String code) {
        var f = browser(flow);
        check(!grant.proof().reused() && "PASSWORD".equals(grant.proof().method())
                && !grant.proof().authenticatedAt().isBefore(flow.started()));
        store.link(f, grant, code);
    }

    private Handoff handoff(Flow f, NativeRequest request, byte[] source, String codeDigest) {
        check(f.tag() != null && source != null);
        PasswordPrincipal password = null;
        if (f.purpose() == ENROLL) {
            check(f.browserGrant() != null && decode(codeDigest, 32).length == 32);
            var proof = store.password(f, codeDigest).orElseThrow(IllegalArgumentException::new);
            password = new PasswordPrincipal(proof.subject(), proof.user(), proof.authenticator(),
                    proof.authenticatedAt(), proof.attempt(), proof.correlation());
        }
        return new Handoff(issuer, f.id(), f.registration(), f.revision(), new LoginContext(f.id(), request.client(), source),
                f.expires(), f.tag(), f.spki(), f.profile(), password, f.digest(), f.policy());
    }

    public Challenge challenge(UUID id, NativeRequest request, byte[] source, String codeDigest, String signature) {
        var f = load(id, request);
        check(!f.reserved() && f.spki() != null);
        verify(key(decode(f.spki(),91)), intent(f,"reserve", codeDigest == null ? "" : codeDigest), signature);
        var h = handoff(f, request, source, codeDigest);
        // Reservation commits first. A crash may strand the flow, never start two ceremonies.
        store.reserve(f);
        var challenge = f.purpose() == ENROLL ? devices.enroll(h) : devices.authenticate(h, request.handle());
        store.attach(f, challenge.id());
        return challenge;
    }

    public Device confirm(UUID id, NativeRequest request, byte[] source, String codeDigest,
                          Response response, Enrollment enrollment) {
        var f = load(id, request);
        check(f.purpose() == ENROLL && response.challenge().equals(f.challenge()));
        var h = handoff(f, request, source, codeDigest);
        check(verifier.associates(f.registration(), policy(f.registration()), f.tag(), f.spki(), null, enrollment.publicKey()));
        return devices.confirm(h, response, enrollment);
    }

    record VerifiedClient(RegisteredClient client, NativeRequest request, Flow flow, Handoff handoff, Response response) {}
    record Authorized(VerifiedClient caller, Decision decision, String audience) {}

    VerifiedClient installation(UUID id, NativeRequest request, byte[] source, Response response) {
        var f = load(id, request);
        check(f.purpose() == SIGN_IN && response.challenge().equals(f.challenge()));
        var h = handoff(f, request, source, null);
        devices.checkInstallation(h, response);
        check(verifier.associates(f.registration(), policy(f.registration()), f.tag(), f.spki(), request.handle(), null));
        return new VerifiedClient(registered(current(f, request)), request, f, h, response);
    }

    private String permitted(VerifiedClient caller, Decision d) {
        var f = caller.flow();
        check(f.challenge().equals(d.attempt()) && f.registration().equals(d.registration())
                && d.clientVersion() == f.revision() && d.binding().equals(encode(binding(caller.handoff()))));
        var p = current(f, caller.request());
        check(p.acceptsEvidenceAt(d.authenticatedAt()) && p.permitsNative(caller.request().scopes(),
                access.evaluate(d.userId(), d.subject(), d.authenticatedAt())));
        return p.audience();
    }

    Authorized authorize(VerifiedClient caller) {
        var d = devices.verify(caller.handoff(), caller.response());
        return new Authorized(caller, d, permitted(caller, d));
    }

    void commit(Authorized grant, UUID id, GrantStore.Access token) {
        var d = grant.decision();
        var caller = grant.caller();
        var f = caller.flow();
        // Signing happens before entering this short transaction. A concurrent revocation wins
        // if it took the owner lock first. Do not send the signed candidate until commit returns.
        tx.executeWithoutResult(status -> {
            devices.lockForGrant(caller.handoff(), d);
            store.lockClient(f);
            check(grant.audience().equals(permitted(caller, d)));
            var proof = new GrantStore.Proof(d.subject(), d.userId(), d.authenticator(), "DEVICE_BOUND",
                    d.attempt(), f.id(), d.authenticatedAt(), false);
            store.issue(f, new Issuance(id, proof, d.keyVersion(), d.binding(), grant.audience(),
                    caller.request().scopes(), token));
        });
    }
}
