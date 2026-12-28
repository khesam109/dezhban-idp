package com.khesam.server.security;

import com.khesam.authentication.api.DeviceBound;
import com.khesam.clients.api.ClientRegistry;
import com.khesam.grants.api.NativeFlowStore;
import com.khesam.server.security.authorization.InstallationVerifier;
import com.khesam.server.security.authorization.NativeFlowService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Component;

import java.time.Instant;

import static com.khesam.clients.api.ClientCategory.FIRST_PARTY_MOBILE;

/** Called by DeviceService with the account locked, including after slow credential attestation. */
@Component
class DeviceClients implements DeviceBound.Clients {
    private final ClientRegistry registry;
    private final NativeFlowStore store;
    private final ObjectProvider<InstallationVerifier> verifier;

    DeviceClients(ClientRegistry registry, NativeFlowStore store, ObjectProvider<InstallationVerifier> verifier) {
        this.registry = registry;
        this.store = store;
        this.verifier = verifier;
    }

    @Override public boolean current(DeviceBound.Handoff flow, Instant evidenceTime) {
        var trusted = verifier.getIfAvailable();
        if (trusted == null) return false;
        var f = store.find(flow.transaction()).orElse(null);
        if (f == null || !f.reserved() || !NativeFlowService.handoffDigest(f).equals(flow.requestDigest())
                || !f.registration().equals(flow.registration()) || !f.tag().equals(flow.installationTag())
                || !f.spki().equals(flow.installationSpki()) || f.revision() != flow.revision()
                || !f.policy().equals(flow.policyVersion()) || !f.profile().equals(flow.profile())
                || (f.purpose() == NativeFlowStore.Purpose.ENROLL) != (flow.password() != null)) return false;
        if (flow.password() != null) {
            // A replay can revoke the browser token while the platform verifier is running.
            store.lockClient(f);
            store.lockEnrollment(f, flow.password().attemptId());
        }
        var expected = new InstallationVerifier.Policy(f.profile(), f.policy());
        return expected.equals(trusted.current(f.registration())) && registry.active(flow.context().oauthClientId())
                .filter(p -> p.nativeEnabled() && p.category() == FIRST_PARTY_MOBILE && p.id().equals(flow.registration())
                        && (p.refresh() != null) == (f.dpop() != null) && p.version() == flow.revision() && p.acceptsEvidenceAt(evidenceTime))
                .isPresent();
    }
}
