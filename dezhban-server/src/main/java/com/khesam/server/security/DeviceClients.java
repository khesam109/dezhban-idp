package com.khesam.server.security;

import com.khesam.authentication.api.DeviceBound;
import com.khesam.clients.api.ClientRegistry;
import org.springframework.stereotype.Component;

import java.time.Instant;

import static com.khesam.clients.api.ClientCategory.FIRST_PARTY_MOBILE;

/** Adapt the current Oracle policy without introducing a feature-to-feature dependency. */
@Component
class DeviceClients implements DeviceBound.Clients {
    private final ClientRegistry registry;

    DeviceClients(ClientRegistry registry) { this.registry = registry; }

    @Override public boolean current(DeviceBound.Handoff flow, Instant evidenceTime) {
        return registry.active(flow.context().oauthClientId())
                .filter(p -> p.category() == FIRST_PARTY_MOBILE && p.id().equals(flow.registration())
                        && p.version() == flow.revision() && p.acceptsEvidenceAt(evidenceTime))
                .isPresent();
    }
}
