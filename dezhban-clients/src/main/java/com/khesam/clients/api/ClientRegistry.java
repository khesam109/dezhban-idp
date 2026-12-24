package com.khesam.clients.api;

import java.util.Optional;
import java.util.UUID;

public interface ClientRegistry {
    Optional<ClientPolicy> active(String clientId);

    /** Historical identity only. A retired client must remain identifiable without its old verifier. */
    Optional<Identity> identify(UUID registrationId);

    record Identity(UUID id, String clientId, ClientCategory category, String status, long version) {}
}
