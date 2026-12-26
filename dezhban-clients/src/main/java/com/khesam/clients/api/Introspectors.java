package com.khesam.clients.api;

import java.util.Optional;

/** A resource server may query one audience. It never acquires an OAuth grant. */
public interface Introspectors {
    record Caller(String id, String audience) {}
    Optional<Caller> authenticate(String id, String secret);
    boolean current(Caller caller);
}
