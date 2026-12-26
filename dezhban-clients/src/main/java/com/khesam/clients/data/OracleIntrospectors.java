package com.khesam.clients.data;

import com.khesam.clients.api.Introspectors;
import com.khesam.clients.domain.ServiceSecret;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Repository;

import java.io.IOException;
import java.security.MessageDigest;
import java.util.*;
import static java.nio.charset.StandardCharsets.UTF_8;

@Repository
public class OracleIntrospectors implements Introspectors {
    private final NamedParameterJdbcTemplate jdbc;
    private final String select;

    public OracleIntrospectors(NamedParameterJdbcTemplate jdbc) throws IOException {
        this.jdbc = jdbc;
        select = new ClassPathResource("clients/introspector.sql").getContentAsString(UTF_8);
    }

    private record Entry(Caller caller, byte[] digest) {}

    private Optional<Entry> lookup(String id) {
        var rows = jdbc.query(select, Map.of("id", id), (rs, i) -> new Entry(
                new Caller(rs.getString("ID"), rs.getString("RESOURCE_AUDIENCE")), rs.getBytes("SECRET_DIGEST")));
        return rows.size() == 1 && id.equals(rows.getFirst().caller.id()) ? Optional.of(rows.getFirst()) : Optional.empty();
    }

    @Override public Optional<Caller> authenticate(String id, String secret) {
        if (!ServiceSecret.validId(id) || !ServiceSecret.canonical(secret)) return Optional.empty();
        var entry = lookup(id);
        var expected = entry.map(Entry::digest).orElseGet(() -> new byte[32]);
        return MessageDigest.isEqual(expected, ServiceSecret.digest(secret)) ? entry.map(Entry::caller) : Optional.empty();
    }

    @Override public boolean current(Caller caller) {
        return lookup(caller.id()).map(Entry::caller).filter(caller::equals).isPresent();
    }
}
