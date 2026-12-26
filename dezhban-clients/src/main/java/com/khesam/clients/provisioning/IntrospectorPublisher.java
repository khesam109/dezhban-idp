package com.khesam.clients.provisioning;

import com.khesam.clients.domain.ServiceSecret;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;

import javax.sql.DataSource;
import java.io.IOException;
import java.security.SecureRandom;
import java.time.*;
import java.util.*;
import static java.nio.charset.StandardCharsets.UTF_8;

/** Offline only. Give the returned value directly to the API's secret manager. */
public final class IntrospectorPublisher {
    private final NamedParameterJdbcTemplate jdbc;
    private final String insert, disable;
    private final SecureRandom random = new SecureRandom();

    public IntrospectorPublisher(DataSource operator) throws IOException {
        jdbc = new NamedParameterJdbcTemplate(operator);
        insert = new ClassPathResource("clients/operations/introspector.sql").getContentAsString(UTF_8);
        disable = new ClassPathResource("clients/operations/disable-introspector.sql").getContentAsString(UTF_8);
    }

    public String provision(String id, String audience, Instant expires) {
        if (!ServiceSecret.validId(id) || audience == null || !audience.matches("[!-~]{1,255}"))
            throw new IllegalArgumentException("Invalid service identity");
        byte[] bytes = new byte[32];
        random.nextBytes(bytes);
        String secret = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        Arrays.fill(bytes, (byte) 0);
        if (jdbc.update(insert, Map.of("id", id, "audience", audience, "expires", expires.atOffset(ZoneOffset.UTC),
                "digest", ServiceSecret.digest(secret))) != 1) throw new IllegalArgumentException("Cannot provision identity");
        return secret;
    }

    public boolean disable(String id) {
        if (!ServiceSecret.validId(id)) throw new IllegalArgumentException("Invalid service identity");
        return jdbc.update(disable, Map.of("id", id)) == 1;
    }
}
