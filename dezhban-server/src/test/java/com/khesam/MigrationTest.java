package com.khesam;

import org.junit.jupiter.api.Test;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.web.SecurityFilterChain;

import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

class MigrationTest {

    @Test
    void migrationModeDoesNotServeHttpAndAppliesTheTagExactlyOnce() {
        // H2 checks Boot wiring and Liquibase bookkeeping only. Oracle SQL needs
        // the separate Oracle integration run before it can be released.
        String url = "jdbc:h2:mem:" + UUID.randomUUID()
                + ";DB_CLOSE_DELAY=-1;INIT=CREATE SCHEMA IF NOT EXISTS DEZHBAN";
        for (int run = 0; run < 2; run++) {
            try (var context = new SpringApplicationBuilder(DezhbanApplication.class)
                    .run("--spring.profiles.active=migrate",
                            "--spring.datasource.url=" + url,
                            "--spring.datasource.password=",
                            "--spring.jpa.hibernate.ddl-auto=none",
                            "--spring.datasource.hikari.connection-init-sql=")) {
                assertThat(context.getBeansOfType(SecurityFilterChain.class)).isEmpty();
                var jdbc = context.getBean(JdbcTemplate.class);
                assertThat(jdbc.queryForObject("""
                        SELECT COUNT(*) FROM DEZHBAN.DATABASECHANGELOG
                        WHERE ID = '001-foundation' AND TAG = 'phase-01-foundation'
                        """, Integer.class)).isOne();
                assertThat(jdbc.queryForObject("""
                        SELECT LOCKED FROM DEZHBAN.DATABASECHANGELOGLOCK WHERE ID = 1
                        """, Boolean.class)).isFalse();
            }
        }
    }
}
