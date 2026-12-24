package com.khesam;

import org.junit.jupiter.api.Test;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.jdbc.core.JdbcTemplate;

import static org.assertj.core.api.Assertions.assertThat;

class OracleFoundationIT {

    @Test
    void ownerMigratesTwiceAndRuntimeHasNoMigrationPrivileges() {
        // The test can change the schema. Never silently fall back to a deployment URL.
        String url = System.getenv("DEZHBAN_TEST_DB_URL");
        assertThat(url).as("dedicated Oracle test service").startsWith("jdbc:oracle:thin:");
        String testUrl = "--spring.datasource.url=" + url;
        for (int run = 0; run < 2; run++) {
            try (var owner = new SpringApplicationBuilder(DezhbanApplication.class)
                    .run("--spring.profiles.active=migrate", testUrl)) {
                var jdbc = owner.getBean(JdbcTemplate.class);
                assertSession(jdbc, "DEZHBAN");
                assertThat(jdbc.queryForObject("""
                        SELECT COUNT(*) FROM DATABASECHANGELOG
                        WHERE ID = '001-foundation' AND TAG = 'phase-01-foundation'
                        """, Integer.class)).isOne();
                assertThat(jdbc.queryForObject("""
                        SELECT LOCKED FROM DATABASECHANGELOGLOCK WHERE ID = 1
                        """, Integer.class)).isZero();
            }
        }

        try (var runtime = new SpringApplicationBuilder(DezhbanApplication.class)
                .run("--spring.profiles.active=oracle-test", testUrl,
                        "--spring.main.web-application-type=none")) {
            var jdbc = runtime.getBean(JdbcTemplate.class);
            assertSession(jdbc, "DEZHBAN_APP");
            assertThat(runtime.getBeansOfType(com.khesam.authentication.security.devicebound.DeviceProfile.class))
                    .as("No trusted production device verifier is configured").isEmpty();
            assertThat(jdbc.queryForObject("""
                    SELECT COUNT(*) FROM ALL_TABLES
                    WHERE OWNER = 'DEZHBAN'
                      AND TABLE_NAME IN ('DATABASECHANGELOG', 'DATABASECHANGELOGLOCK')
                    """, Integer.class)).isZero();
            assertThat(jdbc.queryForObject("""
                    SELECT COUNT(*) FROM SESSION_PRIVS
                    WHERE PRIVILEGE IN ('CREATE TABLE', 'CREATE ANY TABLE',
                                        'ALTER ANY TABLE', 'DROP ANY TABLE')
                    """, Integer.class)).isZero();
        }
    }

    private void assertSession(JdbcTemplate jdbc, String username) {
        assertThat(jdbc.queryForObject("SELECT USER FROM DUAL", String.class)).isEqualTo(username);
        assertThat(jdbc.queryForObject("SELECT SESSIONTIMEZONE FROM DUAL", String.class))
                .isEqualTo("+00:00");
    }
}
