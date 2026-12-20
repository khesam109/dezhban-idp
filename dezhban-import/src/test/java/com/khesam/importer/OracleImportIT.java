package com.khesam.importer;

import com.khesam.ImportApplication;
import com.khesam.authentication.api.LoginContext;
import com.khesam.authentication.application.ImportedPassword;
import com.khesam.authentication.application.PasswordLogin;
import com.khesam.identity.api.Accounts;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.transaction.PlatformTransactionManager;

import java.nio.file.Path;
import java.time.Clock;
import java.util.concurrent.ThreadLocalRandom;

import static org.assertj.core.api.Assertions.*;

@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class OracleImportIT {
    private ConfigurableApplicationContext offline;
    private ConfigurableApplicationContext webAccount;
    private ImportJob job;
    private JdbcTemplate owner;
    @TempDir Path temp;

    @BeforeAll
    void connect() {
        String url = System.getenv("DEZHBAN_TEST_DB_URL");
        assertThat(url).startsWith("jdbc:oracle:thin:");
        owner = new JdbcTemplate(new DriverManagerDataSource(url, "DEZHBAN", System.getenv("DEZHBAN_MIGRATION_PASSWORD")));
        offline = new SpringApplicationBuilder(ImportApplication.class).run("--spring.datasource.url=" + url);
        job = offline.getBean(ImportJob.class);
        webAccount = new SpringApplicationBuilder(ImportApplication.class).run("--spring.datasource.url=" + url,
                "--spring.datasource.username=DEZHBAN_APP", "--spring.datasource.password=${DEZHBAN_DB_PASSWORD}");
    }

    @AfterAll void close() {
        if (webAccount != null) webAccount.close();
        if (offline != null) offline.close();
    }

    private String national() {
        return "0" + ThreadLocalRandom.current().nextInt(100000000, 1000000000);
    }

    @Test
    void crashBeforeOutcomeRollsBackOneWholeUserAndResumeSkipsCommittedPositions() throws Exception {
        var fixture = new Fixture();
        String first = national(), second = national();
        fixture.add("first", first);
        fixture.add("second", second);
        var input = fixture.save(temp);
        var broken = new ImportLedger(offline.getBean(JdbcTemplate.class)) {
            @Override void record(long batch, long position, String id, String outcome, RowPolicy.Reason reason) {
                if (position == 2) throw new IllegalStateException("simulated interruption");
                super.record(batch, position, id, outcome, reason);
            }
        };
        var interrupted = new ImportJob(broken, offline.getBean(Accounts.class), offline.getBean(ImportedPassword.class),
                offline.getBean(RowPolicy.class), offline.getBean(PlatformTransactionManager.class), Clock.systemUTC());
        assertThatThrownBy(() -> input.run(interrupted)).hasMessage("simulated interruption");
        var accounts = offline.getBean(Accounts.class);
        assertThat(accounts.findByUsername(first)).isPresent();
        assertThat(accounts.findByUsername(second)).isEmpty();
        // Even a different approved snapshot cannot open a competing batch for this realm.
        Path other = java.nio.file.Files.createDirectory(temp.resolve("other"));
        fixture.user(0).put("username", "different-snapshot");
        var competing = fixture.save(other);
        assertThatThrownBy(() -> competing.run(job)).isInstanceOf(DataAccessException.class)
                .hasStackTraceContaining("KC_BATCH_OPEN_UK");
        assertThat(input.run(job)).contains("applied=2 mapped=0");
        assertThat(input.run(job)).startsWith("ALREADY_RECONCILED");

        var login = webAccount.getBean(PasswordLogin.class);
        assertThat(login.authenticate(first, "wrong", LoginContext.direct())).isEmpty();
        assertThat(login.authenticate(first, Fixture.PASSWORD, LoginContext.direct())).isPresent();
        assertThat(login.authenticate(first, "wrong", LoginContext.direct())).isEmpty();
        fixture.add("collision", second);
        assertThat(fixture.save(temp).run(job)).contains("applied=0 mapped=2 excluded=0 quarantined=1");
        assertThat(owner.queryForObject("""
                SELECT COUNT(*) FROM KC_USER_MAP m JOIN AUTHENTICATOR a ON a.USER_ID=m.USER_ID
                JOIN PASSWORD_CREDENTIAL p ON p.AUTHENTICATOR_ID=a.ID JOIN LOGIN_GUARD g ON g.USER_ID=m.USER_ID
                WHERE m.REALM_ID=? AND m.SOURCE_USER_ID='first' AND p.PASSWORD_HASH LIKE '{dezhban-argon2id-v1}%'
                  AND p.VERSION=1 AND p.PASSWORD_SET_AT IS NULL AND g.FAILED_COUNT=1
                """, Integer.class, fixture.realm)).isOne();
    }

    @Test
    void conflictsRestrictionsAndExclusionsNeverAcquireBindings() throws Exception {
        String occupied = national();
        var original = new Fixture();
        original.add("same", occupied);
        original.save(temp).run(job);
        var fixture = new Fixture();
        fixture.add("same", occupied);
        fixture.add("disabled", national());
        fixture.user(1).put("enabled", false);
        fixture.add("admin", national());
        fixture.proof(2).put("type", "SOKAN_USER");
        String duplicate = national();
        fixture.add("collision1", duplicate);
        fixture.add("collision2", duplicate);
        fixture.add("", national());
        assertThat(fixture.save(temp).run(job)).contains("applied=0 mapped=0 excluded=1 quarantined=5");
        assertThat(owner.queryForObject("SELECT COUNT(*) FROM KC_USER_MAP WHERE REALM_ID=?", Integer.class,
                fixture.realm)).isZero();
        original.proof(0).put("nationalId", national());
        assertThat(original.save(temp).run(job)).contains("mapped=0 excluded=0 quarantined=1");
    }

    @Test
    void grantsAndChecksFailClosed() throws Exception {
        var db = offline.getBean(JdbcTemplate.class);
        assertThatThrownBy(() -> db.queryForList("SELECT * FROM DEZHBAN.PASSWORD_CREDENTIAL WHERE 1=0"))
                .isInstanceOf(DataAccessException.class);
        assertThatThrownBy(() -> webAccount.getBean(JdbcTemplate.class)
                .queryForList("SELECT * FROM DEZHBAN.KC_USER_MAP WHERE 1=0")).isInstanceOf(DataAccessException.class);
        var fixture = new Fixture();
        fixture.add("one", national());
        fixture.save(temp).run(job);
        var batch = owner.queryForObject("SELECT ID FROM KC_IMPORT_BATCH WHERE REALM_ID=?", Long.class, fixture.realm);
        assertThatThrownBy(() -> db.update("""
                INSERT INTO DEZHBAN.KC_IMPORT_ITEM (BATCH_ID,ROW_NO,CREATED_AT,OUTCOME)
                VALUES (?,2,SYSTIMESTAMP,'QUARANTINED')
                """, batch)).isInstanceOf(DataAccessException.class).hasStackTraceContaining("ORA-02290");
    }
}
