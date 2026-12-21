package com.khesam.server.security.browser;

import com.khesam.DezhbanApplication;
import com.khesam.authentication.api.Enrollments;
import com.khesam.authentication.api.Mofatesh;
import com.khesam.authentication.data.entity.EnrollmentEventEntity.Reason;
import com.khesam.authentication.data.entity.MobileEnrollmentEntity;
import com.khesam.authentication.data.repository.EnrollmentStore;
import jakarta.persistence.EntityManager;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.core.io.ClassPathResource;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;

import java.net.URI;
import java.net.http.*;
import java.nio.file.Path;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.regex.Pattern;

import static com.khesam.authentication.api.Enrollments.Result.*;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.*;

@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class OracleEnrollmentIT {
    private static final String PASSWORD = "new synthetic passphrase 6A!";
    @TempDir static Path temp;
    private final EnrollmentLab lab = new EnrollmentLab();
    private ConfigurableApplicationContext owner;
    private JdbcTemplate audit;
    private Enrollments service;
    private static final AtomicBoolean failEvent = new AtomicBoolean();

    static final class TestClock extends Clock {
        volatile long seconds;
        @Override public ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(ZoneId zone) { return Clock.fixed(instant(), zone); }
        @Override public Instant instant() { return Instant.now().plusSeconds(seconds); }
    }

    @TestConfiguration(proxyBeanMethods = false)
    static class Faults {
        @Bean @Primary TestClock testClock() { return new TestClock(); }

        @Bean @Primary EnrollmentStore enrollmentFault(EntityManager em) {
            return new EnrollmentStore(em) {
                @Override public void event(MobileEnrollmentEntity row, Reason reason, Instant time) {
                    super.event(row, reason, time);
                    if (reason == Reason.ACCOUNT_CREATED && failEvent.getAndSet(false)) {
                        flush();
                        throw new IllegalStateException("Simulated rollback after flush");
                    }
                }
            };
        }
    }

    @BeforeAll void start() throws Exception {
        assertThat(lab.url).startsWith("jdbc:oracle:thin:");
        owner = new SpringApplicationBuilder(DezhbanApplication.class)
                .run("--spring.profiles.active=migrate", "--spring.datasource.url=" + lab.url);
        audit = owner.getBean(JdbcTemplate.class);
        lab.start(temp, Faults.class);
        service = lab.app.getBean(Enrollments.class);
    }

    @AfterAll void stop() {
        lab.close();
        if (owner != null) owner.close();
    }

    private String sql(String name) throws Exception {
        return new ClassPathResource("oracle/enrollment/" + name + ".sql").getContentAsString(UTF_8);
    }

    private List<Map<String, Object>> history(String id) throws Exception {
        return audit.queryForList(sql("history"), id);
    }

    private HttpResponse<String> send(HttpClient client, String path, String form) throws Exception {
        var request = HttpRequest.newBuilder(URI.create(lab.base + path)).timeout(Duration.ofSeconds(20));
        if (form != null) request.header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(form));
        return client.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    private String field(HttpResponse<String> page, String name) {
        var matcher = Pattern.compile("name=\"" + name + "\" value=\"([^\"]+)\"").matcher(page.body());
        assertThat(matcher.find()).as(name + " on HTTP " + page.statusCode()).isTrue();
        return matcher.group(1);
    }

    @Test void httpsHandoffThroughRealPasswordLogin() throws Exception {
        var id = lab.attempt();
        var user = lab.evidence.get(id).get("nationalId");
        var grant = lab.issue(id);
        try (var browser = lab.client(); var other = lab.client()) {
            var form = send(browser, "/enroll", null);
            assertThat(form.body()).contains("history.replaceState").doesNotContain(user, grant.ticket(), grant.code());
            var proof = "ticket=" + grant.ticket() + "&code=" + grant.code();
            assertThat(send(browser, "/enroll", proof).statusCode()).isEqualTo(403);
            var claim = send(browser, "/enroll", proof + "&_csrf=" + field(form, "_csrf"));
            assertThat(claim.statusCode()).isEqualTo(204);
            assertThat(claim.headers().firstValue("Set-Cookie")).isPresent();
            assertThat(send(browser, "/account", null).statusCode()).isNotEqualTo(200);
            assertThat(send(other, "/enroll/password", null).statusCode()).isEqualTo(410);
            var second = send(other, "/enroll", null);
            assertThat(send(other, "/enroll", proof + "&_csrf=" + field(second, "_csrf")).statusCode()).isEqualTo(403);
            var setup = send(browser, "/enroll/password", null);
            String body = "password=" + PASSWORD + "&confirmation=" + PASSWORD;
            assertThat(send(browser, "/enroll/password", body + "&_csrf=" + field(form, "_csrf")).statusCode()).isEqualTo(403);
            String csrf = "&_csrf=" + field(setup, "_csrf");
            var weak = "password=" + EnrollmentLab.BLOCKED + "&confirmation=" + EnrollmentLab.BLOCKED;
            assertThat(send(browser, "/enroll/password", weak + csrf).statusCode()).isEqualTo(422);
            var created = send(browser, "/enroll/password", body + csrf);
            assertThat(created.statusCode()).isEqualTo(303);
            assertThat(created.headers().firstValue("Location")).contains("/login");
            assertThat(send(browser, "/account", null).statusCode()).isEqualTo(303);

            var account = audit.queryForMap(sql("account"), user);
            assertThat(account.get("LOGIN_COUNT").toString()).isEqualTo("0");
            assertThat(account.get("PASSWORD_HASH").toString()).startsWith("{dezhban-argon2id-v1}");
            assertThat(account.get("CONTACT_VALUE")).isEqualTo("+12025550120");
            assertThat(account.get("NATIONAL_ID")).isEqualTo(user);
            assertThat(account.get("USER_TYPE")).isEqualTo("MOBILE_USER");
            assertThat(history(id)).extracting(r -> r.get("EVENT_TYPE")).containsExactly("ISSUE", "CLAIM", "COMPLETE");
            var login = send(browser, "/login", null);
            assertThat(send(browser, "/login", "username=" + user + "&password=" + PASSWORD
                    + "&flow=" + field(login, "flow") + "&_csrf=" + field(login, "_csrf")).statusCode()).isEqualTo(303);
            var page = send(browser, "/account", null);
            assertThat(page.statusCode()).isEqualTo(200);
            assertThat(send(browser, "/enroll", null).statusCode()).isEqualTo(409);
            assertThat(send(browser, "/logout", "_csrf=" + field(page, "_csrf")).statusCode()).isEqualTo(303);
        }
    }

    @Test void rejectsUntrustedAndExpiredAttemptsBeforeIssue() throws Exception {
        var id = lab.attempt();
        assertThat(lab.send(id, "invalid").statusCode()).isEqualTo(403);
        var data = lab.evidence.get(id);
        data.put("status", "PENDING");
        assertThat(lab.send(id, lab.issue).statusCode()).isEqualTo(403);
        data.put("status", "VERIFIED");
        data.put("startedAt", Instant.now().minusSeconds(1801).toString());
        assertThat(lab.send(id, lab.issue).statusCode()).isEqualTo(403);
        assertThat(history(id)).isEmpty();
    }

    @Test void limitsGuessesAndNeverReissuesForTheSameAttempt() throws Exception {
        var id = lab.attempt();
        var grant = lab.issue(id);
        assertThat(lab.send(id, lab.issue).statusCode()).isEqualTo(403);
        var wrong = grant.code().equals("00000000") ? "00000001" : "00000000";
        for (int i = 0; i < 5; i++) {
            assertThatThrownBy(() -> service.claim(grant.ticket(), wrong)).isInstanceOf(Mofatesh.Rejected.class);
        }
        assertThatThrownBy(() -> service.claim(grant.ticket(), grant.code())).isInstanceOf(Mofatesh.Rejected.class);
        var events = history(id);
        assertThat(events).hasSize(7);
        assertThat(events.getFirst()).containsEntry("STATUS", "CANCELLED").containsEntry("TICKET_DIGEST", null)
                .containsEntry("CODE_TAG", null).containsEntry("BINDING_DIGEST", null);
    }

    private Enrollments.Binding claim(String id) throws Exception {
        var grant = lab.issue(id);
        return service.claim(grant.ticket(), grant.code());
    }

    @Test void changedEvidenceIsTerminalButOutageIsRetryable() throws Exception {
        var id = lab.attempt();
        var binding = claim(id);
        lab.offline = true;
        try {
            assertThatThrownBy(() -> service.complete(binding, PASSWORD)).isInstanceOf(Mofatesh.Unavailable.class);
        } finally { lab.offline = false; }
        assertThat(history(id).getFirst()).containsEntry("STATUS", "CLAIMED");
        lab.evidence.get(id).put("lastName", "Changed");
        assertThat(service.complete(binding, PASSWORD)).isEqualTo(REJECTED);
        assertThat(history(id).getLast()).containsEntry("REASON_CODE", "EVIDENCE_REJECTED");
    }

    @Test void flushFailureLeavesNoAccountOrTerminalEvent() throws Exception {
        var id = lab.attempt();
        var binding = claim(id);
        failEvent.set(true);
        assertThatThrownBy(() -> service.complete(binding, PASSWORD)).isInstanceOf(Mofatesh.Unavailable.class);
        assertThat(audit.queryForObject(sql("user-count"), Integer.class, lab.evidence.get(id).get("nationalId"))).isZero();
        assertThat(history(id)).hasSize(2);
        assertThat(service.complete(binding, PASSWORD)).isEqualTo(COMPLETED);
    }

    @Test void racingClaimantsAndTwoAttemptsForOnePersonHaveSingleWinners() throws Exception {
        var id = lab.attempt();
        var grant = lab.issue(id);
        var secondId = lab.attempt();
        var user = lab.evidence.get(id).get("nationalId");
        lab.evidence.get(secondId).put("nationalId", user);
        var second = claim(secondId);
        try (var pool = Executors.newVirtualThreadPerTaskExecutor()) {
            var gate = new CyclicBarrier(2);
            Callable<Enrollments.Binding> task = () -> {
                gate.await(10, TimeUnit.SECONDS);
                try { return service.claim(grant.ticket(), grant.code()); }
                catch (Mofatesh.Rejected lost) { return null; }
            };
            var claims = pool.invokeAll(List.of(task, task));
            var winners = new ArrayList<Enrollments.Binding>();
            for (var claim : claims) if (claim.get() != null) winners.add(claim.get());
            assertThat(winners).hasSize(1);
            var first = winners.getFirst();
            var a = pool.submit(() -> service.complete(first, PASSWORD));
            var b = pool.submit(() -> service.complete(second, PASSWORD));
            assertThat(List.of(a.get(20, TimeUnit.SECONDS), b.get(20, TimeUnit.SECONDS)))
                    .containsExactlyInAnyOrder(COMPLETED, REJECTED);
            assertThat(service.complete(first, PASSWORD)).isEqualTo(REJECTED);
            assertThat(audit.queryForObject(sql("user-count"), Integer.class, user)).isOne();
        }
    }

    @Test void sweepClearsExpiredTicketsButPreservesClaimedSessionsUntilOriginalDeadline() throws Exception {
        var clock = lab.app.getBean(TestClock.class);
        var stale = lab.attempt();
        var ticket = lab.issue(stale);
        var claimed = lab.attempt();
        var binding = claim(claimed);
        try {
            clock.seconds = 301;
            service.expireBatch();
            assertThat(history(stale).getFirst()).containsEntry("STATUS", "EXPIRED").containsEntry("CODE_TAG", null);
            assertThatThrownBy(() -> service.claim(ticket.ticket(), ticket.code())).isInstanceOf(Mofatesh.Rejected.class);
            assertThat(history(claimed).getFirst()).containsEntry("STATUS", "CLAIMED");
            clock.seconds = 1801;
            assertThat(service.complete(binding, PASSWORD)).isEqualTo(REJECTED);
            assertThat(history(claimed).getFirst()).containsEntry("STATUS", "EXPIRED").containsEntry("BINDING_DIGEST", null);
        } finally { clock.seconds = 0; }
    }

    @Test void runtimeCannotReadEventsOrChangeTrustedStartTime() throws Exception {
        var runtime = lab.app.getBean(JdbcTemplate.class);
        for (String file : List.of("event-read", "enrollment-update")) {
            String statement = sql(file);
            assertThatThrownBy(() -> runtime.execute(statement)).isInstanceOf(DataAccessException.class);
        }
    }
}
