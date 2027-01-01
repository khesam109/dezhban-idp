package com.khesam.server.operations;

import org.junit.jupiter.api.Test;
import javax.sql.DataSource;
import java.sql.*;
import static org.mockito.Mockito.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import static java.util.concurrent.TimeUnit.SECONDS;
import static org.assertj.core.api.Assertions.*;

class OracleReadinessTest {
    @Test void requireThePrimaryAndRuntimeIdentity() throws Exception {
        var pool = mock(DataSource.class);
        var connection = mock(Connection.class);
        var statement = mock(Statement.class);
        var rows = mock(ResultSet.class);
        when(pool.getConnection()).thenReturn(connection);
        when(connection.createStatement()).thenReturn(statement);
        when(statement.executeQuery(contains("DEZHBAN.OAUTH_ACCESS_TOKEN"))).thenReturn(rows);
        when(rows.next()).thenReturn(true, true, true, false, true, false);
        when(rows.getString("DB_ROLE")).thenReturn("PHYSICAL STANDBY", "PRIMARY");
        when(rows.getString("DB_USER")).thenReturn("DEZHBAN", "DEZHBAN_APP");
        try (var sampler = new OracleReadiness(pool)) {
            sampler.sample();
            assertThat(sampler.ready()).isFalse();
            sampler.sample();
            assertThat(sampler.ready()).isFalse();
            sampler.sample();
            assertThat(sampler.ready()).isFalse();
            sampler.sample();
            assertThat(sampler.ready()).isTrue();
            verify(statement, times(4)).setQueryTimeout(2);
            verify(connection, times(4)).close();
        }
    }

    @Test void noProbeDoesIoAndAFailureRequiresTwoFreshSamples() {
        var clock = new AtomicLong();
        var calls = new AtomicInteger();
        var sampler = new OracleReadiness(() -> {
            if (calls.incrementAndGet() == 2) throw new IllegalStateException("driver detail");
            return true;
        }, clock::get);
        var indicator = new OracleReadinessHealthIndicator(sampler);
        assertThat(sampler.ready()).isFalse();
        sampler.sample();
        for (int i = 0; i < 1000; i++) assertThat(indicator.health().getStatus().getCode()).isEqualTo("UP");
        assertThat(calls.get()).isOne();
        sampler.sample();
        assertThat(indicator.health().getStatus().getCode()).isEqualTo("DOWN");
        sampler.sample();
        assertThat(sampler.ready()).isFalse();
        sampler.sample();
        assertThat(sampler.ready()).isTrue();
        // An unobserved gap must also reset the recovery streak.
        clock.addAndGet(SECONDS.toNanos(15));
        sampler.sample();
        assertThat(sampler.ready()).isFalse();
        sampler.sample();
        assertThat(sampler.ready()).isTrue();
    }

    @Test void staleDuringBlockedBorrowAndLateSuccessIsDiscarded() throws Exception {
        var clock = new AtomicLong();
        var entered = new CountDownLatch(1);
        var release = new CountDownLatch(1);
        var calls = new AtomicInteger();
        var sampler = new OracleReadiness(() -> {
            if (calls.incrementAndGet() == 2) {
                entered.countDown();
                try { return release.await(5, SECONDS); }
                catch (InterruptedException stopped) { throw new IllegalStateException(stopped); }
            }
            return true;
        }, clock::get);
        sampler.sample();
        var thread = Thread.startVirtualThread(sampler::sample);
        try {
            assertThat(entered.await(2, SECONDS)).isTrue();
            clock.set(SECONDS.toNanos(15));
            assertThat(sampler.ready()).isFalse();
            assertThat(sampler.ageSeconds()).isEqualTo(15);
        } finally { release.countDown(); }
        thread.join();
        assertThat(sampler.ready()).isFalse();
        sampler.sample();
        assertThat(sampler.ready()).isFalse();
        sampler.sample();
        assertThat(sampler.ready()).isTrue();
    }
}
