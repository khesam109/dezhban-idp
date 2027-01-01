package com.khesam.server.operations;

import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.core.JdbcTemplate;

import javax.sql.DataSource;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.*;
import java.util.function.*;

import static java.util.concurrent.TimeUnit.SECONDS;

/** One writer, lock-free readers. A blocked borrow cannot block or queue probes. */
public final class OracleReadiness implements AutoCloseable {
    private static final long MAX_AGE = SECONDS.toNanos(15);
    private final ScheduledExecutorService worker = Executors.newSingleThreadScheduledExecutor(
            Thread.ofPlatform().daemon().name("oracle-readiness").factory());
    private final BooleanSupplier check;
    private final LongSupplier ticker;
    private volatile Sample latest;

    private record Sample(long finished, int successes) {
        boolean stale(long now) { return now - finished >= MAX_AGE; }
    }

    public OracleReadiness(DataSource pool) throws IOException {
        this(query(pool), System::nanoTime);
    }

    OracleReadiness(BooleanSupplier check, LongSupplier ticker) {
        this.check = check;
        this.ticker = ticker;
    }

    private static BooleanSupplier query(DataSource pool) throws IOException {
        String sql = new ClassPathResource("operations/readiness.sql").getContentAsString(StandardCharsets.UTF_8);
        // Share the runtime pool, never change the normal requests' JDBC timeout.
        var jdbc = new JdbcTemplate(pool);
        jdbc.setQueryTimeout(2);
        return () -> Boolean.TRUE.equals(jdbc.query(sql, rs -> rs.next()
                && "PRIMARY".equals(rs.getString("DB_ROLE")) && "DEZHBAN_APP".equals(rs.getString("DB_USER"))
                && !rs.next()));
    }

    public void start() {
        worker.scheduleWithFixedDelay(this::sample, 0, 5, SECONDS);
    }

    void sample() {
        long start = ticker.getAsLong();
        boolean ok;
        try {
            ok = check.getAsBoolean();
        } catch (RuntimeException unavailable) {
            // Driver messages may contain credentials, URLs or row data.
            ok = false;
        }
        long end = ticker.getAsLong();
        Sample previous = latest;
        int successes = 0;
        if (ok && end - start < MAX_AGE) {
            // First startup success admits traffic. Failure or staleness requires
            // two consecutive fresh successes, even if nobody polled during the gap.
            successes = previous == null ? 2 : previous.stale(end) ? 1 : Math.min(2, previous.successes() + 1);
        }
        latest = new Sample(end, successes);
    }

    public boolean ready() {
        var current = latest;
        return current != null && current.successes() == 2 && !current.stale(ticker.getAsLong());
    }

    public double ageSeconds() {
        var current = latest;
        return current == null ? Double.NaN : (ticker.getAsLong() - current.finished()) / 1e9;
    }

    @Override public void close() { worker.shutdownNow(); }
}
