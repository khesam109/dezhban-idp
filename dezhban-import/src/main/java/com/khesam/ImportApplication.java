package com.khesam;

import com.khesam.importer.ImportJob;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.annotation.Bean;
import org.springframework.data.auditing.DateTimeProvider;
import org.springframework.data.jpa.repository.config.EnableJpaAuditing;

import java.nio.file.Path;
import java.time.Clock;
import java.time.temporal.ChronoUnit;
import java.util.Optional;

@SpringBootApplication
@EnableJpaAuditing(modifyOnCreate = false, dateTimeProviderRef = "auditTime")
public class ImportApplication {
    @Bean Clock clock() { return Clock.systemUTC(); }

    @Bean DateTimeProvider auditTime(Clock clock) {
        return () -> Optional.of(clock.instant().truncatedTo(ChronoUnit.MICROS));
    }

    public static void main(String[] args) {
        // Never forward command-line options to Boot or echo parser/JDBC exceptions.
        if (args.length != 2 || !("check".equals(args[0]) || "apply".equals(args[0]))) {
            System.err.println("Usage: java -jar dezhban-import.jar check|apply /private/manifest.json");
            System.exit(2);
        }
        try {
            Path file = Path.of(args[1]);
            String pin = System.getenv("DEZHBAN_APPROVED_MANIFEST_SHA256");
            if ("check".equals(args[0])) {
                // No application context or JDBC connection is created in inventory mode.
                System.out.println(ImportJob.check(file, pin));
                return;
            }
            try (var context = new SpringApplicationBuilder(ImportApplication.class).run()) {
                System.out.println(context.getBean(ImportJob.class).run(file, pin));
            }
        } catch (Exception failure) {
            System.err.println("IMPORT_STOPPED. Verify the approved input, connectivity and batch state before retrying.");
            System.exit(1);
        }
    }
}
