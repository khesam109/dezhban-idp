package com.khesam.server.config;

import com.khesam.authentication.application.HardwareProvisioner;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.UUID;

@Component
@ConditionalOnProperty(name = "dezhban.hardware.subject")
@Profile("hardware-provision & !hardware & !migrate")
final class HardwareProvisioningCommand implements ApplicationRunner {
    private final HardwareProvisioner provisioner;
    private final UUID subject;
    private final String operator;
    private final Path certificate;

    HardwareProvisioningCommand(HardwareProvisioner provisioner,
            @Value("${dezhban.hardware.subject}") UUID subject,
            @Value("${dezhban.hardware.operator}") String operator,
            @Value("${dezhban.hardware.certificate}") Path certificate) {
        this.provisioner = provisioner;
        this.subject = subject;
        this.operator = operator;
        this.certificate = certificate;
    }

    @Override public void run(ApplicationArguments args) throws IOException {
        byte[] der;
        try (var in = Files.newInputStream(certificate)) { der = in.readNBytes(16_385); }
        var id = provisioner.bind(subject, operator, der, request -> {
            System.out.printf("SOKAN_BIND %s %s %s%n", request.format(), request.scheme(), request.message());
            System.out.flush();
            // The token PIN stays in the middleware. Read only the base64url signature, never an argument.
            try {
                var response = new StringBuilder();
                for (int c; (c = System.in.read()) >= 0 && c != '\n';) {
                    if (response.length() >= 43_692) throw new IllegalArgumentException("Signature too large");
                    response.append((char) c);
                }
                return response.toString().stripTrailing();
            } catch (IOException failure) {
                throw new UncheckedIOException(failure);
            }
        });
        System.out.println("Registered hardware authenticator " + id);
    }
}
