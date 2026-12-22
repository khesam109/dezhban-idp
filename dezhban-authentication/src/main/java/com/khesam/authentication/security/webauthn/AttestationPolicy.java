package com.khesam.authentication.security.webauthn;

import com.khesam.authentication.api.WebAuthn.Denied;
import com.webauthn4j.data.attestation.authenticator.AAGUID;
import com.webauthn4j.data.attestation.statement.CertificateBaseAttestationStatement;
import com.webauthn4j.data.attestation.statement.PackedAttestationStatement;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.cert.*;
import java.time.Clock;
import java.time.Instant;
import java.util.*;

import static com.webauthn4j.data.attestation.statement.COSEAlgorithmIdentifier.ES256;

/** A single operator-reviewed model and dedicated batch certificate. No system CA fallback. */
@Component
@Profile("webauthn & !migrate")
public final class AttestationPolicy {
    private final X509Certificate root;
    private final X509CRL crl;
    private final UUID model;
    private final byte[] batch;
    private final Instant validUntil;
    private final Clock clock;
    private final String origin, rpId, profile, version, metadata;
    private final byte[] rootDigest;

    public AttestationPolicy(Clock clock, @Value("${dezhban.webauthn.origin}") String origin,
            @Value("${dezhban.webauthn.rp-id}") String rpId, @Value("${dezhban.webauthn.profile}") String profile,
            @Value("${dezhban.webauthn.version}") String version, @Value("${dezhban.webauthn.metadata}") String metadata,
            @Value("${dezhban.webauthn.valid-until}") String validUntil, @Value("${dezhban.webauthn.model}") UUID model,
            @Value("${dezhban.webauthn.batch-sha256}") String batch, @Value("${dezhban.webauthn.root}") Path ca,
            @Value("${dezhban.webauthn.crl}") Path revocations) throws GeneralSecurityException, IOException {
        var uri = URI.create(origin);
        // Scope this first deployment to a single host. Never infer the RP from a Host header.
        if (!"https".equals(uri.getScheme()) || !rpId.equals(uri.getHost()) || rpId.isBlank()
                || !origin.equals("https://" + rpId + (uri.getPort() < 0 ? "" : ":" + uri.getPort()))
                || !profile.matches("[a-zA-Z0-9._-]{1,64}") || !version.matches("[a-zA-Z0-9._-]{1,64}")
                || metadata.isBlank() || metadata.length() > 128 || model.equals(new UUID(0, 0))
                || !batch.matches("[a-fA-F0-9]{64}")) throw new IllegalArgumentException("Invalid WebAuthn policy");
        this.clock = clock;
        this.origin = origin;
        this.rpId = rpId;
        this.profile = profile;
        this.version = version;
        this.metadata = metadata;
        this.model = model;
        this.batch = HexFormat.of().parseHex(batch);
        this.validUntil = Instant.parse(validUntil);
        var factory = CertificateFactory.getInstance("X.509");
        try (var cert = Files.newInputStream(ca); var list = Files.newInputStream(revocations)) {
            root = (X509Certificate) factory.generateCertificate(cert);
            crl = (X509CRL) factory.generateCRL(list);
        }
        root.verify(root.getPublicKey());
        rootDigest = digest(root.getEncoded());
        crl.verify(root.getPublicKey());
        if (root.getBasicConstraints() < 0 || root.getKeyUsage() == null || !root.getKeyUsage()[5]
                || !root.getKeyUsage()[6] || !root.getSubjectX500Principal().equals(crl.getIssuerX500Principal())
                || crl.getNextUpdate() == null || crl.getExtensionValue("2.5.29.27") != null
                || crl.getExtensionValue("2.5.29.28") != null) throw new Denied();
        current();
    }

    public void current() {
        var now = clock.instant();
        if (!now.isBefore(validUntil) || now.isBefore(crl.getThisUpdate().toInstant())
                || !now.isBefore(crl.getNextUpdate().toInstant()) || now.isBefore(root.getNotBefore().toInstant())
                || !now.isBefore(root.getNotAfter().toInstant())) throw new Denied();
    }

    void check(AAGUID aaguid, CertificateBaseAttestationStatement statement, Instant ignored) {
        current();
        if (!model.equals(aaguid.getValue()) || !(statement instanceof PackedAttestationStatement packed)
                || !ES256.equals(packed.getAlg()) || packed.getX5c() == null || packed.getX5c().size() != 1) {
            throw new Denied();
        }
        try {
            var cert = packed.getX5c().get(0);
            if (!MessageDigest.isEqual(batch, digest(cert.getEncoded())) || cert.getBasicConstraints() != -1
                    || cert.getKeyUsage() == null || !cert.getKeyUsage()[0] || crl.isRevoked(cert)) throw new Denied();
            var params = new PKIXParameters(Set.of(new TrustAnchor(root, null)));
            params.setDate(Date.from(clock.instant()));
            // The profile admits only a direct leaf. Require its full issuer CRL locally, no soft failure or OCSP.
            var validator = CertPathValidator.getInstance("PKIX");
            var checker = (PKIXRevocationChecker) validator.getRevocationChecker();
            checker.setOptions(Set.of(PKIXRevocationChecker.Option.PREFER_CRLS, PKIXRevocationChecker.Option.NO_FALLBACK));
            params.addCertStore(CertStore.getInstance("Collection", new CollectionCertStoreParameters(List.of(crl))));
            params.addCertPathChecker(checker);
            validator.validate(packed.getX5c().createCertPath(), params);
        } catch (GeneralSecurityException invalid) {
            throw new Denied();
        }
    }

    public static byte[] digest(byte[] bytes) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(bytes);
        } catch (GeneralSecurityException missing) {
            throw new IllegalStateException(missing);
        }
    }

    public byte[] rootDigest() { return rootDigest.clone(); }
    public String profile() { return profile; }
    public String version() { return version; }
    public String metadata() { return metadata; }
    public String rpId() { return rpId; }
    public String origin() { return origin; }
}
