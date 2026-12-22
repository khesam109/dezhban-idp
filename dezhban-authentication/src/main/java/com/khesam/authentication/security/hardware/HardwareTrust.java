package com.khesam.authentication.security.hardware;

import com.khesam.authentication.api.CertificateStatus;
import com.khesam.authentication.data.entity.HardwareCredential;
import com.khesam.authentication.domain.HardwareDenial;
import org.bouncycastle.asn1.pkcs.RSAPublicKey;

import java.io.*;
import java.nio.file.*;
import java.security.*;
import java.security.cert.*;
import java.time.*;
import java.util.*;

import static com.khesam.authentication.domain.LoginReason.*;
import static com.khesam.authentication.security.hardware.HardwarePolicy.*;

/** One operator-approved company issuance path. The validator covers revocation of the full path. */
public final class HardwareTrust {
    private final X509Certificate root;
    private final List<X509Certificate> issuers;
    private final String policyOid;
    private final String profile;
    private final Clock clock;
    private final CertificateStatus validator;

    public HardwareTrust(Path chain, String policyOid, String profile, Clock clock, CertificateStatus validator)
            throws IOException, GeneralSecurityException {
        var path = new ArrayList<X509Certificate>();
        try (var in = Files.newInputStream(chain)) {
            var factory = CertificateFactory.getInstance("X.509");
            for (var cert : factory.generateCertificates(in)) path.add((X509Certificate) cert);
        }
        if (path.isEmpty() || !policyOid.matches("[0-2](\\.[0-9]+)+") || policyOid.equals("2.5.29.32.0")) {
            throw new IllegalArgumentException("Expected a company CA chain and a specific hardware policy OID");
        }
        root = path.removeLast();
        root.verify(root.getPublicKey());
        if (root.getBasicConstraints() < 0 || root.getKeyUsage() == null || !root.getKeyUsage()[5]) {
            throw new IllegalArgumentException("Invalid hardware trust anchor");
        }
        issuers = List.copyOf(path);
        this.policyOid = policyOid;
        this.profile = profile;
        this.clock = clock;
        this.validator = validator;
    }

    public record Leaf(X509Certificate certificate, byte[] fingerprint, byte[] keyFingerprint, Instant expires) {}

    /** Validate the DER bytes and recompute the metadata even for manually provisioned records. */
    public Leaf registered(HardwareCredential stored) {
        var leaf = inspect(stored.certificate());
        var cert = leaf.certificate();
        if (!profile.equals(stored.profile()) || !Arrays.equals(leaf.fingerprint(), stored.fingerprint())
                || !Arrays.equals(leaf.keyFingerprint(), stored.keyFingerprint())
                || !cert.getNotBefore().toInstant().equals(stored.notBefore())
                || !cert.getNotAfter().toInstant().equals(stored.notAfter())) throw new HardwareDenial(CERTIFICATE_INVALID);
        return leaf;
    }

    public Leaf inspect(byte[] der) {
        try {
            if (der.length == 0 || der.length > 16_384) throw new HardwareDenial(CERTIFICATE_INVALID);
            var factory = CertificateFactory.getInstance("X.509");
            var input = new ByteArrayInputStream(der);
            var leaf = (X509Certificate) factory.generateCertificate(input);
            if (input.available() != 0 || !Arrays.equals(der, leaf.getEncoded()) || leaf.getBasicConstraints() != -1
                    || leaf.getKeyUsage() == null || !leaf.getKeyUsage()[0]
                    || !(leaf.getPublicKey() instanceof java.security.interfaces.RSAPublicKey rsa)
                    || rsa.getModulus().bitLength() < 2048 || rsa.getModulus().bitLength() > 4096
                    || rsa.getPublicExponent().compareTo(java.math.BigInteger.valueOf(65537)) < 0) {
                throw new HardwareDenial(CERTIFICATE_INVALID);
            }
            var date = Date.from(clock.instant());
            root.checkValidity(date);
            var path = new ArrayList<>(issuers);
            path.addFirst(leaf);
            var params = new PKIXParameters(Set.of(new TrustAnchor(root, null)));
            params.setDate(date);
            params.setInitialPolicies(Set.of(policyOid));
            params.setExplicitPolicyRequired(true);
            params.setAnyPolicyInhibited(true);
            params.setPolicyMappingInhibited(true);
            // No implicit CRL/OCSP fetches from certificate URLs. requireStatus is mandatory on every use.
            params.setRevocationEnabled(false);
            CertPathValidator.getInstance("PKIX").validate(factory.generateCertPath(path), params);
            var canonical = new RSAPublicKey(rsa.getModulus(), rsa.getPublicExponent()).getEncoded("DER");
            var expires = root.getNotAfter().toInstant();
            for (var cert : path) if (cert.getNotAfter().toInstant().isBefore(expires)) expires = cert.getNotAfter().toInstant();
            return new Leaf(leaf, digest(der), digest(canonical), expires);
        } catch (GeneralSecurityException | IOException malformed) {
            throw new HardwareDenial(CERTIFICATE_INVALID);
        }
    }

    /** Return the exclusive deadline for the final locked decision. No reuse across requests. */
    public Instant requireStatus(Leaf leaf) {
        var requestId = UUID.randomUUID();
        var fingerprint = encode(leaf.fingerprint());
        CertificateStatus.Decision decision;
        try {
            decision = validator.check(requestId, fingerprint, profile);
        } catch (RuntimeException unavailable) {
            throw new HardwareDenial(STATUS_UNAVAILABLE);
        }
        var now = clock.instant();
        if (decision == null || !requestId.equals(decision.requestId()) || !profile.equals(decision.profile())
                || !fingerprint.equals(decision.fingerprint()) || decision.checkedAt() == null || decision.validUntil() == null
                || decision.checkedAt().isAfter(now) || !now.isBefore(decision.checkedAt().plusSeconds(60))
                || !now.isBefore(decision.validUntil())) throw new HardwareDenial(STATUS_UNAVAILABLE);
        if (decision.status() == CertificateStatus.State.REVOKED) throw new HardwareDenial(CERTIFICATE_REVOKED);
        if (decision.status() != CertificateStatus.State.GOOD) throw new HardwareDenial(STATUS_UNAVAILABLE);
        if (!now.isBefore(leaf.expires())) throw new HardwareDenial(CERTIFICATE_INVALID);
        var limit = decision.checkedAt().plusSeconds(60);
        return decision.validUntil().isBefore(limit) ? decision.validUntil() : limit;
    }
}
