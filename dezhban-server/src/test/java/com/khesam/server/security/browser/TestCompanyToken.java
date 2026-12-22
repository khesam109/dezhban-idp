package com.khesam.server.security.browser;

import com.khesam.authentication.api.HardwareTokens.*;
import com.khesam.authentication.security.hardware.HardwarePolicy;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.*;
import org.bouncycastle.cert.jcajce.*;
import org.bouncycastle.cms.*;
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.*;

import java.math.BigInteger;
import java.security.*;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.*;

import static com.khesam.authentication.security.hardware.HardwarePolicy.encode;

/** Ephemeral software fixture only. Exercises real RSA, X.509 and CMS without trusting test keys in production. */
final class TestCompanyToken {
    static final String POLICY = "1.3.6.1.4.1.32473.8";
    private static final Provider BC = new BouncyCastleProvider();
    private static final X500Name ISSUER = new X500Name("CN=Test Company CA");
    private final KeyPair issuer = generate();
    final KeyPair token = generate();
    final X509Certificate root;
    final X509Certificate leaf;

    TestCompanyToken() throws Exception {
        root = issue(issuer, true, Instant.now().plusSeconds(86400));
        leaf = issue(token, false, Instant.now().plusSeconds(3600));
    }

    static KeyPair generate() throws Exception {
        var generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        return generator.generateKeyPair();
    }

    X509Certificate issue(KeyPair subject, boolean ca, Instant until) throws Exception {
        var cert = new JcaX509v3CertificateBuilder(ISSUER, new BigInteger(128, new SecureRandom()),
                Date.from(Instant.now().minusSeconds(120)), Date.from(until),
                ca ? ISSUER : new X500Name("CN=Test Sokan"), subject.getPublic());
        cert.addExtension(Extension.basicConstraints, true, new BasicConstraints(ca));
        cert.addExtension(Extension.keyUsage, true, new KeyUsage(ca ? KeyUsage.keyCertSign : KeyUsage.digitalSignature));
        if (!ca) cert.addExtension(Extension.certificatePolicies, false,
                new CertificatePolicies(new PolicyInformation(new ASN1ObjectIdentifier(POLICY))));
        return new JcaX509CertificateConverter().setProvider(BC).getCertificate(
                cert.build(new JcaContentSignerBuilder("SHA256withRSA").build(issuer.getPrivate())));
    }

    Submission sign(Challenge challenge) throws Exception {
        return sign(challenge, token, leaf);
    }

    Submission sign(Challenge challenge, KeyPair pair, X509Certificate certificate) throws Exception {
        var input = Base64.getUrlDecoder().decode(challenge.message());
        var algorithm = challenge.scheme() == Scheme.PSS_SHA256 ? "SHA256withRSAandMGF1" : "SHA256withRSA";
        var signer = new JcaContentSignerBuilder(algorithm).setProvider(BC).build(pair.getPrivate());
        byte[] signature;
        if (challenge.format() == Format.RAW_RSA) {
            signer.getOutputStream().write(input);
            signature = signer.getSignature();
        } else {
            var cms = new CMSSignedDataGenerator();
            cms.addSignerInfoGenerator(new JcaSignerInfoGeneratorBuilder(
                    new JcaDigestCalculatorProviderBuilder().setProvider(BC).build()).build(signer, certificate));
            cms.addCertificate(new JcaX509CertificateHolder(certificate));
            signature = cms.generate(new CMSProcessableByteArray(input), challenge.format() == Format.CMS_ATTACHED)
                    .getEncoded();
        }
        return new Submission(challenge.id(), challenge.format().name(),
                encode(HardwarePolicy.digest(certificate.getEncoded())), encode(signature));
    }
}
