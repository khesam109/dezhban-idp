package com.khesam.authentication.security.hardware;

import com.khesam.authentication.api.HardwareTokens.*;
import com.khesam.authentication.domain.HardwareDenial;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.cms.CMSObjectIdentifiers;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.RSASSAPSSparams;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cms.*;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

import java.math.BigInteger;
import java.security.*;
import java.security.cert.X509Certificate;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.util.*;

import static com.khesam.authentication.api.HardwareTokens.Format.*;
import static com.khesam.authentication.api.HardwareTokens.Scheme.*;
import static com.khesam.authentication.domain.LoginReason.*;
import static com.khesam.authentication.security.hardware.HardwarePolicy.encode;

public final class HardwareSignatures {
    // Scope the provider to CMS verification instead of modifying JVM-wide provider ordering.
    private static final Provider BC = new BouncyCastleProvider();
    private static final String SHA256 = NISTObjectIdentifiers.id_sha256.getId();
    private static final PSSParameterSpec PSS = new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1);

    private HardwareSignatures() {}

    public static byte[] decode(String value, int limit) {
        if (value == null || value.isEmpty() || value.length() > (4 * limit + 2) / 3) throw new HardwareDenial(INVALID_SIGNATURE);
        try {
            var bytes = Base64.getUrlDecoder().decode(value);
            if (!encode(bytes).equals(value)) throw new HardwareDenial(INVALID_SIGNATURE);
            return bytes;
        } catch (IllegalArgumentException malformed) {
            throw new HardwareDenial(INVALID_SIGNATURE);
        }
    }

    public static void verify(Challenge expected, Submission response, X509Certificate leaf) {
        if (!expected.format().name().equals(response.format())) throw new HardwareDenial(FORMAT_MISMATCH);
        if (!expected.id().equals(response.id())) throw new HardwareDenial(INVALID_CHALLENGE);
        var message = decode(expected.message(), 1024);
        var signature = decode(response.signature(), expected.format() == RAW_RSA ? 512 : 32_768);
        try {
            boolean valid = expected.format() == RAW_RSA
                    ? raw(message, signature, expected.scheme(), leaf)
                    : cms(message, signature, expected.format(), expected.scheme(), leaf);
            if (!valid) throw new HardwareDenial(INVALID_SIGNATURE);
        } catch (HardwareDenial denied) {
            throw denied;
        } catch (Exception malformed) {
            // Neither vendor error text nor attacker-controlled ASN.1 belongs in the audit record.
            throw new HardwareDenial(INVALID_SIGNATURE);
        }
    }

    private static boolean raw(byte[] message, byte[] signature, Scheme scheme, X509Certificate leaf)
            throws GeneralSecurityException {
        var verifier = Signature.getInstance(scheme == PSS_SHA256 ? "RSASSA-PSS" : "SHA256withRSA");
        if (scheme == PSS_SHA256) verifier.setParameter(PSS);
        verifier.initVerify(leaf.getPublicKey());
        verifier.update(message);
        return verifier.verify(signature);
    }

    private static boolean cms(byte[] message, byte[] envelope, Format format, Scheme scheme, X509Certificate leaf)
            throws Exception {
        var info = ContentInfo.getInstance(ASN1Primitive.fromByteArray(envelope));
        if (!CMSObjectIdentifiers.signedData.equals(info.getContentType())) return false;
        var data = new CMSSignedData(info);
        if (!CMSObjectIdentifiers.data.equals(data.getSignedContentType())) return false;
        // Check for embedded content BEFORE supplying external bytes. Otherwise a detached API can hide it.
        if (data.isDetachedSignature() != (format == CMS_DETACHED)) throw new HardwareDenial(FORMAT_MISMATCH);
        if (format == CMS_DETACHED) {
            data = new CMSSignedData(new CMSProcessableByteArray(message), info);
        } else if (!Arrays.equals(message, (byte[]) data.getSignedContent().getContent())) return false;

        var signers = data.getSignerInfos().getSigners();
        if (signers.size() != 1 || data.getDigestAlgorithmIDs().size() != 1
                || !data.getDigestAlgorithmIDs().iterator().next().getAlgorithm().equals(NISTObjectIdentifiers.id_sha256)) {
            return false;
        }
        var signer = signers.iterator().next();
        var enrolled = new X509CertificateHolder(leaf.getEncoded());
        if (!signer.getSID().match(enrolled) || !SHA256.equals(signer.getDigestAlgOID())
                || !permitted(signer, scheme) || signer.getUnsignedAttributes() != null) return false;
        int matches = 0;
        for (var supplied : data.getCertificates().getMatches(null)) {
            if (signer.getSID().match(supplied) && (++matches > 1 || !enrolled.equals(supplied))) return false;
        }
        // BC verifies the message digest and content type when signed attributes are present.
        // Use the registered key even if the CMS envelope happens to carry its own certificate chain.
        return signer.verify(new JcaSimpleSignerInfoVerifierBuilder().setProvider(BC).build(leaf.getPublicKey()));
    }

    private static boolean permitted(SignerInformation signer, Scheme scheme) throws Exception {
        var oid = signer.getEncryptionAlgOID();
        if (scheme == PKCS1_SHA256) {
            return PKCSObjectIdentifiers.rsaEncryption.getId().equals(oid)
                    || PKCSObjectIdentifiers.sha256WithRSAEncryption.getId().equals(oid);
        }
        if (!PKCSObjectIdentifiers.id_RSASSA_PSS.getId().equals(oid) || signer.getEncryptionAlgParams() == null) return false;
        var params = RSASSAPSSparams.getInstance(ASN1Primitive.fromByteArray(signer.getEncryptionAlgParams()));
        var mgf = params.getMaskGenAlgorithm();
        return SHA256.equals(params.getHashAlgorithm().getAlgorithm().getId())
                && PKCSObjectIdentifiers.id_mgf1.equals(mgf.getAlgorithm())
                && SHA256.equals(AlgorithmIdentifier.getInstance(mgf.getParameters()).getAlgorithm().getId())
                && BigInteger.valueOf(32).equals(params.getSaltLength()) && BigInteger.ONE.equals(params.getTrailerField());
    }
}
