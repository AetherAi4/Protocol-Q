// Standalone Bouncy Castle CMS peer for public interoperability fixtures.
import java.nio.file.*;
import java.security.*;
import java.security.cert.*;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Base64;
import org.bouncycastle.asn1.*;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.cms.*;
import org.bouncycastle.cms.jcajce.*;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.*;
import javax.crypto.spec.GCMParameterSpec;

public final class CmsPeer {
    private static X509Certificate cert(String path) throws Exception {
        try (java.io.InputStream in = Files.newInputStream(Paths.get(path))) {
            return (X509Certificate) CertificateFactory.getInstance("X.509", "BC").generateCertificate(in);
        }
    }

    private static PrivateKey key(String alg, String path) throws Exception {
        String pem = new String(Files.readAllBytes(Paths.get(path)), "US-ASCII");
        String body = pem.replace("-----BEGIN PRIVATE KEY-----", "").replace("-----END PRIVATE KEY-----", "");
        return KeyFactory.getInstance(alg, "BC").generatePrivate(
            new PKCS8EncodedKeySpec(Base64.getMimeDecoder().decode(body)));
    }

    public static void main(String[] args) throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        X509Certificate recipient = cert(args[1]), sender = cert(args[2]);
        byte[] input = Files.readAllBytes(Paths.get(args[4])), output;
        if ("seal".equals(args[0])) {
            CMSAuthEnvelopedDataGenerator env = new CMSAuthEnvelopedDataGenerator();
            env.addRecipientInfoGenerator(new JceKEMRecipientInfoGenerator(recipient, CMSAlgorithm.AES256_WRAP)
                .setProvider("BC").setKDF(new AlgorithmIdentifier(new ASN1ObjectIdentifier("1.2.840.113549.1.9.16.3.28"))));
            byte[] nonce = new byte[12];
            new SecureRandom().nextBytes(nonce);
            AlgorithmParameters params = AlgorithmParameters.getInstance("GCM", "BC");
            params.init(new GCMParameterSpec(128, nonce));
            org.bouncycastle.operator.OutputAEADEncryptor enc = (org.bouncycastle.operator.OutputAEADEncryptor)
                new JceCMSContentEncryptorBuilder(CMSAlgorithm.AES256_GCM).setProvider("BC").setAlgorithmParameters(params).build();
            byte[] encrypted = env.generate(new CMSProcessableByteArray(input), enc)
                .toASN1Structure().getEncoded(ASN1Encoding.DER);
            CMSSignedDataGenerator sig = new CMSSignedDataGenerator();
            sig.addSignerInfoGenerator(new JcaSignerInfoGeneratorBuilder(
                new JcaDigestCalculatorProviderBuilder().setProvider("BC").build()).build(
                new JcaContentSignerBuilder("ML-DSA-65").setProvider("BC").build(key("ML-DSA", args[3])), sender));
            output = sig.generate(new CMSProcessableByteArray(encrypted), true).toASN1Structure().getEncoded(ASN1Encoding.DER);
        } else if ("open".equals(args[0])) {
            CMSSignedData signed = new CMSSignedData(input);
            if (signed.getSignerInfos().size() != 1) throw new SignatureException();
            SignerInformation info = signed.getSignerInfos().getSigners().iterator().next();
            if (!info.verify(new JcaSimpleSignerInfoVerifierBuilder().setProvider("BC").build(sender)))
                throw new SignatureException();
            CMSAuthEnvelopedData encrypted = new CMSAuthEnvelopedData((byte[])signed.getSignedContent().getContent());
            RecipientInformation ri = encrypted.getRecipientInfos().get(new JceKEMRecipientId(recipient));
            if (ri == null || encrypted.getRecipientInfos().size() != 1) throw new GeneralSecurityException();
            output = ri.getContent(new JceKEMAuthEnvelopedRecipient(key("ML-KEM", args[3])).setProvider("BC"));
        } else throw new IllegalArgumentException("Expected seal or open");
        Files.write(Paths.get(args[5]), output, StandardOpenOption.CREATE_NEW);
    }
}
