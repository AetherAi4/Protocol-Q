// Independent Protocol-Q v2 fixture peer using Bouncy Castle CMS and JCA.
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.security.cert.*;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.spec.GCMParameterSpec;
import org.bouncycastle.asn1.*;
import org.bouncycastle.asn1.cms.*;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder;
import org.bouncycastle.cms.*;
import org.bouncycastle.cms.jcajce.*;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.OutputAEADEncryptor;
import org.bouncycastle.operator.jcajce.*;

public final class CmsPeerV2 {
    private static final int ENVELOPE_LIMIT = 16 * 1024 * 1024;
    private static final int FILE_LIMIT = ENVELOPE_LIMIT - 8192;
    private static final int HEADER_SIZE = 80;
    private static final byte[] MAGIC = {'P', 'Q', 'F', 'I', 'L', 'E', 0, 2};
    private static final ASN1ObjectIdentifier AUTH = CMSObjectIdentifiers.authEnvelopedData;
    private static final ASN1ObjectIdentifier KEM_RI = new ASN1ObjectIdentifier("1.2.840.113549.1.9.16.13.3");
    private static final ASN1ObjectIdentifier ML_KEM = new ASN1ObjectIdentifier("2.16.840.1.101.3.4.4.2");
    private static final ASN1ObjectIdentifier ML_DSA = new ASN1ObjectIdentifier("2.16.840.1.101.3.4.3.18");
    private static final ASN1ObjectIdentifier HKDF = new ASN1ObjectIdentifier("1.2.840.113549.1.9.16.3.28");

    private static void require(boolean condition, String reason) throws GeneralSecurityException {
        if (!condition) throw new GeneralSecurityException(reason);
    }

    private static byte[] bounded(Path path, int limit) throws Exception {
        try (InputStream in = Files.newInputStream(path)) {
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            byte[] buffer = new byte[8192];
            int remaining = limit + 1;
            while (remaining > 0) {
                int n = in.read(buffer, 0, Math.min(remaining, buffer.length));
                if (n == -1) break;
                bytes.write(buffer, 0, n);
                remaining -= n;
            }
            require(remaining > 0, "Input exceeds the Protocol-Q v2 " + limit + "-byte limit");
            return bytes.toByteArray();
        }
    }

    static X509Certificate cert(String path) throws Exception {
        String pem = new String(bounded(Paths.get(path), 65536), StandardCharsets.US_ASCII);
        require(pem.matches("\\s*-----BEGIN CERTIFICATE-----\\s+[A-Za-z0-9+/=\\r\\n]+-----END CERTIFICATE-----\\s*"),
            "Supply one authenticated PEM certificate per peer");
        String body = pem.trim().replace("-----BEGIN CERTIFICATE-----", "")
            .replace("-----END CERTIFICATE-----", "").trim();
        byte[] der = Base64.getMimeDecoder().decode(body);
        derValue(der);
        return (X509Certificate) CertificateFactory.getInstance("X.509", "BC")
            .generateCertificate(new ByteArrayInputStream(der));
    }

    private static PrivateKey key(String alg, String path) throws Exception {
        String pem = new String(bounded(Paths.get(path), 65536), StandardCharsets.US_ASCII);
        String body = pem.replace("-----BEGIN PRIVATE KEY-----", "").replace("-----END PRIVATE KEY-----", "");
        return KeyFactory.getInstance(alg, "BC").generatePrivate(
            new PKCS8EncodedKeySpec(Base64.getMimeDecoder().decode(body)));
    }

    private static byte[] pin(X509Certificate certificate, String text) throws Exception {
        require(text.matches("[0-9A-Fa-f]{64}"), "Malformed peer certificate fingerprint");
        byte[] expected = new byte[32];
        for (int i = 0; i < expected.length; ++i) {
            expected[i] = (byte) Integer.parseInt(text.substring(2 * i, 2 * i + 2), 16);
        }
        byte[] actual = MessageDigest.getInstance("SHA-256").digest(certificate.getEncoded());
        require(MessageDigest.isEqual(expected, actual), "Peer certificate fingerprint mismatch");
        return expected;
    }

    private static byte[] pack(byte[] file, byte[] senderPin, byte[] recipientPin) {
        return ByteBuffer.allocate(HEADER_SIZE + file.length).put(MAGIC)
            .put((byte) 1).put((byte) 32).put(senderPin)
            .put((byte) 2).put((byte) 32).put(recipientPin).putInt(file.length).put(file).array();
    }

    private static byte[] unpack(byte[] frame, byte[] senderPin, byte[] recipientPin) throws Exception {
        require(frame.length >= HEADER_SIZE && Arrays.equals(MAGIC, Arrays.copyOf(frame, 8))
            && frame[8] == 1 && frame[9] == 32 && frame[42] == 2 && frame[43] == 32,
            "Malformed Protocol-Q v2 identity frame");
        long size = Integer.toUnsignedLong(ByteBuffer.wrap(frame, 76, 4).getInt());
        require(size <= FILE_LIMIT && frame.length == HEADER_SIZE + size, "Invalid Protocol-Q v2 file length");
        require(MessageDigest.isEqual(senderPin, Arrays.copyOfRange(frame, 10, 42)),
            "Protected sender fingerprint mismatch");
        require(MessageDigest.isEqual(recipientPin, Arrays.copyOfRange(frame, 44, 76)),
            "Protected recipient fingerprint mismatch");
        return Arrays.copyOfRange(frame, HEADER_SIZE, frame.length);
    }

    private static ASN1Primitive derValue(byte[] wire) throws Exception {
        try {
            ASN1Primitive value = ASN1Primitive.fromByteArray(wire);
            require(Arrays.equals(wire, value.getEncoded(ASN1Encoding.DER)), "Invalid CMS or certificate DER");
            return value;
        } catch (java.io.IOException | IllegalArgumentException error) {
            throw new GeneralSecurityException("Invalid CMS or certificate DER", error);
        }
    }

    private static boolean algorithm(AlgorithmIdentifier algorithm, ASN1ObjectIdentifier oid) {
        return oid.equals(algorithm.getAlgorithm()) && algorithm.getParameters() == null;
    }

    private static void checkEncryption(AuthEnvelopedData envelope) throws Exception {
        ASN1Set recipients = envelope.getRecipientInfos();
        require(envelope.getVersion().hasValue(0) && recipients.size() == 1, "Invalid Protocol-Q v2 recipients");
        RecipientInfo recipient = RecipientInfo.getInstance(recipients.getObjectAt(0));
        require(recipient.getInfo() instanceof OtherRecipientInfo, "Expected a KEM recipient");
        OtherRecipientInfo other = (OtherRecipientInfo) recipient.getInfo();
        require(KEM_RI.equals(other.getType()), "Expected KEMRecipientInfo");
        KEMRecipientInfo kem = KEMRecipientInfo.getInstance(other.getValue());
        require(kem.getKekLength() == 32
            && algorithm(kem.getKem(), ML_KEM) && algorithm(kem.getKdf(), HKDF)
            && algorithm(kem.getWrap(), CMSAlgorithm.AES256_WRAP), "Invalid Protocol-Q v2 KEM suite");
        EncryptedContentInfo info = envelope.getAuthEncryptedContentInfo();
        AlgorithmIdentifier gcm = info.getContentEncryptionAlgorithm();
        require(CMSObjectIdentifiers.data.equals(info.getContentType()) && info.getEncryptedContent() != null
            && CMSAlgorithm.AES256_GCM.equals(gcm.getAlgorithm()) && gcm.getParameters() != null,
            "Invalid Protocol-Q v2 content encryption");
        GCMParameters params = GCMParameters.getInstance(gcm.getParameters());
        require(params.getNonce().length == 12 && params.getIcvLen() == 16 && envelope.getMac().getOctets().length == 16,
            "Invalid Protocol-Q v2 GCM parameters");
    }

    // Also used by the fixture generator to authenticate deliberately invalid frames.
    static byte[] sealFrame(byte[] frame, X509Certificate recipient, X509Certificate sender, String keyPath)
            throws Exception {
        CMSAuthEnvelopedDataGenerator env = new CMSAuthEnvelopedDataGenerator();
        env.addRecipientInfoGenerator(new JceKEMRecipientInfoGenerator(recipient, CMSAlgorithm.AES256_WRAP)
            .setProvider("BC").setKDF(new AlgorithmIdentifier(HKDF)));
        byte[] nonce = new byte[12];
        new SecureRandom().nextBytes(nonce);
        AlgorithmParameters params = AlgorithmParameters.getInstance("GCM", "BC");
        params.init(new GCMParameterSpec(128, nonce));
        OutputAEADEncryptor enc = (OutputAEADEncryptor) new JceCMSContentEncryptorBuilder(CMSAlgorithm.AES256_GCM)
            .setProvider("BC").setAlgorithmParameters(params).build();
        AuthEnvelopedData encrypted = AuthEnvelopedData.getInstance(
            env.generate(new CMSProcessableByteArray(frame), enc).toASN1Structure().getContent());
        return sign(encrypted.getEncoded(ASN1Encoding.DER), sender, keyPath);
    }

    static byte[] sign(byte[] encrypted, X509Certificate sender, String keyPath) throws Exception {
        CMSSignedDataGenerator sig = new CMSSignedDataGenerator();
        sig.addSignerInfoGenerator(new JcaSignerInfoGeneratorBuilder(
            new JcaDigestCalculatorProviderBuilder().setProvider("BC").build()).build(
            new JcaContentSignerBuilder("ML-DSA-65").setProvider("BC").build(key("ML-DSA", keyPath)), sender));
        return sig.generate(new CMSProcessableByteArray(AUTH, encrypted), true)
            .toASN1Structure().getEncoded(ASN1Encoding.DER);
    }

    private static byte[] open(byte[] wire, X509Certificate recipient, X509Certificate sender, String keyPath,
                               byte[] senderPin, byte[] recipientPin) throws Exception {
        ContentInfo outer = ContentInfo.getInstance(derValue(wire));
        require(CMSObjectIdentifiers.signedData.equals(outer.getContentType()), "Expected CMS SignedData");
        CMSSignedData signed = new CMSSignedData(outer);
        require(AUTH.getId().equals(signed.getSignedContentTypeOID()) && signed.getSignedContent() != null,
            "CMS message is outside the Protocol-Q v2 profile");
        require(signed.getVersion() == 3 && signed.getSignerInfos().size() == 1, "Expected one Protocol-Q v2 signer");
        SignerInformation info = signed.getSignerInfos().getSigners().iterator().next();
        require(info.getSignedAttributes() != null && ML_DSA.getId().equals(info.getEncryptionAlgOID())
            && info.getEncryptionAlgParams() == null
            && info.getSID().match(new JcaX509CertificateHolder(sender))
            && info.verify(new JcaSimpleSignerInfoVerifierBuilder().setProvider("BC").build(sender.getPublicKey())),
            "Protocol-Q v2 signature verification failed");
        AuthEnvelopedData value = AuthEnvelopedData.getInstance(derValue((byte[]) signed.getSignedContent().getContent()));
        checkEncryption(value);
        CMSAuthEnvelopedData encrypted = new CMSAuthEnvelopedData(new ContentInfo(AUTH, value));
        RecipientInformation ri = encrypted.getRecipientInfos().get(new JceKEMRecipientId(recipient));
        require(ri != null, "Expected the pinned Protocol-Q v2 recipient");
        byte[] frame = ri.getContent(new JceKEMAuthEnvelopedRecipient(key("ML-KEM", keyPath)).setProvider("BC"));
        return unpack(frame, senderPin, recipientPin);
    }

    private static void publish(Path output, byte[] data) throws Exception {
        Path stage = Files.createTempFile(output.toAbsolutePath().getParent(), ".protocol-q-", ".tmp");
        try {
            Files.write(stage, data);
            Files.createLink(output, stage);
        } finally {
            Files.delete(stage);
        }
    }

    public static void main(String[] args) {
        try {
            require(args.length == 8 && ("seal".equals(args[0]) || "open".equals(args[0])),
                "Expected seal|open recipient-cert sender-cert key input output sender-pin recipient-pin");
            Security.addProvider(new BouncyCastleProvider());
            X509Certificate recipient = cert(args[1]), sender = cert(args[2]);
            byte[] senderPin = pin(sender, args[6]), recipientPin = pin(recipient, args[7]);
            boolean sealing = "seal".equals(args[0]);
            byte[] input = bounded(Paths.get(args[4]), sealing ? FILE_LIMIT : ENVELOPE_LIMIT);
            byte[] output;
            if (sealing) {
                output = sealFrame(pack(input, senderPin, recipientPin), recipient, sender, args[3]);
                require(output.length <= ENVELOPE_LIMIT, "Result exceeds the 16 MiB envelope limit");
            } else {
                output = open(input, recipient, sender, args[3], senderPin, recipientPin);
            }
            publish(Paths.get(args[5]), output);
        } catch (Exception error) {
            System.err.println("Protocol-Q refused: " + error.getMessage());
            System.exit(2);
        }
    }
}
