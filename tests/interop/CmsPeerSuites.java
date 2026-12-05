// Independent Protocol-Q peer for Lane 32, written on the Bouncy Castle CMS and JCA APIs.
//
// It seals and opens all three suites (v1, cnsa2, slh192) in all three layouts (v1, v2, v2-psk)
// and, unlike CmsPeer.java, enforces the suite table itself when opening, so suite controls count
// on a Bouncy Castle receiver too. The pre-shared key layer is reimplemented here from the format
// in PROFILE-v2.md, not ported from protocol_q/psk.py.
//
//   seal SUITE LAYOUT RECIPIENT_CERT SENDER_CERT SENDER_KEY INPUT OUTPUT SENDER_PIN RECIPIENT_PIN [PSK_FILE]
//   open SUITE LAYOUT RECIPIENT_CERT SENDER_CERT RECIPIENT_KEY INPUT OUTPUT SENDER_PIN RECIPIENT_PIN [PSK_FILE]
//   psk-kat KEY_HEX SALT_HEX NONCE_HEX SENDER_PIN_HEX RECIPIENT_PIN_HEX PLAINTEXT_HEX   (prints the layer, hex)
//   psk-open KEY_HEX SENDER_PIN_HEX RECIPIENT_PIN_HEX LAYER_HEX                          (prints the plaintext, hex)
//   digest-of WIRE                                                                        (prints the signer's digest OID)
//
// Pins are 64 hex digits (SHA-256 of each certificate's DER); pass "-" for both in the v1 layout.
// Exit 0 on success. Exit 2, nothing written, on any refusal.
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.security.cert.*;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.*;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.asn1.*;
import org.bouncycastle.asn1.cms.*;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder;
import org.bouncycastle.cms.*;
import org.bouncycastle.cms.jcajce.*;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.params.HKDFParameters;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.OutputAEADEncryptor;
import org.bouncycastle.operator.jcajce.*;

public final class CmsPeerSuites {
    static final int ENVELOPE_LIMIT = 16 * 1024 * 1024;
    static final int FILE_LIMIT = ENVELOPE_LIMIT - 8192;
    static final int HEADER_SIZE = 80;
    static final byte[] MAGIC = {'P', 'Q', 'F', 'I', 'L', 'E', 0, 2};
    static final byte[] MAGIC_PSK = {'P', 'Q', 'F', 'I', 'L', 'E', 0, 3};
    static final byte[] PSK_LABEL = "protocol-q pre-shared key layer v1\0".getBytes(StandardCharsets.US_ASCII);
    static final int PSK_SALT = 32, PSK_NONCE = 12, PSK_TAG = 16, PSK_MIN = 32, PSK_MAX = 1024;
    static final ASN1ObjectIdentifier AUTH = CMSObjectIdentifiers.authEnvelopedData;
    static final ASN1ObjectIdentifier KEM_RI = new ASN1ObjectIdentifier("1.2.840.113549.1.9.16.13.3"); // RFC 9629 §3
    static final ASN1ObjectIdentifier SHA512 = new ASN1ObjectIdentifier("2.16.840.1.101.3.4.2.3");     // RFC 5754 §2.4

    // The suite table, written from PROFILE.md and prereg/suites.md, not read from protocol_q/provider.py.
    static final class Suite {
        final String name, signer, keyFactory, kem, signature, kdf;
        final ASN1ObjectIdentifier digest; // null: v1 never constrained the signed-attribute digest
        Suite(String name, String signer, String keyFactory, String kem, String signature, String kdf, ASN1ObjectIdentifier digest) {
            this.name = name; this.signer = signer; this.keyFactory = keyFactory;
            this.kem = kem; this.signature = signature; this.kdf = kdf; this.digest = digest;
        }
    }
    static final Map<String, Suite> SUITES = new HashMap<>();
    static {
        // ML-KEM OIDs: RFC 9936 §3. ML-DSA: RFC 9882 §2. SLH-DSA: RFC 9814 §3. HKDF: RFC 8619 §2.
        SUITES.put("v1", new Suite("v1", "ML-DSA-65", "ML-DSA", "2.16.840.1.101.3.4.4.2",
            "2.16.840.1.101.3.4.3.18", "1.2.840.113549.1.9.16.3.28", null));
        SUITES.put("cnsa2", new Suite("cnsa2", "ML-DSA-87", "ML-DSA", "2.16.840.1.101.3.4.4.3",
            "2.16.840.1.101.3.4.3.19", "1.2.840.113549.1.9.16.3.29", SHA512));
        SUITES.put("slh192", new Suite("slh192", "SLH-DSA-SHA2-192S", "SLH-DSA", "2.16.840.1.101.3.4.4.2",
            "2.16.840.1.101.3.4.3.22", "1.2.840.113549.1.9.16.3.28", SHA512));
    }

    static void require(boolean condition, String reason) throws GeneralSecurityException {
        if (!condition) throw new GeneralSecurityException(reason);
    }

    static byte[] bounded(Path path, int limit) throws Exception {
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
            require(remaining > 0, "Input exceeds the " + limit + "-byte limit");
            return bytes.toByteArray();
        }
    }

    static ASN1Primitive der(byte[] wire) throws Exception {
        try {
            ASN1Primitive value = ASN1Primitive.fromByteArray(wire);
            require(Arrays.equals(wire, value.getEncoded(ASN1Encoding.DER)), "Invalid DER");
            return value;
        } catch (java.io.IOException | IllegalArgumentException error) {
            throw new GeneralSecurityException("Invalid DER", error);
        }
    }

    static X509Certificate cert(String path) throws Exception {
        String pem = new String(bounded(Paths.get(path), 65536), StandardCharsets.US_ASCII);
        require(pem.matches("\\s*-----BEGIN CERTIFICATE-----\\s+[A-Za-z0-9+/=\\r\\n]+-----END CERTIFICATE-----\\s*"),
            "Supply one PEM certificate per peer");
        String body = pem.trim().replace("-----BEGIN CERTIFICATE-----", "").replace("-----END CERTIFICATE-----", "").trim();
        byte[] encoded = Base64.getMimeDecoder().decode(body);
        der(encoded);
        return (X509Certificate) CertificateFactory.getInstance("X.509", "BC").generateCertificate(new ByteArrayInputStream(encoded));
    }

    static PrivateKey key(String alg, String path) throws Exception {
        String pem = new String(bounded(Paths.get(path), 65536), StandardCharsets.US_ASCII);
        String body = pem.replace("-----BEGIN PRIVATE KEY-----", "").replace("-----END PRIVATE KEY-----", "");
        return KeyFactory.getInstance(alg, "BC").generatePrivate(new PKCS8EncodedKeySpec(Base64.getMimeDecoder().decode(body)));
    }

    static byte[] hex(String text) throws GeneralSecurityException {
        require(text.length() % 2 == 0 && text.matches("[0-9A-Fa-f]*"), "Malformed hex");
        byte[] out = new byte[text.length() / 2];
        for (int i = 0; i < out.length; ++i) out[i] = (byte) Integer.parseInt(text.substring(2 * i, 2 * i + 2), 16);
        return out;
    }

    static String toHex(byte[] data) {
        StringBuilder sb = new StringBuilder();
        for (byte b : data) sb.append(String.format("%02x", b & 0xff));
        return sb.toString();
    }

    static byte[] pin(X509Certificate certificate, String text) throws Exception {
        require(text.matches("[0-9A-Fa-f]{64}"), "Malformed peer certificate fingerprint");
        byte[] expected = hex(text);
        require(MessageDigest.isEqual(expected, MessageDigest.getInstance("SHA-256").digest(certificate.getEncoded())),
            "Peer certificate fingerprint mismatch");
        return expected;
    }

    // ---------------------------------------------------------------- pre-shared key layer

    static byte[] pskInfo(byte[] senderPin, byte[] recipientPin) {
        return ByteBuffer.allocate(PSK_LABEL.length + 64).put(PSK_LABEL).put(senderPin).put(recipientPin).array();
    }

    static Cipher pskCipher(int mode, byte[] key, byte[] salt, byte[] nonce, byte[] info) throws Exception {
        require(key.length >= PSK_MIN && key.length <= PSK_MAX, "A pre-shared key holds 32 to 1024 bytes");
        HKDFBytesGenerator hkdf = new HKDFBytesGenerator(new SHA256Digest());
        hkdf.init(new HKDFParameters(key, salt, info));
        byte[] derived = new byte[32];
        hkdf.generateBytes(derived, 0, derived.length);
        Cipher gcm = Cipher.getInstance("AES/GCM/NoPadding", "BC");
        gcm.init(mode, new SecretKeySpec(derived, "AES"), new GCMParameterSpec(PSK_TAG * 8, nonce));
        gcm.updateAAD(info);
        return gcm;
    }

    static byte[] pskWrap(byte[] key, byte[] data, byte[] salt, byte[] nonce, byte[] senderPin, byte[] recipientPin) throws Exception {
        byte[] body = pskCipher(Cipher.ENCRYPT_MODE, key, salt, nonce, pskInfo(senderPin, recipientPin)).doFinal(data);
        return ByteBuffer.allocate(PSK_SALT + PSK_NONCE + body.length).put(salt).put(nonce).put(body).array();
    }

    static byte[] pskUnwrap(byte[] key, byte[] layer, byte[] senderPin, byte[] recipientPin) throws Exception {
        require(layer.length >= PSK_SALT + PSK_NONCE + PSK_TAG, "Malformed pre-shared key layer");
        byte[] salt = Arrays.copyOfRange(layer, 0, PSK_SALT);
        byte[] nonce = Arrays.copyOfRange(layer, PSK_SALT, PSK_SALT + PSK_NONCE);
        try {
            return pskCipher(Cipher.DECRYPT_MODE, key, salt, nonce, pskInfo(senderPin, recipientPin))
                .doFinal(layer, PSK_SALT + PSK_NONCE, layer.length - PSK_SALT - PSK_NONCE);
        } catch (javax.crypto.AEADBadTagException error) {
            throw new GeneralSecurityException("Pre-shared key does not open this envelope", error);
        }
    }

    static byte[] readPsk(String path) throws Exception {
        byte[] key = bounded(Paths.get(path), PSK_MAX + 1);
        require(key.length >= PSK_MIN && key.length <= PSK_MAX, "A pre-shared key file holds 32 to 1024 bytes");
        return key;
    }

    // ---------------------------------------------------------------- v2 frame

    static byte[] pack(byte[] magic, byte[] file, byte[] senderPin, byte[] recipientPin) {
        return ByteBuffer.allocate(HEADER_SIZE + file.length).put(magic)
            .put((byte) 1).put((byte) 32).put(senderPin)
            .put((byte) 2).put((byte) 32).put(recipientPin).putInt(file.length).put(file).array();
    }

    /** Returns {contents, layered ? [1] : [0]}. */
    static byte[][] unpack(byte[] frame, byte[] senderPin, byte[] recipientPin) throws Exception {
        boolean plain = frame.length >= 8 && Arrays.equals(MAGIC, Arrays.copyOf(frame, 8));
        boolean layered = frame.length >= 8 && Arrays.equals(MAGIC_PSK, Arrays.copyOf(frame, 8));
        require(frame.length >= HEADER_SIZE && (plain || layered)
            && frame[8] == 1 && frame[9] == 32 && frame[42] == 2 && frame[43] == 32, "Malformed Protocol-Q v2 identity frame");
        long size = Integer.toUnsignedLong(ByteBuffer.wrap(frame, 76, 4).getInt());
        require(size <= FILE_LIMIT && frame.length == HEADER_SIZE + size, "Invalid Protocol-Q v2 file length");
        require(MessageDigest.isEqual(senderPin, Arrays.copyOfRange(frame, 10, 42)), "Protected sender fingerprint mismatch");
        require(MessageDigest.isEqual(recipientPin, Arrays.copyOfRange(frame, 44, 76)), "Protected recipient fingerprint mismatch");
        return new byte[][] {Arrays.copyOfRange(frame, HEADER_SIZE, frame.length), new byte[] {(byte) (layered ? 1 : 0)}};
    }

    // ---------------------------------------------------------------- CMS

    static boolean bare(AlgorithmIdentifier algorithm, String oid) {
        return oid.equals(algorithm.getAlgorithm().getId()) && algorithm.getParameters() == null;
    }

    static AuthEnvelopedData encrypt(Suite suite, byte[] data, X509Certificate recipient) throws Exception {
        CMSAuthEnvelopedDataGenerator env = new CMSAuthEnvelopedDataGenerator();
        env.addRecipientInfoGenerator(new JceKEMRecipientInfoGenerator(recipient, CMSAlgorithm.AES256_WRAP)
            .setProvider("BC").setKDF(new AlgorithmIdentifier(new ASN1ObjectIdentifier(suite.kdf))));
        byte[] nonce = new byte[12];
        new SecureRandom().nextBytes(nonce);
        AlgorithmParameters params = AlgorithmParameters.getInstance("GCM", "BC");
        params.init(new GCMParameterSpec(128, nonce));
        OutputAEADEncryptor enc = (OutputAEADEncryptor) new JceCMSContentEncryptorBuilder(CMSAlgorithm.AES256_GCM)
            .setProvider("BC").setAlgorithmParameters(params).build();
        return AuthEnvelopedData.getInstance(env.generate(new CMSProcessableByteArray(data), enc).toASN1Structure().getContent());
    }

    static byte[] sign(Suite suite, ASN1ObjectIdentifier contentType, byte[] content, X509Certificate sender, String keyPath)
            throws Exception {
        // Bouncy Castle chooses the signed-attribute digest itself. That choice is what Lane 32 measures,
        // so it is not overridden here; a receiver that disagrees with it is a finding.
        CMSSignedDataGenerator sig = new CMSSignedDataGenerator();
        sig.addSignerInfoGenerator(new JcaSignerInfoGeneratorBuilder(
            new JcaDigestCalculatorProviderBuilder().setProvider("BC").build()).build(
            new JcaContentSignerBuilder(suite.signer).setProvider("BC").build(key(suite.keyFactory, keyPath)), sender));
        return sig.generate(new CMSProcessableByteArray(contentType, content), true).toASN1Structure().getEncoded(ASN1Encoding.DER);
    }

    static void checkEncryption(Suite suite, AuthEnvelopedData envelope) throws Exception {
        ASN1Set recipients = envelope.getRecipientInfos();
        require(envelope.getVersion().hasValue(0) && recipients.size() == 1, "Expected one recipient");
        RecipientInfo recipient = RecipientInfo.getInstance(recipients.getObjectAt(0));
        require(recipient.getInfo() instanceof OtherRecipientInfo, "Expected a KEM recipient");
        OtherRecipientInfo other = (OtherRecipientInfo) recipient.getInfo();
        require(KEM_RI.equals(other.getType()), "Expected KEMRecipientInfo");
        KEMRecipientInfo kem = KEMRecipientInfo.getInstance(other.getValue());
        require(kem.getKekLength() == 32 && bare(kem.getKem(), suite.kem), suite.name + " KEM does not match the suite");
        require(bare(kem.getKdf(), suite.kdf), suite.name + " key derivation does not match the suite");
        require(bare(kem.getWrap(), CMSAlgorithm.AES256_WRAP.getId()), suite.name + " key wrap does not match the suite");
        EncryptedContentInfo info = envelope.getAuthEncryptedContentInfo();
        AlgorithmIdentifier gcm = info.getContentEncryptionAlgorithm();
        require(CMSObjectIdentifiers.data.equals(info.getContentType()) && info.getEncryptedContent() != null
            && CMSAlgorithm.AES256_GCM.equals(gcm.getAlgorithm()) && gcm.getParameters() != null, "Invalid content encryption");
        GCMParameters params = GCMParameters.getInstance(gcm.getParameters());
        require(params.getNonce().length == 12 && params.getIcvLen() == 16 && envelope.getMac().getOctets().length == 16,
            "Invalid GCM parameters");
    }

    static byte[] seal(Suite suite, String layout, byte[] input, X509Certificate recipient, X509Certificate sender,
                       String keyPath, byte[] senderPin, byte[] recipientPin, byte[] psk) throws Exception {
        if ("v1".equals(layout)) {
            AuthEnvelopedData env = encrypt(suite, input, recipient);
            byte[] ci = new ContentInfo(AUTH, env).getEncoded(ASN1Encoding.DER);
            return sign(suite, CMSObjectIdentifiers.data, ci, sender, keyPath);
        }
        byte[] frame;
        if (psk != null) {
            byte[] salt = new byte[PSK_SALT], nonce = new byte[PSK_NONCE];
            SecureRandom random = new SecureRandom();
            random.nextBytes(salt);
            random.nextBytes(nonce);
            frame = pack(MAGIC_PSK, pskWrap(psk, input, salt, nonce, senderPin, recipientPin), senderPin, recipientPin);
        } else {
            frame = pack(MAGIC, input, senderPin, recipientPin);
        }
        return sign(suite, AUTH, encrypt(suite, frame, recipient).getEncoded(ASN1Encoding.DER), sender, keyPath);
    }

    static byte[] open(Suite suite, String layout, byte[] wire, X509Certificate recipient, X509Certificate sender,
                       String keyPath, byte[] senderPin, byte[] recipientPin, byte[] psk) throws Exception {
        boolean v2 = !"v1".equals(layout);
        ContentInfo outer = ContentInfo.getInstance(der(wire));
        require(CMSObjectIdentifiers.signedData.equals(outer.getContentType()), "Expected CMS SignedData");
        CMSSignedData signed = new CMSSignedData(outer);
        ASN1ObjectIdentifier contentType = v2 ? AUTH : CMSObjectIdentifiers.data;
        require(contentType.getId().equals(signed.getSignedContentTypeOID()) && signed.getSignedContent() != null,
            "Signed content type does not match the layout");
        require(signed.getSignerInfos().size() == 1, "Expected one signer");
        SignerInformation info = signed.getSignerInfos().getSigners().iterator().next();
        require(info.getSignedAttributes() != null, "Signed attributes are required");
        require(suite.signature.equals(info.getEncryptionAlgOID()) && info.getEncryptionAlgParams() == null,
            suite.name + " signature algorithm does not match the suite");
        if (suite.digest != null) {
            require(suite.digest.getId().equals(info.getDigestAlgOID()) && info.getDigestAlgParams() == null,
                suite.name + " signed-attribute digest does not match the suite");
            Set<AlgorithmIdentifier> set = signed.getDigestAlgorithmIDs();
            require(set.size() == 1 && bare(set.iterator().next(), suite.digest.getId()),
                suite.name + " digest algorithm set does not match the suite");
        }
        require(info.getSID().match(new JcaX509CertificateHolder(sender))
            && info.verify(new JcaSimpleSignerInfoVerifierBuilder().setProvider("BC").build(sender.getPublicKey())),
            "Signature verification failed");
        byte[] content = (byte[]) signed.getSignedContent().getContent();
        AuthEnvelopedData value;
        if (v2) {
            value = AuthEnvelopedData.getInstance(der(content));
        } else {
            ContentInfo inner = ContentInfo.getInstance(der(content));
            require(AUTH.equals(inner.getContentType()), "Expected AuthEnvelopedData");
            value = AuthEnvelopedData.getInstance(inner.getContent());
        }
        checkEncryption(suite, value);
        CMSAuthEnvelopedData encrypted = new CMSAuthEnvelopedData(new ContentInfo(AUTH, value));
        RecipientInformation ri = encrypted.getRecipientInfos().get(new JceKEMRecipientId(recipient));
        require(ri != null, "Expected the pinned recipient");
        byte[] clear = ri.getContent(new JceKEMAuthEnvelopedRecipient(key("ML-KEM", keyPath)).setProvider("BC"));
        if (!v2) return clear;
        byte[][] unpacked = unpack(clear, senderPin, recipientPin);
        boolean layered = unpacked[1][0] == 1;
        require(!layered || psk != null, "This envelope has a pre-shared key layer; a key is required");
        require(layered || psk == null, "This envelope has no pre-shared key layer; refusing to open it as if it had one");
        return layered ? pskUnwrap(psk, unpacked[0], senderPin, recipientPin) : unpacked[0];
    }

    static void publish(Path output, byte[] data) throws Exception {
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
            Security.addProvider(new BouncyCastleProvider());
            String op = args.length > 0 ? args[0] : "";
            if ("psk-kat".equals(op)) {
                require(args.length == 7, "psk-kat KEY SALT NONCE SENDER_PIN RECIPIENT_PIN PLAINTEXT (hex)");
                System.out.println(toHex(pskWrap(hex(args[1]), hex(args[6]), hex(args[2]), hex(args[3]), hex(args[4]), hex(args[5]))));
                return;
            }
            if ("psk-open".equals(op)) {
                require(args.length == 5, "psk-open KEY SENDER_PIN RECIPIENT_PIN LAYER (hex)");
                System.out.println(toHex(pskUnwrap(hex(args[1]), hex(args[4]), hex(args[2]), hex(args[3]))));
                return;
            }
            if ("digest-of".equals(op)) {
                CMSSignedData signed = new CMSSignedData(ContentInfo.getInstance(der(Files.readAllBytes(Paths.get(args[1])))));
                System.out.println(signed.getSignerInfos().getSigners().iterator().next().getDigestAlgOID());
                return;
            }
            require((args.length == 10 || args.length == 11) && ("seal".equals(op) || "open".equals(op)),
                "Expected seal|open SUITE LAYOUT RECIPIENT_CERT SENDER_CERT KEY INPUT OUTPUT SENDER_PIN RECIPIENT_PIN [PSK_FILE]");
            Suite suite = SUITES.get(args[1]);
            String layout = args[2];
            require(suite != null, "Unknown suite");
            require(Arrays.asList("v1", "v2", "v2-psk").contains(layout), "Unknown layout");
            boolean v2 = !"v1".equals(layout);
            X509Certificate recipient = cert(args[3]), sender = cert(args[4]);
            byte[] senderPin = null, recipientPin = null, psk = null;
            if (v2) {
                senderPin = pin(sender, args[8]);
                recipientPin = pin(recipient, args[9]);
            } else {
                require("-".equals(args[8]) && "-".equals(args[9]), "The v1 layout takes no pins");
            }
            if (args.length == 11) {
                require(v2, "The pre-shared key layer needs the v2 layout");
                psk = readPsk(args[10]);
            }
            boolean sealing = "seal".equals(op);
            byte[] input = bounded(Paths.get(args[6]), sealing ? FILE_LIMIT : ENVELOPE_LIMIT);
            byte[] output = sealing
                ? seal(suite, layout, input, recipient, sender, args[5], senderPin, recipientPin, psk)
                : open(suite, layout, input, recipient, sender, args[5], senderPin, recipientPin, psk);
            require(output.length <= ENVELOPE_LIMIT, "Result exceeds the 16 MiB envelope limit");
            publish(Paths.get(args[7]), output);
        } catch (Exception error) {
            System.err.println("Protocol-Q peer refused: " + error.getClass().getSimpleName() + ": " + error.getMessage());
            System.exit(2);
        }
    }
}
