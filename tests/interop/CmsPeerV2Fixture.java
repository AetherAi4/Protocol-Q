// Test-only writer for signed, authenticated v2 frames with deliberately invalid fields.
import java.nio.file.*;
import java.security.Security;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

public final class CmsPeerV2Fixture {
    public static void main(String[] args) throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        byte[] bytes = Files.readAllBytes(Paths.get(args[4]));
        byte[] wire;
        if ("frame".equals(args[0])) {
            wire = CmsPeerV2.sealFrame(bytes, CmsPeerV2.cert(args[1]), CmsPeerV2.cert(args[2]), args[3]);
        } else if ("sign".equals(args[0])) {
            wire = CmsPeerV2.sign(bytes, CmsPeerV2.cert(args[2]), args[3]);
        } else {
            throw new IllegalArgumentException("Expected fixture frame or sign");
        }
        Files.write(Paths.get(args[5]), wire, StandardOpenOption.CREATE_NEW);
    }
}
