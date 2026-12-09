import javax.crypto.Cipher;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;

public class Crypto {
    public byte[] enc(byte[] data) throws Exception {
        Cipher c = Cipher.getInstance("AES");                 // ECB implícito!
        Cipher r = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        MessageDigest md = MessageDigest.getInstance("SHA-1");
        Signature s = Signature.getInstance("SHA1withRSA");
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        return c.doFinal(data);
    }
}
