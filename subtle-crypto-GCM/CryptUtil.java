// CryptUtil.java
// Interoperable AES-GCM encryption/decryption using PBKDF2WithHmacSHA256.
// Format: base64(iv)::base64(salt)::base64(ciphertext+tag)

import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;

public final class CryptUtil {
    private static final int ITERATIONS = 100_000;
    private static final int KEY_LENGTH_BITS = 256;
    private static final int IV_LENGTH_BYTES = 12;
    private static final int SALT_LENGTH_BYTES = 16;
    private static final int GCM_TAG_LENGTH_BITS = 128;

    private CryptUtil() {}

    // --- Helpers ---

    private static byte[] randomBytes(int len) {
        byte[] out = new byte[len];
        new SecureRandom().nextBytes(out);
        return out;
    }

    private static SecretKeySpec deriveKey(String passphrase, byte[] salt) throws Exception {
        PBEKeySpec spec = new PBEKeySpec(
                passphrase.toCharArray(),
                salt,
                ITERATIONS,
                KEY_LENGTH_BITS
        );
        SecretKeyFactory skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        byte[] keyBytes = skf.generateSecret(spec).getEncoded();
        return new SecretKeySpec(keyBytes, "AES");
    }

    // --- Public API ---

    public static String encrypt(String plaintext, String passphrase) throws Exception {
        byte[] iv = randomBytes(IV_LENGTH_BYTES);
        byte[] salt = randomBytes(SALT_LENGTH_BYTES);
        SecretKeySpec key = deriveKey(passphrase, salt);

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        GCMParameterSpec gcmSpec = new GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv);
        cipher.init(Cipher.ENCRYPT_MODE, key, gcmSpec);

        byte[] pt = plaintext.getBytes(StandardCharsets.UTF_8);
        byte[] ctWithTag = cipher.doFinal(pt);

        String ivB64 = Base64.getEncoder().encodeToString(iv);
        String saltB64 = Base64.getEncoder().encodeToString(salt);
        String ctB64 = Base64.getEncoder().encodeToString(ctWithTag);
        return ivB64 + "::" + saltB64 + "::" + ctB64;
    }

    public static String decrypt(String combined, String passphrase) throws Exception {
        String[] parts = combined.split("::");
        if (parts.length != 3) {
            throw new IllegalArgumentException("Invalid payload format. Expected IV::salt::ciphertext.");
        }
        byte[] iv = Base64.getDecoder().decode(parts[0]);
        byte[] salt = Base64.getDecoder().decode(parts[1]);
        byte[] ctWithTag = Base64.getDecoder().decode(parts[2]);

        SecretKeySpec key = deriveKey(passphrase, salt);

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        GCMParameterSpec gcmSpec = new GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv);
        cipher.init(Cipher.DECRYPT_MODE, key, gcmSpec);

        byte[] pt = cipher.doFinal(ctWithTag);
        return new String(pt, StandardCharsets.UTF_8);
    }

    public static String generatePassphrase(int bytes) {
        byte[] rnd = randomBytes(bytes);
        return Base64.getEncoder().encodeToString(rnd);
    }

    public static void main(String arg[]) throws Exception {
            CryptUtil ae = new CryptUtil();
            String phrase = "v4r6kIpKpjL8T+iYtfdbsjQR05olOE6yqavRsmZqbqU="; //copy from js console
            String enc = "/JIARUhnajVdcxZE::P+52NM7O8xEo/3wCfC/amA==::K+ypdbBLQwFtktPKvsYTZRKSDHkkGKzA3zbEHG/K"; //copy from js console
            System.out.println(CryptUtil.decrypt(enc, phrase));

    }

}