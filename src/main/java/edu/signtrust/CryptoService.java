package edu.signtrust;

import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.HexFormat;
import org.springframework.stereotype.Service;

@Service
public class CryptoService {
    private static final int MAX_TEXT_BYTES = 1_000_000;
    private static final Base64.Encoder MIME_BASE64 = Base64.getMimeEncoder(64, new byte[]{'\n'});

    public String sha256(byte[] input) throws GeneralSecurityException {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(input));
    }

    public HashResult hash(String text) throws GeneralSecurityException {
        byte[] data = bytes(text);
        return new HashResult(sha256(data), data.length, text.length());
    }

    public CompareResult compare(String first, String second) throws GeneralSecurityException {
        byte[] left = bytes(first), right = bytes(second);
        byte[] leftHash = MessageDigest.getInstance("SHA-256").digest(left);
        byte[] rightHash = MessageDigest.getInstance("SHA-256").digest(right);
        int differentBits = 0;
        for (int i = 0; i < leftHash.length; i++) differentBits += Integer.bitCount((leftHash[i] ^ rightHash[i]) & 0xff);
        double percent = differentBits * 100.0 / 256;
        return new CompareResult(HexFormat.of().formatHex(leftHash), HexFormat.of().formatHex(rightHash),
                java.util.Arrays.equals(left, right), differentBits, percent);
    }

    public KeyPair generateKeyPair(int bits) throws GeneralSecurityException {
        if (bits != 2048 && bits != 3072) throw new IllegalArgumentException("Choose a 2048 or 3072 bit RSA key.");
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(bits, new SecureRandom());
        return generator.generateKeyPair();
    }

    public String sign(PrivateKey privateKey, String message) throws GeneralSecurityException {
        Signature signature = Signature.getInstance("SHA256withRSA");
        signature.initSign(privateKey);
        signature.update(bytes(message));
        return Base64.getEncoder().encodeToString(signature.sign());
    }

    public boolean verify(PublicKey publicKey, String message, String base64Signature) throws GeneralSecurityException {
        byte[] signatureBytes;
        try { signatureBytes = Base64.getDecoder().decode(base64Signature); }
        catch (IllegalArgumentException e) { throw new IllegalArgumentException("Signature must be valid Base64."); }
        Signature verifier = Signature.getInstance("SHA256withRSA");
        verifier.initVerify(publicKey);
        verifier.update(bytes(message));
        return verifier.verify(signatureBytes);
    }

    public PublicKey decodePublicKey(String encoded) throws GeneralSecurityException {
        if (encoded == null || encoded.isBlank() || encoded.length() > 20_000)
            throw new IllegalArgumentException("A valid RSA public key is required.");
        String body = encoded.replace("-----BEGIN PUBLIC KEY-----", "")
                .replace("-----END PUBLIC KEY-----", "").replaceAll("\\s", "");
        try {
            return KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(body)));
        } catch (IllegalArgumentException e) { throw new IllegalArgumentException("Public key must be valid Base64 X.509 format."); }
    }

    public String publicKeyText(PublicKey key) { return MIME_BASE64.encodeToString(key.getEncoded()); }
    public String privateKeyText(PrivateKey key) { return MIME_BASE64.encodeToString(key.getEncoded()); }
    public static byte[] bytes(String text) {
        if (text == null) throw new IllegalArgumentException("Text input is required.");
        byte[] data = text.getBytes(StandardCharsets.UTF_8);
        if (data.length > MAX_TEXT_BYTES) throw new IllegalArgumentException("Text input must be no larger than 1 MB.");
        return data;
    }

    public record HashResult(String hash, int bytes, int characters) { }
    public record CompareResult(String firstHash, String secondHash, boolean sameContent, int differentBits, double differentPercent) { }
}
