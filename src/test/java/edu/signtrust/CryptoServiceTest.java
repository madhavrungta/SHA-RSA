package edu.signtrust;

import static org.junit.jupiter.api.Assertions.*;
import java.security.KeyPair;
import java.util.Base64;
import org.junit.jupiter.api.Test;

class CryptoServiceTest {
    private final CryptoService crypto = new CryptoService();

    @Test void helloMadhavHasExpectedSha256() throws Exception {
        assertEquals("77294066693f11863182e03e8eaf009d73e591eeb9d4198f3637a620bdca37f0", crypto.hash("Hello Madhav").hash());
    }
    @Test void sameInputAlwaysHasSameHash() throws Exception {
        assertEquals(crypto.hash("repeat me").hash(), crypto.hash("repeat me").hash());
    }
    @Test void modifiedInputChangesHash() throws Exception {
        assertNotEquals(crypto.hash("original").hash(), crypto.hash("Original").hash());
    }
    @Test void hashOutputIsAlways256Bits() throws Exception {
        assertEquals(64, crypto.hash("").hash().length());
        assertEquals(64, crypto.hash("A longer input with Unicode 🔐").hash().length());
    }
    @Test void compareCalculatesActualAvalancheBitCount() throws Exception {
        var comparison = crypto.compare("Hello Madhav", "Hello madhav");
        assertFalse(comparison.sameContent());
        assertTrue(comparison.differentBits() > 0 && comparison.differentBits() <= 256);
        assertEquals(comparison.differentBits() * 100.0 / 256, comparison.differentPercent());
    }
    @Test void generatesMatchingRsaPairAndSigns() throws Exception {
        KeyPair pair = crypto.generateKeyPair(2048);
        String signature = crypto.sign(pair.getPrivate(), "signed message");
        assertTrue(crypto.verify(pair.getPublic(), "signed message", signature));
    }
    @Test void modifiedMessageFailsVerification() throws Exception {
        KeyPair pair = crypto.generateKeyPair(2048);
        String signature = crypto.sign(pair.getPrivate(), "message");
        assertFalse(crypto.verify(pair.getPublic(), "message!", signature));
    }
    @Test void wrongPublicKeyFailsVerification() throws Exception {
        KeyPair signer = crypto.generateKeyPair(2048), other = crypto.generateKeyPair(2048);
        String signature = crypto.sign(signer.getPrivate(), "message");
        assertFalse(crypto.verify(other.getPublic(), "message", signature));
    }
    @Test void invalidBase64SignatureIsRejected() {
        KeyPair pair = assertDoesNotThrow(() -> crypto.generateKeyPair(2048));
        assertThrows(IllegalArgumentException.class, () -> crypto.verify(pair.getPublic(), "message", "%%%"));
    }
    @Test void unsupportedRsaSizeIsRejected() {
        assertThrows(IllegalArgumentException.class, () -> crypto.generateKeyPair(1024));
    }
    @Test void emptyFileHashIsARealDigest() throws Exception {
        assertEquals(crypto.sha256(new byte[0]), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    }
}
