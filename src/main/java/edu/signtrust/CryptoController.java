package edu.signtrust;

import jakarta.servlet.http.HttpSession;
import jakarta.validation.Valid;
import jakarta.validation.constraints.*;
import java.security.*;
import java.util.Map;
import org.springframework.http.MediaType;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

@RestController
@RequestMapping("/api")
public class CryptoController {
    private static final String PRIVATE_KEY = CryptoController.class.getName() + ".privateKey";
    private static final String PUBLIC_KEY = CryptoController.class.getName() + ".publicKey";
    private static final String KEY_BITS = CryptoController.class.getName() + ".keyBits";
    private final CryptoService crypto;

    public CryptoController(CryptoService crypto) { this.crypto = crypto; }

    @PostMapping("/hash")
    public CryptoService.HashResult hash(@Valid @RequestBody TextRequest request) throws GeneralSecurityException {
        return crypto.hash(request.text());
    }

    @PostMapping("/hash/compare")
    public CryptoService.CompareResult compare(@Valid @RequestBody CompareRequest request) throws GeneralSecurityException {
        return crypto.compare(request.first(), request.second());
    }

    @PostMapping(value="/hash/file", consumes=MediaType.MULTIPART_FORM_DATA_VALUE)
    public Map<String, Object> compareFiles(@RequestPart("first") MultipartFile first,
                                            @RequestPart("second") MultipartFile second) throws Exception {
        if (first.getSize() > 10_000_000 || second.getSize() > 10_000_000)
            throw new IllegalArgumentException("Each file must be no larger than 10 MB.");
        byte[] a = first.getBytes(), b = second.getBytes();
        String hashA = crypto.sha256(a), hashB = crypto.sha256(b);
        return Map.of("firstName", safeName(first.getOriginalFilename()), "secondName", safeName(second.getOriginalFilename()),
                "firstBytes", a.length, "secondBytes", b.length, "firstHash", hashA, "secondHash", hashB,
                "sameContent", java.util.Arrays.equals(a, b));
    }

    @PostMapping("/rsa/generate")
    public Map<String, Object> generate(@Valid @RequestBody KeyRequest request, HttpSession session) throws GeneralSecurityException {
        KeyPair pair = crypto.generateKeyPair(request.bits());
        session.setAttribute(PRIVATE_KEY, pair.getPrivate());
        session.setAttribute(PUBLIC_KEY, pair.getPublic());
        session.setAttribute(KEY_BITS, request.bits());
        return Map.of("algorithm", pair.getPublic().getAlgorithm(), "bits", request.bits(),
                "publicKey", crypto.publicKeyText(pair.getPublic()), "format", pair.getPublic().getFormat(),
                "fingerprint", crypto.sha256(pair.getPublic().getEncoded()));
    }

    @PostMapping("/rsa/private-key")
    public ResponseEntity<PrivateKeyReveal> inspectPrivateKey(@RequestBody PrivateKeyRequest request, HttpSession session) {
        if (!request.confirm()) throw new IllegalArgumentException("Explicit confirmation is required to reveal private key material.");
        PrivateKey key = (PrivateKey) session.getAttribute(PRIVATE_KEY);
        if (key == null) throw new IllegalStateException("Generate an RSA key pair in this browser session first.");
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(new PrivateKeyReveal(
                "This is secret private key material. Do not share it or paste it into another site.",
                key.getFormat(), crypto.privateKeyText(key)));
    }

    @PostMapping("/sign")
    public Map<String, Object> sign(@Valid @RequestBody MessageRequest request, HttpSession session) throws GeneralSecurityException {
        PrivateKey privateKey = (PrivateKey) session.getAttribute(PRIVATE_KEY);
        PublicKey publicKey = (PublicKey) session.getAttribute(PUBLIC_KEY);
        if (privateKey == null || publicKey == null) throw new IllegalStateException("Generate an RSA key pair in this browser session first.");
        byte[] message = CryptoService.bytes(request.message());
        String signature = crypto.sign(privateKey, request.message());
        return Map.of("message", request.message(), "digest", crypto.sha256(message), "signature", signature,
                "algorithm", "SHA256withRSA", "publicKey", crypto.publicKeyText(publicKey));
    }

    @PostMapping("/verify")
    public Map<String, Object> verify(@Valid @RequestBody VerifyRequest request, HttpSession session) throws GeneralSecurityException {
        PublicKey key;
        if (request.publicKey() == null || request.publicKey().isBlank()) {
            key = (PublicKey) session.getAttribute(PUBLIC_KEY);
            if (key == null) throw new IllegalStateException("Generate a key pair or provide a public key.");
        } else key = crypto.decodePublicKey(request.publicKey());
        boolean valid = crypto.verify(key, request.message(), request.signature());
        return Map.of("valid", valid, "message", valid
                ? "Signature verification successful. The message and selected public key match the signature."
                : "Signature verification failed. The message may have changed, the signature may be incorrect, or another public key may be needed.");
    }

    private static String safeName(String name) {
        if (name == null || name.isBlank()) return "unnamed file";
        return name.replaceAll("[\\r\\n\\\\/]", "_");
    }

    public record TextRequest(@NotNull @Size(max=1_000_000) String text) { }
    public record CompareRequest(@NotNull @Size(max=1_000_000) String first, @NotNull @Size(max=1_000_000) String second) { }
    public record KeyRequest(@Min(2048) @Max(3072) int bits) { }
    public record MessageRequest(@NotNull @Size(max=1_000_000) String message) { }
    public record VerifyRequest(@NotNull @Size(max=1_000_000) String message,
                                @NotBlank @Size(max=20_000) String signature,
                                @Size(max=20_000) String publicKey) { }
    public record PrivateKeyRequest(boolean confirm) { }
    public record PrivateKeyReveal(String warning, String format, String privateKey) {
        @Override public String toString() { return "PrivateKeyReveal[warning=" + warning + ", format=" + format + ", privateKey=<redacted>]"; }
    }
}
