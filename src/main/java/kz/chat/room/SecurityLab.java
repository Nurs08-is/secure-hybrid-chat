package kz.chat.room;

import kz.chat.crypto.CryptoService;
import kz.chat.network.SecureSession;
import javax.crypto.AEADBadTagException;
import javax.crypto.BadPaddingException;
import java.security.*;
import java.util.*;
import java.nio.charset.StandardCharsets;

/** Runs only on fresh temporary keys and synthetic data. Never accesses a live session. */
public final class SecurityLab {
    public enum Scenario { TAMPER, REPLAY, WRONG_KEY, KEY_SWAP }
    public record Result(boolean blocked, List<String> steps, String evidence) {
        public Result { steps = List.copyOf(steps); }
    }
    private final CryptoService crypto = new CryptoService();
    public Result run(Scenario scenario) throws Exception {
        return switch (scenario) {
            case TAMPER -> tamper();
            case REPLAY -> replay();
            case WRONG_KEY -> wrongKey();
            case KEY_SWAP -> keySwap();
        };
    }
    private Result tamper() throws Exception {
        var key = crypto.generateAesKey();
        byte[] text = "Qauipsiz Lab: synthetic message".getBytes(StandardCharsets.UTF_8);
        byte[] cipher = crypto.encryptAesGcm(text, key);
        if (!Arrays.equals(text, crypto.decryptAesGcm(cipher, key))) throw new GeneralSecurityException("Бақылау сынағы өтпеді");
        byte[] changed = cipher.clone(); changed[12] ^= 1;
        var steps = List.of("[OK] AES-GCM: түпнұсқа дұрыс ашылды", "[LAB] Шифрмәтін көшірмесінің бір биті өзгертілді", "[CHECK] AES-GCM authentication tag тексерілді");
        String evidence = "Түпнұсқа: " + Base64.getEncoder().encodeToString(cipher) + "\nӨзгерген: " + Base64.getEncoder().encodeToString(changed);
        try { crypto.decryptAesGcm(changed, key); }
        catch (AEADBadTagException e) { return new Result(true, steps, evidence + "\nAEADBadTagException"); }
        return new Result(false, steps, evidence);
    }
    private Result replay() throws Exception {
        var sender = crypto.generateRsaKeyPair(); var recipient = crypto.generateRsaKeyPair();
        var letter = Letter.seal("alice", "bob", UUID.randomUUID().toString(), UUID.randomUUID().toString(),  1, "Lab message", sender.getPrivate(), recipient.getPublic());
        ReplayGuard.requireFresh(letter.sequence(), 0);
        if (!"Lab message".equals(letter.open(recipient.getPrivate(), sender.getPublic()))) throw new GeneralSecurityException("Бақылау сынағы өтпеді");
        long last = letter.sequence();
        var steps = List.of("[OK] Бірінші қол қойылған хабар қабылданды", "[LAB] Сол хабардың көшірмесі қайта берілді", "[CHECK] Сервер мен клиент қолданатын ReplayGuard тексерілді");
        String evidence = "Алдыңғы реттік нөмір: " + last + "\nҚайталанған реттік нөмір: " + letter.sequence();
        try { ReplayGuard.requireFresh(letter.sequence(), last); }
        catch (SignatureException e) { return new Result(true, steps, evidence + "\nSignatureException: " + e.getMessage()); }
        return new Result(false, steps, evidence);
    }
    private Result wrongKey() throws Exception {
        var recipient = crypto.generateRsaKeyPair(); var stranger = crypto.generateRsaKeyPair(); var aes = crypto.generateAesKey();
        byte[] wrapped = crypto.encryptAesKeyWithRsa(aes, recipient.getPublic());
        if (!Arrays.equals(aes.getEncoded(), crypto.decryptAesKeyWithRsa(wrapped, recipient.getPrivate()).getEncoded())) throw new GeneralSecurityException("Бақылау сынағы өтпеді");
        var steps = List.of("[OK] Дұрыс RSA жабық кілті AES кілтін ашты", "[LAB] Басқа сынақ кілті қолданылды", "[CHECK] RSA-OAEP арқылы ашу тексерілді");
        String evidence = "RSA арқылы қорғалған AES кілті (Base64):\n" + Base64.getEncoder().encodeToString(wrapped);
        try { crypto.decryptAesKeyWithRsa(wrapped, stranger.getPrivate()); }
        catch (BadPaddingException e) { return new Result(true, steps, evidence + "\nBadPaddingException"); }
        return new Result(false, steps, evidence);
    }
    private Result keySwap() throws Exception {
        var trusted = crypto.generateRsaKeyPair().getPublic(); var other = crypto.generateRsaKeyPair().getPublic();
        SecureSession.requireTrustedKey(trusted, trusted);
        var steps = List.of("[OK] Сенімді сынақ серверінің кілті сәйкес", "[LAB] Басқа ашық кілт ұсынылды", "[CHECK] SecureSession қолданатын кілт сәйкестігі тексерілді");
        String evidence = "Сенімді SHA-256: " + fingerprint(trusted) + "\nҰсынылған SHA-256: " + fingerprint(other);
        try { SecureSession.requireTrustedKey(trusted, other); }
        catch (GeneralSecurityException e) { return new Result(true, steps, evidence + "\n" + e.getMessage()); }
        return new Result(false, steps, evidence);
    }
    private static String fingerprint(PublicKey key) throws GeneralSecurityException {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(key.getEncoded()));
    }
}
