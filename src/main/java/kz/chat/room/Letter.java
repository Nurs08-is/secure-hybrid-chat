package kz.chat.room;

import kz.chat.crypto.CryptoService;
import kz.chat.crypto.SignatureService;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.util.Base64;
import java.util.UUID;

/** One signed, end-to-end encrypted copy per recipient. Names cannot contain spaces. */
record Letter(String sender, String recipient, String session, long sequence,
              String wrapped, String ciphertext, String signature) {
    static final CryptoService CRYPTO = new CryptoService();
    static final SignatureService SIGN = new SignatureService();

    static Letter seal(String sender, String recipient, String session, long seq, String text,
                       PrivateKey signing, PublicKey receiving) throws Exception {
        var key = CRYPTO.generateAesKey();
        String wrapped = encode(CRYPTO.encryptAesKeyWithRsa(key, receiving));
        String cipher = encode(CRYPTO.encryptAesGcm(bytes(text), key));
        var unsigned = new Letter(sender, recipient, session, seq, wrapped, cipher, "");
        String signature = encode(SIGN.sign(bytes(unsigned.body()), signing));
        return new Letter(sender, recipient, session, seq, wrapped, cipher, signature);
    }

    static Letter parse(String wire) throws IOException {
        var p = wire.split(" ", -1);
        if (p.length != 8 || !p[0].equals("MSG1")) throw new IOException("Хабар пішімі қате.");
        UUID.fromString(p[3]);
        return new Letter(Profiles.name(p[1]), Profiles.name(p[2]), p[3], Long.parseLong(p[4]), p[5], p[6], p[7]);
    }

    void verify(PublicKey key) throws Exception {
        if (!SIGN.verify(bytes(body()), decode(signature), key))
            throw new SignatureException("Хабардың қолтаңбасы жарамсыз.");
    }

    String open(PrivateKey key, PublicKey author) throws Exception {
        verify(author);
        var aes = CRYPTO.decryptAesKeyWithRsa(decode(wrapped), key);
        return new String(CRYPTO.decryptAesGcm(decode(ciphertext), aes), StandardCharsets.UTF_8);
    }

    String body() { return String.join(" ", "MSG1", sender, recipient, session, Long.toString(sequence), wrapped, ciphertext); }
    String wire() { return body() + " " + signature; }
    static byte[] bytes(String value) { return value.getBytes(StandardCharsets.UTF_8); }
    static byte[] decode(String value) { return Base64.getDecoder().decode(value); }
    static String encode(byte[] value) { return Base64.getEncoder().encodeToString(value); }
}
