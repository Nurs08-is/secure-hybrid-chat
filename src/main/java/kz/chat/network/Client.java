package kz.chat.network;

import kz.chat.crypto.CryptoService;

import javax.crypto.SecretKey;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

public class Client {

    private final CryptoService crypto = new CryptoService();

    public String ping(String host, int port)
            throws IOException, GeneralSecurityException {

        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(host, port), 5000);
            socket.setSoTimeout(5000);

            DataOutputStream output =
                    new DataOutputStream(socket.getOutputStream());
            DataInputStream input =
                    new DataInputStream(socket.getInputStream());

            // 1. Сервердің ашық RSA кілтін қабылдап, қалпына келтіреді.
            byte[] publicKeyBytes = decodeBase64(input.readUTF());

            PublicKey serverPublicKey = KeyFactory.getInstance("RSA")
                    .generatePublic(new X509EncodedKeySpec(publicKeyBytes));

            // 2. Осы қосылуға жаңа AES кілтін жасайды.
            SecretKey aesKey = crypto.generateAesKey();

            byte[] encryptedKey = crypto.encryptAesKeyWithRsa(
                    aesKey, serverPublicKey
            );

            output.writeUTF(
                    Base64.getEncoder().encodeToString(encryptedKey)
            );
            output.flush();

            // 3. PING сұрауын AES-GCM арқылы шифрлап жібереді.
            byte[] encryptedRequest = crypto.encryptAesGcm(
                    "PING".getBytes(StandardCharsets.UTF_8), aesKey
            );

            output.writeUTF(
                    Base64.getEncoder().encodeToString(encryptedRequest)
            );
            output.flush();

            // 4. Сервердің шифрланған жауабын ашады.
            byte[] encryptedResponse = decodeBase64(input.readUTF());

            byte[] response = crypto.decryptAesGcm(
                    encryptedResponse, aesKey
            );

            return new String(response, StandardCharsets.UTF_8);
        }
    }

    private byte[] decodeBase64(String text) throws IOException {
        try {
            return Base64.getDecoder().decode(text);
        } catch (IllegalArgumentException e) {
            throw new IOException("Invalid Base64 data", e);
        }
    }
}