package kz.chat.network;

import kz.chat.crypto.CryptoService;

import javax.crypto.SecretKey;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.util.Base64;

public class Server {

    private final CryptoService crypto = new CryptoService();
    private final KeyPair rsaKeyPair;

    public Server() throws GeneralSecurityException {
        // Сервер іске қосылғанда бір RSA кілт жұбы жасалады.
        rsaKeyPair = crypto.generateRsaKeyPair();
    }

    public void start(int port) throws IOException {
        try (ServerSocket server = new ServerSocket(
                port, 50, InetAddress.getLoopbackAddress())) {

            System.out.println("Server iske kosyldy. Port: " + port);

            while (!Thread.currentThread().isInterrupted()) {
                Socket client = server.accept();

                Thread thread = new Thread(() -> {
                    try {
                        handleClient(client);
                    } catch (IOException | GeneralSecurityException e) {
                        System.err.println("Client katesi: " + e.getMessage());
                    }
                });

                thread.start();
            }
        }
    }

    void handleClient(Socket client)
            throws IOException, GeneralSecurityException {

        try (Socket socket = client) {
            socket.setSoTimeout(5000);

            DataInputStream input =
                    new DataInputStream(socket.getInputStream());
            DataOutputStream output =
                    new DataOutputStream(socket.getOutputStream());

            // 1. Сервер өзінің ашық RSA кілтін жібереді.
            byte[] publicKeyBytes = rsaKeyPair.getPublic().getEncoded();
            output.writeUTF(Base64.getEncoder().encodeToString(publicKeyBytes));
            output.flush();

            // 2. Клиенттен RSA арқылы шифрланған AES кілтін алады.
            byte[] encryptedKey = decodeBase64(input.readUTF());

            SecretKey aesKey = crypto.decryptAesKeyWithRsa(
                    encryptedKey, rsaKeyPair.getPrivate()
            );

            // 3. Клиенттің AES-GCM арқылы шифрланған сұрауын ашады.
            byte[] encryptedRequest = decodeBase64(input.readUTF());
            byte[] requestBytes = crypto.decryptAesGcm(
                    encryptedRequest, aesKey
            );

            String request = new String(
                    requestBytes, StandardCharsets.UTF_8
            );

            String response = "PING".equals(request) ? "PONG" : "ERROR";

            // 4. Жауапты да AES-GCM арқылы шифрлайды.
            byte[] encryptedResponse = crypto.encryptAesGcm(
                    response.getBytes(StandardCharsets.UTF_8), aesKey
            );

            output.writeUTF(
                    Base64.getEncoder().encodeToString(encryptedResponse)
            );
            output.flush();

            System.out.println("Shifrlangan surau ondelip, jauap jiberildi.");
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