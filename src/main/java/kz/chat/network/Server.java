package kz.chat.network;

import kz.chat.crypto.CryptoService;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.security.GeneralSecurityException;
import java.security.KeyPair;

public class Server {
    private final CryptoService crypto = new CryptoService();
    private final KeyPair keys;

    public Server() throws IOException, GeneralSecurityException { this(ConsoleIdentity.directory()); }

    Server(java.nio.file.Path directory) throws IOException, GeneralSecurityException {
        keys = ConsoleIdentity.load(directory);
    }

    public void start(int port) throws IOException {
        BufferedReader keyboard = new BufferedReader(new InputStreamReader(System.in));
        try (ServerSocket listener = new ServerSocket(port, 1, InetAddress.getLoopbackAddress())) {
            System.out.println("Server iske kosyldy. Port: " + listener.getLocalPort());
            while (!listener.isClosed()) {
                System.out.println("Client kutilude...");
                Socket client = listener.accept();
                try {
                    handleClient(client, keyboard, System.out);
                } catch (IOException | GeneralSecurityException e) {
                    System.err.println("Seans ayaqtaldy: " + e.getMessage());
                }
            }
        }
    }

    void handleClient(Socket socket) throws IOException, GeneralSecurityException {
        handleClient(socket, new BufferedReader(new InputStreamReader(System.in)), System.out);
    }

    void handleClient(Socket client, BufferedReader keyboard, PrintStream screen)
            throws IOException, GeneralSecurityException {
        try (Socket socket = client) {
            socket.setSoTimeout(5000);
            SecureSession session = SecureSession.forServer(socket, crypto, keys);
            String command = session.receive();
            if (ConsoleChat.START.equals(command)) {
                socket.setSoTimeout(0);
                ConsoleChat.run(session, keyboard, screen, false);
            } else {
                session.send("PING".equals(command) ? "PONG" : "ERROR");
            }
        }
    }
}
