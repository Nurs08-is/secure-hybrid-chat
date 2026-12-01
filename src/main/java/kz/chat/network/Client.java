package kz.chat.network;

import kz.chat.crypto.CryptoService;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.security.GeneralSecurityException;

public class Client {
    private final CryptoService crypto = new CryptoService();

    private final java.nio.file.Path pin;

    public Client() { this(ConsoleIdentity.directory().resolve("server.pub")); }
    Client(java.nio.file.Path pin) { this.pin = pin; }

    public void chat(String host, int port) throws IOException, GeneralSecurityException {
        chat(host, port, new BufferedReader(new InputStreamReader(System.in)), System.out);
    }

    void chat(String host, int port, BufferedReader keyboard, PrintStream screen)
            throws IOException, GeneralSecurityException {
        try (Socket socket = new Socket()) {
            SecureSession session = connect(socket, host, port);
            session.send(ConsoleChat.START);
            socket.setSoTimeout(0); // Адам жауап теріп жатқанда байланыс ашық қалады.
            ConsoleChat.run(session, keyboard, screen, true);
        }
    }

    public String ping(String host, int port) throws IOException, GeneralSecurityException {
        try (Socket socket = new Socket()) {
            SecureSession session = connect(socket, host, port);
            session.send("PING");
            return session.receive();
        }
    }

    private SecureSession connect(Socket socket, String host, int port)
            throws IOException, GeneralSecurityException {
        socket.connect(new InetSocketAddress(host, port), 5000);
        socket.setSoTimeout(5000);
        return SecureSession.forClient(socket, crypto, ConsoleIdentity.readPin(pin));
    }
}
