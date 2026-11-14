package kz.chat.network;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;

public class Server {

    public void start(int port) throws IOException {
        // Әзірге тек өз компьютерімізден қосылуға рұқсат.
        try (ServerSocket server = new ServerSocket(
                port, 50, InetAddress.getLoopbackAddress())) {

            System.out.println("Server iske kosyldy. Port: " + port);

            while (!Thread.currentThread().isInterrupted()) {
                // Клиент қосылғанша күтеді.
                Socket client = server.accept();

                // Әр клиентке жеке ағын беріледі.
                Thread thread = new Thread(() -> {
                    try {
                        handleClient(client);
                    } catch (IOException e) {
                        System.err.println("Client katesi: " + e.getMessage());
                    }
                });

                thread.start();
            }
        }
    }

    // Бір клиенттен сұрау алып, жауап қайтарады.
    void handleClient(Socket client) throws IOException {
        try (Socket socket = client) {
            socket.setSoTimeout(5000);

            DataInputStream input =
                    new DataInputStream(socket.getInputStream());
            DataOutputStream output =
                    new DataOutputStream(socket.getOutputStream());

            String request = input.readUTF();

            if ("PING".equals(request)) {
                output.writeUTF("PONG");
            } else {
                output.writeUTF("ERROR");
            }

            output.flush();
        }
    }
}