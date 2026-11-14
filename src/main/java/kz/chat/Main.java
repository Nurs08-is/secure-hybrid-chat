package kz.chat;

import kz.chat.network.Client;
import kz.chat.network.Server;

import java.io.IOException;
import java.net.InetAddress;
import java.security.GeneralSecurityException;

public class Main {

    public static void main(String[] args) {
        if (args.length != 1) {
            System.out.println("Argument kerek: server nemese client");
            return;
        }

        int port = 5000;

        try {
            if ("server".equalsIgnoreCase(args[0])) {
                new Server().start(port);

            } else if ("client".equalsIgnoreCase(args[0])) {
                String host = InetAddress.getLoopbackAddress().getHostAddress();
                String response = new Client().ping(host, port);

                System.out.println("Server jauaby: " + response);

            } else {
                System.out.println("Belgisiz argument. server nemese client jaz.");
            }
        } catch (IOException | GeneralSecurityException e) {
            System.err.println("Bailanys katesi: " + e.getMessage());
        }
    }
}