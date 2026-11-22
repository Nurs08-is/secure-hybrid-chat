package kz.chat;

import kz.chat.network.Client;
import kz.chat.network.Server;
import java.io.IOException;
import java.net.InetAddress;
import java.security.GeneralSecurityException;

public class Main {
    public static void main(String[] args) {
        int port = 5000;
        try {
            if (args.length == 1 && "server".equalsIgnoreCase(args[0])) {
                new Server().start(port);
            } else if (args.length == 1 && "client".equalsIgnoreCase(args[0])) {
                String host = InetAddress.getLoopbackAddress().getHostAddress();
                new Client().chat(host, port);
            } else {
                System.out.println("Argument: server nemese client");
            }
        } catch (IOException | GeneralSecurityException e) {
            System.err.println("Bailanys katesi: " + e.getMessage());
            System.exit(1);
        }
    }
}
