package kz.chat.network;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;

/** Консольдегі әңгімеде бірінші болып клиент жазады. */
final class ConsoleChat {
    static final String START = "CHAT/1";
    private static final String EXIT = "/exit";

    static void run(SecureSession session, BufferedReader keyboard, PrintStream screen,
                    boolean client) throws IOException, GeneralSecurityException {
        boolean myTurn = client;
        String peer = client ? "Server" : "Client";
        screen.println("Chat ashyldy. Shygu ushin /exit.");
        while (true) {
            if (myTurn) {
                screen.println("Sizdin kezek. Habar jazyp, Enter bas:");
                String line = keyboard.readLine();
                if (line == null || EXIT.equals(line)) {
                    session.send(EXIT);
                    break;
                }
                if (line.getBytes(StandardCharsets.UTF_8).length > SecureSession.MAX_TEXT_BYTES) {
                    screen.println("Habar tym uzyn. Qysqartyp kaitadan jaz.");
                    continue;
                }
                session.send(line);
            } else {
                String line = session.receive();
                if (EXIT.equals(line)) {
                    break;
                }
                screen.println(peer + "> " + line);
            }
            myTurn = !myTurn;
        }
        screen.println("Chat ayaqtaldy.");
    }
}
