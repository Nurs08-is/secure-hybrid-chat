package kz.chat.network;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;

public class Client {

    public String ping(String host, int port) throws IOException {
        try (Socket socket = new Socket()) {
            // Серверге қосылуды ең көбі 5 секунд күтеміз.
            socket.connect(new InetSocketAddress(host, port), 5000);
            socket.setSoTimeout(5000);

            DataOutputStream output =
                    new DataOutputStream(socket.getOutputStream());
            DataInputStream input =
                    new DataInputStream(socket.getInputStream());

            output.writeUTF("PING");
            output.flush();

            return input.readUTF();
        }
    }
}