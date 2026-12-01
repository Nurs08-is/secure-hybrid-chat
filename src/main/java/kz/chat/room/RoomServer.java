package kz.chat.room;

import kz.chat.network.SecureSession;
import java.io.*;
import java.net.*;
import java.security.*;
import java.util.*;
import java.util.concurrent.*;

/** Local relay. Recipient private keys and chat plaintext are never used here. */
public final class RoomServer implements AutoCloseable {
    private final Profiles profiles;
    private final KeyPair transport = Letter.CRYPTO.generateRsaKeyPair();
    private final ServerSocket listener;
    private final Map<String, Peer> online = new TreeMap<>();
    private final Set<Socket> sockets = ConcurrentHashMap.newKeySet();
    private final Semaphore slots = new Semaphore(32);

    public RoomServer(Profiles profiles, int port) throws Exception {
        this.profiles = profiles;
        listener = new ServerSocket(port, 32, InetAddress.getLoopbackAddress());
        Thread.startVirtualThread(this::accept);
    }

    public int port() { return listener.getLocalPort(); }
    public PublicKey publicKey() { return transport.getPublic(); }

    private void accept() {
        while (!listener.isClosed()) {
            try {
                Socket socket = listener.accept();
                sockets.add(socket);
                if (listener.isClosed() || !slots.tryAcquire()) {
                    sockets.remove(socket);
                    socket.close();
                    continue;
                }
                Thread.startVirtualThread(() -> serve(socket));
            } catch (IOException ex) { if (!listener.isClosed()) System.err.println("Қосылымды ашу мүмкін болмады."); }
        }
    }

    private void serve(Socket socket) {
        Peer peer = null;
        try (socket) {
            socket.setSoTimeout(15_000);
            var channel = SecureSession.forServer(socket, Letter.CRYPTO, transport);
            String session = UUID.randomUUID().toString();
            channel.send("CHALLENGE " + session);
            String[] proof = channel.receive().split(" ", -1);
            if (proof.length != 3 || !proof[0].equals("AUTH")) throw new IOException("AUTH");
            String user = Profiles.name(proof[1]);
            PublicKey registered = profiles.publicKey(user);
            if (!Letter.SIGN.verify(Letter.bytes("LOGIN1 " + session + " " + user), Letter.decode(proof[2]), registered)) {
                channel.send("ERROR Кіру қолтаңбасы жарамсыз.");
                return;
            }
            String inbox = channel.receive();
            if (!inbox.startsWith("INBOX ")) throw new IOException("Missing recipient session");
            String epoch = UUID.fromString(inbox.substring(6)).toString();
            peer = new Peer(user, epoch, channel, socket);
            synchronized (this) {
                if (online.containsKey(user)) {
                    channel.send("ERROR Бұл қолданушы чатқа кіріп қойған.");
                    return;
                }
                online.put(user, peer);
                peer.offer("OK");
                roster();
            }
            socket.setSoTimeout(0);
            Peer joined = peer;
            Thread writer = Thread.startVirtualThread(joined::write);
            try {
                long last = 0;
                while (true) {
                    var letter = Letter.parse(channel.receive());
                    if (!letter.sender().equals(user) || !letter.session().equals(session))
                        throw new SignatureException("Хабар реті қате.");
                    ReplayGuard.requireFresh(letter.sequence(), last);
                    letter.verify(registered);
                    last = letter.sequence();
                    synchronized (this) {
                        Peer dest = online.get(letter.recipient());
                        if (dest != null && dest.epoch.equals(letter.destinationSession())) dest.offer(letter.wire());
                        else peer.offer("NOTICE " + letter.recipient() + " чаттан шықты.");
                    }
                }
            } finally { writer.interrupt(); }
        } catch (Exception ignored) {
            // Invalid frames and normal disconnects both end this session.
        } finally {
            synchronized (this) {
                if (peer != null && online.remove(peer.user, peer)) roster();
            }
            slots.release();
            sockets.remove(socket);
        }
    }

    private void roster() {
        String users = "USERS " + online.values().stream().map(p -> p.user + ":" + p.epoch)
                .collect(java.util.stream.Collectors.joining(" "));
        online.values().forEach(p -> p.offer(users));
    }

    private record Peer(String user, String epoch, SecureSession channel, Socket socket, BlockingQueue<String> queue) {
        Peer(String user, String epoch, SecureSession channel, Socket socket) { this(user, epoch, channel, socket, new ArrayBlockingQueue<>(128)); }
        void offer(String packet) { if (!queue.offer(packet)) disconnect(); }
        void write() {
            try { while (true) channel.send(queue.take()); }
            catch (Exception ex) { disconnect(); }
        }
        void disconnect() { try { socket.close(); } catch (IOException ignored) {} }
    }

    public void close() throws IOException {
        listener.close();
        for (Socket socket : sockets) socket.close();
    }
}
