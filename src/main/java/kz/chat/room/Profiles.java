package kz.chat.room;

import kz.chat.crypto.CryptoService;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.*;
import java.nio.channels.FileChannel;
import java.nio.file.*;
import java.security.*;
import java.security.spec.*;
import java.util.Arrays;
import java.util.Locale;
import java.util.HexFormat;
import java.nio.charset.StandardCharsets;

/** Local enrollment on the presentation computer. The relay reads only the public part. */
public final class Profiles {
    private static final String HEADER = "QCHAT-ID-1";
    private static final String NAMED_HEADER = "QCHAT-ID-2";
    private final Path directory;
    private final CryptoService crypto = new CryptoService();

    public Profiles(Path directory) throws IOException {
        this.directory = Files.createDirectories(directory);
    }

    public static String name(String input) {
        String value = input.strip().toLowerCase(Locale.ROOT);
        if (!value.matches("[\\p{L}][\\p{L}0-9_-]{1,23}"))
            throw new IllegalArgumentException("Атыңыз 2–24 таңбадан тұрсын. Әріптен бастаңыз.");
        return value;
    }

    static String fileStem(String user) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(name(user).getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException impossible) { throw new AssertionError(impossible); }
    }

    private Path profileFile(String user) {
        return directory.resolve(fileStem(user) + ".profile");
    }

    private Path existingProfile(String input) throws IOException {
        String user = name(input);
        Path current = profileFile(user);
        if (Files.exists(current)) return current;
        // V1 used literal filenames. URI escaping preserves old UTF-8 filename bytes
        // on Unix even when the current native filename encoding is ASCII.
        String base = directory.toUri().toASCIIString();
        String escaped = java.net.URLEncoder.encode(user, StandardCharsets.UTF_8);
        Path old = Path.of(java.net.URI.create(base + (base.endsWith("/") ? "" : "/") + escaped + ".profile"));
        return Files.isRegularFile(old) ? old : current;
    }

    public synchronized void register(String input, char[] password) throws Exception {
        String user = name(input);
        if (password.length < 6) throw new IllegalArgumentException("Құпиясөзге кемінде 6 таңба енгізіңіз.");
        Path file = profileFile(user);
        try (var lockFile = FileChannel.open(directory.resolve("register.lock"),
                StandardOpenOption.CREATE, StandardOpenOption.WRITE); var lock = lockFile.lock()) {
            if (Files.exists(existingProfile(user))) throw new IOException("Бұл ат тіркелген. ЭЦҚ арқылы кіріңіз.");
            KeyPair pair = crypto.generateRsaKeyPair();
            byte[] salt = new byte[16];
            new SecureRandom().nextBytes(salt);
            byte[] sealed = crypto.encryptAesGcm(pair.getPrivate().getEncoded(), passwordKey(password, salt));
            Path temp = Files.createTempFile(directory, ".register-", ".tmp");
            try {
                try (var out = new DataOutputStream(Files.newOutputStream(temp))) {
                    out.writeUTF(NAMED_HEADER); out.writeUTF(user);
                    for (byte[] part : new byte[][]{pair.getPublic().getEncoded(), salt, sealed}) {
                        out.writeInt(part.length);
                        out.write(part);
                    }
                }
                try { Files.move(temp, file, StandardCopyOption.ATOMIC_MOVE); }
                catch (AtomicMoveNotSupportedException ex) { Files.move(temp, file); }
            } finally { Files.deleteIfExists(temp); }
        }
    }

    /** New file-based identity: registry contains public key only; private key is in the chosen encrypted file. */
    public synchronized void registerExternal(String input, char[] password, Path destination) throws Exception {
        String user = name(input);
        if (password.length < 6) throw new IllegalArgumentException("Құпиясөзге кемінде 6 таңба енгізіңіз.");
        Path profile = profileFile(user);
        try (var lockFile = FileChannel.open(directory.resolve("register.lock"), StandardOpenOption.CREATE, StandardOpenOption.WRITE); var lock = lockFile.lock()) {
            if (Files.exists(existingProfile(user))) throw new IOException("Бұл ат тіркелген.");
            if (Files.exists(destination)) throw new IOException("Кілт файлы бұрыннан бар.");
            KeyPair pair = crypto.generateRsaKeyPair();
            byte[] salt = new byte[16]; new SecureRandom().nextBytes(salt);
            byte[] sealed = crypto.encryptAesGcm(pair.getPrivate().getEncoded(), passwordKey(password, salt));
            Path temp = Files.createTempFile(directory, ".register-", ".tmp");
            boolean created = false, committed = false;
            try {
                try (var stream = Files.newOutputStream(destination, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
                    created = true;
                    try(var out = new DataOutputStream(stream)) {
                        out.writeUTF(NAMED_HEADER); out.writeUTF(user);
                        for (byte[] part : new byte[][]{pair.getPublic().getEncoded(), salt, sealed}) { out.writeInt(part.length); out.write(part); }
                    }
                }
                try(var out = new DataOutputStream(Files.newOutputStream(temp))) {
                    out.writeUTF(NAMED_HEADER); out.writeUTF(user); byte[] pub = pair.getPublic().getEncoded(); out.writeInt(pub.length); out.write(pub);
                }
                try { Files.move(temp, profile, StandardCopyOption.ATOMIC_MOVE); }
                catch (AtomicMoveNotSupportedException ex) { Files.move(temp, profile); }
                committed = true;
            } finally {
                Files.deleteIfExists(temp);
                if (created && !committed) Files.deleteIfExists(destination);
            }
        }
    }

    public KeyPair unlock(String input, char[] password) throws Exception {
        return unlockPath(existingProfile(input), name(input), password);
    }

    private KeyPair unlockPath(Path file, String user, char[] password) throws Exception {
        if (!Files.isRegularFile(file) || Files.size(file) > 25000) throw new IOException("Кілт файлы табылмады немесе жарамсыз.");
        try (var in = new DataInputStream(Files.newInputStream(file))) {
            PublicKey pub = publicPart(in, name(user));
            byte[] salt = part(in);
            byte[] clear = crypto.decryptAesGcm(part(in), passwordKey(password, salt));
            try {
                return new KeyPair(pub, KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(clear)));
            } finally { Arrays.fill(clear, (byte) 0); }
        } catch (javax.crypto.AEADBadTagException ex) { throw new IOException("Құпиясөз қате."); }
        catch (EOFException ex) { throw new IOException("Жабық кілт файлда жоқ. Сақталған .qkey файлын таңдаңыз."); }
    }

    /** Export only the already password-encrypted private-key container. */
    public void exportKey(String user, char[] password, Path destination) throws Exception {
        unlock(user, password);
        Files.copy(existingProfile(user), destination);
    }

    public KeyPair unlockFile(String user, Path file, char[] password) throws Exception {
        if (file == null) throw new IOException("Оқу ЭЦҚ файлын таңдаңыз.");
        KeyPair pair = unlockPath(file, name(user), password);
        if (!MessageDigest.isEqual(pair.getPublic().getEncoded(), publicKey(user).getEncoded()))
            throw new SignatureException("Бұл кілт осы аккаунтқа тиесілі емес.");
        byte[] challenge = new byte[32]; new SecureRandom().nextBytes(challenge);
        if (!Letter.SIGN.verify(challenge, Letter.SIGN.sign(challenge, pair.getPrivate()), pair.getPublic()))
            throw new SignatureException("Кілт жұбы сәйкес емес.");
        return pair;
    }

    public String registeredAt(String user) throws IOException {
        return Files.readAttributes(existingProfile(user),
                java.nio.file.attribute.BasicFileAttributes.class).creationTime().toInstant().toString();
    }

    public PublicKey publicKey(String user) throws Exception {
        try (var in = open(user)) { return publicPart(in, name(user)); }
    }

    private DataInputStream open(String user) throws IOException {
        Path file = existingProfile(user);
        if (!Files.isRegularFile(file)) throw new IOException("Бұл ат тіркелмеген.");
        return new DataInputStream(Files.newInputStream(file));
    }

    private static PublicKey publicPart(DataInputStream in, String user) throws Exception {
        String version = in.readUTF();
        if (NAMED_HEADER.equals(version)) {
            if (!user.equals(in.readUTF())) throw new SignatureException("Профиль аты сәйкес емес.");
        } else if (!HEADER.equals(version)) throw new IOException("Кілт файлы жарамсыз.");
        return KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(part(in)));
    }

    private static byte[] part(DataInputStream in) throws IOException {
        int size = in.readInt();
        if (size < 1 || size > 8192) throw new IOException("Кілт өлшемі жарамсыз.");
        byte[] bytes = new byte[size];
        in.readFully(bytes);
        return bytes;
    }

    private static SecretKeySpec passwordKey(char[] password, byte[] salt) throws GeneralSecurityException {
        var spec = new PBEKeySpec(password, salt, 600_000, 256);
        try {
            byte[] bytes = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
            try { return new SecretKeySpec(bytes, "AES"); } finally { Arrays.fill(bytes, (byte) 0); }
        } finally { spec.clearPassword(); }
    }
}
