package kz.chat.room;

import org.junit.jupiter.api.Test;
import java.util.UUID;
import static org.junit.jupiter.api.Assertions.*;

class MessageProofTest {
    @Test void receiptContainsTheProofForThisLogin(@org.junit.jupiter.api.io.TempDir java.nio.file.Path dir) throws Exception {
        var profiles = new Profiles(dir);
        var password = "test-account".toCharArray();
        profiles.register("nurs", password);
        var keys = profiles.unlock("nurs", password);
        String previous = "";
        for (int i = 0; i < 2; i++) {
            try (var server = new RoomServer(profiles, 0);
                 var client = new RoomClient(profiles, "nurs", keys, server.port(), server.publicKey())) {
                var receipt = client.loginReceipt();
                assertNotEquals(previous, receipt.challenge());
                var signedBytes = Letter.bytes("LOGIN1 " + receipt.challenge() + " nurs");
                assertTrue(Letter.SIGN.verify(signedBytes, Letter.decode(receipt.signature()), profiles.publicKey("nurs")));
                previous = receipt.challenge();
            }
        }
    }

    @Test void flipsExactlyOneBitAndVerifiesTheOriginalAgain() throws Exception {
        var sender = Letter.CRYPTO.generateRsaKeyPair();
        var receiver = Letter.CRYPTO.generateRsaKeyPair();
        var letter = Letter.seal("nurs", "molodoy", UUID.randomUUID().toString(), UUID.randomUUID().toString(), 1,
                "Ертең кездесеміз", sender.getPrivate(), receiver.getPublic());
        var proof = new MessageProof(letter, sender.getPublic());
        var original = proof.inspect(false);
        var edited = proof.inspect(true);
        assertEquals(letter.ciphertext(), original.ciphertext());
        assertTrue(original.valid());
        assertFalse(edited.valid());
        var expected = Letter.decode(original.ciphertext());
        expected[12] ^= 1;
        assertArrayEquals(expected, Letter.decode(edited.ciphertext()));
        assertEquals(original, proof.inspect(false));
    }
}
