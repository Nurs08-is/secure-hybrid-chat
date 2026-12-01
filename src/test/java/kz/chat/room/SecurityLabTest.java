package kz.chat.room;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;
class SecurityLabTest {
    @Test void tamperedCipherIsRejected() throws Exception { assertTrue(new SecurityLab().run(SecurityLab.Scenario.TAMPER).blocked()); }
    @Test void replayIsRejected() throws Exception { assertTrue(new SecurityLab().run(SecurityLab.Scenario.REPLAY).blocked()); }
    @Test void wrongKeyIsRejected() throws Exception { assertTrue(new SecurityLab().run(SecurityLab.Scenario.WRONG_KEY).blocked()); }
    @Test void swappedKeyIsRejected() throws Exception { assertTrue(new SecurityLab().run(SecurityLab.Scenario.KEY_SWAP).blocked()); }
}
