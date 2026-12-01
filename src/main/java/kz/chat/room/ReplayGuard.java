package kz.chat.room;

import java.security.SignatureException;

/** Shared sequence check for the relay, recipient and isolated lab. */
final class ReplayGuard {
    private ReplayGuard() {}
    static void requireFresh(long sequence, long last) throws SignatureException {
        if (sequence <= last) throw new SignatureException("Қайталанған хабар: реттік нөмір өспеді.");
    }
}
