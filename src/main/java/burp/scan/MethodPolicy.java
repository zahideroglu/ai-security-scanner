package burp.scan;

import java.util.Locale;

/**
 * The single source of truth for "may this engine send a request with this HTTP method?".
 *
 * <p>Every active access-control engine re-sends captured requests under a different id or a different
 * identity. For a read that is harmless; for a write it can change or destroy real data. The rules:
 * <ul>
 *   <li><b>GET / HEAD / OPTIONS</b> — always allowed (safe reads).</li>
 *   <li><b>POST</b> — only with the per-scan test-environment consent. Many APIs (gateway / RPC style)
 *       use POST for reads, so it cannot be excluded outright, but a state-changing POST is re-submitted
 *       for real, which is why the user must have affirmed a test environment.</li>
 *   <li><b>PUT / PATCH</b> — never id-swapped (that would write the caller's body over another object).
 *       Allowed only for the cross-owner replay of the VICTIM'S OWN request with consent, where the body is
 *       the one the owner already sent (idempotent) and a status oracle decides.</li>
 *   <li><b>DELETE and anything else</b> — never. There is no read oracle that justifies destroying data.</li>
 * </ul>
 *
 * Pure, static, locale-independent — unit-tested.
 *
 * @author Zahid Eroglu
 */
public final class MethodPolicy {

    private MethodPolicy() {}

    private static String up(String method) {
        return method == null ? "" : method.trim().toUpperCase(Locale.ROOT);
    }

    /** GET / HEAD / OPTIONS. */
    public static boolean isSafeRead(String method) {
        String m = up(method);
        return m.equals("GET") || m.equals("HEAD") || m.equals("OPTIONS");
    }

    /** PUT / PATCH — idempotent writes. */
    public static boolean isIdempotentWrite(String method) {
        String m = up(method);
        return m.equals("PUT") || m.equals("PATCH");
    }

    /**
     * May a request with this method be re-sent with a SWAPPED object id (single-identity IDOR probing)?
     * Safe reads always; POST only with test-environment consent; PUT/PATCH/DELETE never.
     */
    public static boolean idSwapAllowed(String method, boolean testEnvConsent) {
        if (isSafeRead(method)) return true;
        return testEnvConsent && up(method).equals("POST");
    }

    /**
     * May a VICTIM'S captured request with this method be replayed unchanged under ANOTHER identity
     * (cross-owner BOLA)? Safe reads always; POST/PUT/PATCH only with test-environment consent; DELETE never.
     */
    public static boolean crossOwnerReplayAllowed(String method, boolean testEnvConsent) {
        if (isSafeRead(method)) return true;
        if (!testEnvConsent) return false;
        String m = up(method);
        return m.equals("POST") || m.equals("PUT") || m.equals("PATCH");
    }
}
