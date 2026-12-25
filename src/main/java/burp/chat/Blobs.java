package burp.chat;

import org.json.JSONObject;

import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The requests and responses of one saved task. The same bytes are stored once however often they are used, and
 * there is a limit: a task must stay quick to save. What does not fit is left out whole, never cut, because half a
 * response would later be read as evidence.
 */
final class Blobs {

    static final int MAX_ONE = 2 * 1024 * 1024;
    static final int MAX_ALL = 8 * 1024 * 1024;

    private final Map<String, byte[]> byKey = new LinkedHashMap<>();
    private final Map<ByteBuffer, String> byHash = new HashMap<>();
    private int total;

    Blobs() { }

    static Blobs read(JSONObject o) {
        Blobs b = new Blobs();
        if (o != null) for (String k : o.keySet()) b.byKey.put(k, Base64.getDecoder().decode(o.getString(k)));
        return b;
    }

    /** The key to find these bytes again; null when there are none or they do not fit any more. */
    String put(byte[] b) {
        if (b == null || b.length > MAX_ONE) return null;
        ByteBuffer hash = ByteBuffer.wrap(sha256(b));
        String key = byHash.get(hash);
        if (key != null) return key;
        if (total + b.length > MAX_ALL) return null;
        key = "b" + byKey.size();
        byKey.put(key, b);
        byHash.put(hash, key);
        total += b.length;
        return key;
    }

    /** Null for a null, empty or unknown key. */
    byte[] get(String key) { return key == null || key.isEmpty() ? null : byKey.get(key); }

    int size() { return total; }

    JSONObject write() {
        JSONObject o = new JSONObject();
        for (Map.Entry<String, byte[]> e : byKey.entrySet()) o.put(e.getKey(), Base64.getEncoder().encodeToString(e.getValue()));
        return o;
    }

    static byte[] sha256(byte[] b) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(b);
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e); // every Java has it
        }
    }
}
