package burp.task;

import java.net.IDN;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * A target address the user typed: {@code example.com}, {@code example.com:8443} or a full http(s) URL.
 * Parsing sends nothing and looks nothing up. The text ends up in a request line and a Host header, so only a
 * plain host name or IPv4 address, a port and a path are accepted; everything else is refused, not repaired.
 *
 * @author Zahid Eroglu
 */
public final class ManualTarget {

    static final int MAX_LENGTH = 2048;
    private static final Pattern HOST_LABEL = Pattern.compile("[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?");

    /** "https" or "http". */
    public final String protocol;
    /** Lower-case ASCII (punycode for an international name). */
    public final String host;
    /** Always a real port number. */
    public final int port;
    /** Path and query as they go into the request line; "/" when none was typed. Never a fragment. */
    public final String file;
    /** The user typed the scheme, rather than leaving it to the default. */
    public final boolean schemeTyped;

    private ManualTarget(String protocol, String host, int port, String file, boolean schemeTyped) {
        this.protocol = protocol;
        this.host = host;
        this.port = port;
        this.file = file;
        this.schemeTyped = schemeTyped;
    }

    /** Why an address was refused; the message is an i18n key. */
    public static final class Refused extends Exception {
        public final String key;
        Refused(String key) {
            super(key);
            this.key = key;
        }
    }

    public static ManualTarget parse(String typed) throws Refused {
        String s = typed == null ? "" : typed.trim();
        if (s.isEmpty() || s.length() > MAX_LENGTH) throw invalid();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\\' || Character.isISOControl(c) || Character.isWhitespace(c) || Character.isSpaceChar(c)) {
                throw invalid();
            }
        }

        String protocol = null;
        int sep = s.indexOf("://");
        // A "://" further on belongs to the path or query ("example.com/?u=http://…"), not to the scheme.
        if (sep >= 0 && sep + 1 == endOfAuthority(s)) {
            protocol = s.substring(0, sep).toLowerCase(Locale.ROOT);
            if (!protocol.equals("http") && !protocol.equals("https")) {
                throw new Refused("task.ui.manual.scheme");
            }
            s = s.substring(sep + 3);
        }
        int cut = endOfAuthority(s);
        String authority = s.substring(0, cut);
        if (authority.indexOf('@') >= 0) throw new Refused("task.ui.manual.userinfo");

        int port = -1;
        int colon = authority.indexOf(':');
        if (colon >= 0) {
            port = portOf(authority.substring(colon + 1));
            authority = authority.substring(0, colon);
        }
        boolean typedScheme = protocol != null;
        if (protocol == null) protocol = port == 80 ? "http" : "https";
        if (port < 0) port = protocol.equals("https") ? 443 : 80;
        return new ManualTarget(protocol, hostOf(authority), port, fileOf(s.substring(cut)), typedScheme);
    }

    public boolean defaultPort() { return port == (protocol.equals("https") ? 443 : 80); }

    /** "https://example.com:8443", without the port when it is the scheme's own. */
    public String origin() { return protocol + "://" + host + (defaultPort() ? "" : ":" + port); }

    /** The origin and the path. The query is left out: labels are logged, and a query can carry a token. */
    public String label() {
        int q = file.indexOf('?');
        String path = q < 0 ? file : file.substring(0, q);
        return path.equals("/") ? origin() : origin() + path;
    }

    /** Only a host was meant, not a page on it. */
    public boolean rootOnly() { return file.equals("/"); }

    /** The same scheme, host and port? */
    public boolean sameOrigin(String otherProtocol, String otherHost, int otherPort) {
        if (otherProtocol == null || otherHost == null) return false;
        int p = otherPort > 0 ? otherPort : "https".equalsIgnoreCase(otherProtocol) ? 443 : 80;
        return protocol.equalsIgnoreCase(otherProtocol) && host.equalsIgnoreCase(otherHost) && port == p;
    }

    // ------------------------------------------------------------------ parts

    private static Refused invalid() { return new Refused("task.ui.manual.invalid"); }

    /** Where the path, query or fragment begins. */
    private static int endOfAuthority(String s) {
        int i = 0;
        while (i < s.length() && "/?#".indexOf(s.charAt(i)) < 0) i++;
        return i;
    }

    private static int portOf(String digits) throws Refused {
        if (digits.isEmpty() || digits.length() > 5) throw invalid();
        int n = 0;
        for (int i = 0; i < digits.length(); i++) {
            char c = digits.charAt(i);
            if (c < '0' || c > '9') throw invalid();
            n = n * 10 + (c - '0');
        }
        if (n < 1 || n > 65535) throw invalid();
        return n;
    }

    private static String hostOf(String typed) throws Refused {
        String h;
        try {
            h = IDN.toASCII(typed).toLowerCase(Locale.ROOT);
        } catch (IllegalArgumentException e) {
            throw invalid();
        }
        if (h.isEmpty() || h.length() > 253) throw invalid();
        String[] labels = h.split("\\.", -1);
        for (String label : labels) if (!HOST_LABEL.matcher(label).matches()) throw invalid();
        // A name never ends in a number, so this has to be a whole IPv4 address ("10.1" and "2130706433" are not).
        if (isNumber(labels[labels.length - 1])) {
            if (labels.length != 4) throw invalid();
            for (String label : labels) {
                if (!isNumber(label) || label.length() > 3 || Integer.parseInt(label) > 255
                        || (label.length() > 1 && label.charAt(0) == '0')) throw invalid();
            }
        }
        return h;
    }

    private static boolean isNumber(String s) {
        for (int i = 0; i < s.length(); i++) if (s.charAt(i) < '0' || s.charAt(i) > '9') return false;
        return !s.isEmpty();
    }

    /** Path and query with everything a request line cannot carry percent-encoded. */
    private static String fileOf(String tail) {
        int hash = tail.indexOf('#');
        String t = hash < 0 ? tail : tail.substring(0, hash);
        if (!t.startsWith("/")) t = "/" + t;
        StringBuilder out = new StringBuilder(t.length());
        for (byte b : t.getBytes(StandardCharsets.UTF_8)) {
            int c = b & 0xff;
            if (c < 0x80 && "\"<>^`{|}".indexOf(c) < 0) out.append((char) c);
            else out.append(String.format(Locale.ROOT, "%%%02X", c));
        }
        return out.toString();
    }
}
