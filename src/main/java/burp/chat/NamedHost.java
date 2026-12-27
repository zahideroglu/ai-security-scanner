package burp.chat;

import burp.task.ManualTarget;

import java.util.Arrays;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

/**
 * The host a user names in a message ("example.com'u test et", "look at https://example.com:8443/login"). Only a
 * name that can hardly be anything else counts: a file ("app.js") or a missing space after a full stop does not.
 * Reading it sends nothing and permits nothing; the target scope still decides what may be reached.
 */
final class NamedHost {

    private static final int MAX_LOOK = 4000;
    private static final Set<String> ENDINGS = new HashSet<>(Arrays.asList("com", "net", "org", "edu", "gov", "mil", "int", "info",
            "biz", "app", "dev", "bank", "cloud", "tech", "online", "site", "store", "shop", "xyz", "web", "page", "live", "blog",
            "agency", "digital", "finance", "health", "travel", "world", "zone", "eu", "uk",
            "test", "example", "local", "localhost", "internal", "intranet", "corp", "lan", "home"));
    /** Country codes that are more often a file type or a Turkish word. With a scheme in front they still count. */
    private static final Set<String> NOT_ALONE = new HashSet<>(Arrays.asList("md", "py", "rs", "pl", "sh", "ps", "so", "cc", "ve", "ne"));

    static {
        for (String c : Locale.getISOCountries()) ENDINGS.add(c.toLowerCase(Locale.ROOT));
        ENDINGS.removeAll(NOT_ALONE);
    }

    private NamedHost() { }

    /** "host" or "host:port" (the port only when it is not the scheme's own); null when no host is named. */
    static String in(String text) {
        if (text == null) return null;
        String look = text.length() > MAX_LOOK ? text.substring(0, MAX_LOOK) : text;
        for (String word : look.split("[\\s'\"’‘“”`<>(),;|\\[\\]{}]+")) {
            int end = word.length();
            while (end > 0 && ".:!?…".indexOf(word.charAt(end - 1)) >= 0) end--;
            String w = word.substring(0, end);
            if (w.isEmpty() || w.charAt(0) == '@') continue;
            ManualTarget t;
            try {
                t = ManualTarget.parse(w);
            } catch (ManualTarget.Refused e) {
                continue;
            }
            if (t.schemeTyped || likely(t.host)) return t.defaultPort() ? t.host : t.host + ":" + t.port;
        }
        return null;
    }

    private static boolean likely(String host) {
        int dot = host.lastIndexOf('.');
        if (dot < 0) return host.equals("localhost");
        String last = host.substring(dot + 1);
        return ENDINGS.contains(last) || Character.isDigit(last.charAt(0)); // the parser takes only a whole IPv4 address
    }
}
