package burp;

import java.awt.Frame;
import java.util.function.BooleanSupplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The name of the project open in Burp. The extension API this extension uses does not tell it, so it is read from
 * the title of Burp's window: "Burp Suite Professional v2025.1 - Acme - licensed to …".
 */
final class BurpProject {

    private static final Pattern TITLE = Pattern.compile("^Burp Suite .*?\\bv?\\d[\\w.]*(?: \\S+)? - (.+)$");
    private static final Pattern LICENCE = Pattern.compile("\\s+-\\s+licen[sc]ed to\\b.*$", Pattern.CASE_INSENSITIVE);

    private BurpProject() { }

    /** Null when this is not the title of a Burp window with a project in it. */
    static String fromTitle(String title) {
        Matcher m = TITLE.matcher(title == null ? "" : title.trim());
        if (!m.matches()) return null;
        String name = LICENCE.matcher(m.group(1)).replaceFirst("").trim();
        return name.isEmpty() ? null : name;
    }

    /**
     * Wait for the window (extensions load before it opens) and return the project's name; null when it cannot
     * be told after {@code maxMs} or once {@code stop} says so, "" for a Burp without windows. Not on the EDT.
     */
    static String await(long maxMs, BooleanSupplier stop) {
        if (java.awt.GraphicsEnvironment.isHeadless()) return "";
        long until = System.currentTimeMillis() + maxMs;
        while (!stop.getAsBoolean()) {
            for (Frame f : Frame.getFrames()) {
                String name = fromTitle(f.getTitle());
                if (name != null) return name;
            }
            if (System.currentTimeMillis() >= until) break;
            try { Thread.sleep(250); } catch (InterruptedException e) { Thread.currentThread().interrupt(); break; }
        }
        return null;
    }
}
