package burp.llm;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Reversible masking of secrets and personal data before a prompt leaves for a cloud LLM.
 *
 * <p>Each distinct secret is replaced by a stable placeholder such as {@code [[REDACTED_JWT_1]]}.
 * The same value always gets the same placeholder within one redactor, so the model can still
 * reason about "the token in request A is the same as in request B". When the model's answer
 * comes back, {@link #restore(String)} puts the real values back — important because the agent
 * may echo a header into a {@code raw_request} that is then actually sent to the target.
 *
 * <p>What is masked:
 * <ul>
 *   <li>{@code Authorization}, {@code Proxy-Authorization}, {@code Cookie}, {@code Set-Cookie}
 *       and API-key style header values;</li>
 *   <li>JSON Web Tokens anywhere in the text;</li>
 *   <li>well-known API key formats (sk-..., ghp_..., AKIA..., xox...);</li>
 *   <li>Turkish national ID numbers (11 digits passing the T.C. checksum);</li>
 *   <li>Turkish IBANs (TR + 24 digits);</li>
 *   <li>payment card numbers that pass the Luhn check.</li>
 * </ul>
 *
 * <p>One instance is meant for one request/response round trip. It is not thread-safe.
 */
public final class SecretRedactor {

    private static final Pattern HEADER = Pattern.compile(
            "(?im)^((?:proxy-)?authorization|cookie|set-cookie|x-api-key|api-key|x-auth-token|x-csrf-token|x-xsrf-token)"
                    + "(\\s*:\\s*)([^\\r\\n]+)");
    private static final Pattern JWT = Pattern.compile(
            "\\beyJ[A-Za-z0-9_-]{5,}\\.[A-Za-z0-9_-]{5,}\\.[A-Za-z0-9_-]{5,}\\b");
    private static final Pattern API_KEY = Pattern.compile(
            "\\b(?:sk-(?:ant-|proj-)?[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}"
                    + "|xox[abprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35})\\b");
    private static final Pattern IBAN_TR = Pattern.compile("\\bTR\\d{2}(?:\\s?\\d{4}){5}\\s?\\d{2}\\b");
    private static final Pattern ELEVEN_DIGITS = Pattern.compile("(?<!\\d)[1-9]\\d{10}(?!\\d)");
    private static final Pattern CARD = Pattern.compile("(?<!\\d)(?:\\d[ -]?){12,18}\\d(?!\\d)");
    private static final Pattern PLACEHOLDER = Pattern.compile("\\[\\[REDACTED_[A-Z]+_\\d+]]");

    private final Map<String, String> valueToPlaceholder = new LinkedHashMap<>();
    private final Map<String, String> placeholderToValue = new LinkedHashMap<>();
    private final Map<String, Integer> counters = new LinkedHashMap<>();

    /** Mask every supported secret in {@code text}. Null-safe. */
    public String redact(String text) {
        if (text == null || text.isEmpty()) return text;
        String out = redactHeaders(text);
        out = replaceAll(out, JWT, "JWT", null);
        out = replaceAll(out, API_KEY, "APIKEY", null);
        out = replaceAll(out, IBAN_TR, "IBAN", null);
        out = replaceAll(out, ELEVEN_DIGITS, "TCKN", SecretRedactor::isValidTckn);
        out = replaceAll(out, CARD, "CARD", SecretRedactor::isLuhnCard);
        return out;
    }

    /** Put the original values back into a model answer. Unknown placeholders are left as-is. */
    public String restore(String text) {
        if (text == null || text.isEmpty() || placeholderToValue.isEmpty()) return text;
        Matcher m = PLACEHOLDER.matcher(text);
        StringBuffer sb = new StringBuffer();
        while (m.find()) {
            String original = placeholderToValue.get(m.group());
            m.appendReplacement(sb, Matcher.quoteReplacement(original != null ? original : m.group()));
        }
        m.appendTail(sb);
        return sb.toString();
    }

    /** How many distinct values were masked so far. */
    public int maskedCount() {
        return placeholderToValue.size();
    }

    /** Kinds that were masked, e.g. ["JWT", "COOKIE"] — safe to log (no values). */
    public List<String> maskedKinds() {
        return new ArrayList<>(counters.keySet());
    }

    // ---- internals ------------------------------------------------------------------------

    private String redactHeaders(String text) {
        Matcher m = HEADER.matcher(text);
        StringBuffer sb = new StringBuffer();
        while (m.find()) {
            String name = m.group(1);
            String value = m.group(3).trim();
            String kind = name.toLowerCase().contains("cookie") ? "COOKIE"
                    : name.toLowerCase().contains("auth") ? "AUTH" : "HEADER";
            String masked;
            if ("AUTH".equals(kind)) {
                // Keep the scheme ("Bearer", "Basic") so the model still knows what kind of auth it is.
                int sp = value.indexOf(' ');
                masked = (sp > 0 && sp < 16)
                        ? value.substring(0, sp + 1) + placeholderFor(kind, value.substring(sp + 1).trim())
                        : placeholderFor(kind, value);
            } else if ("COOKIE".equals(kind)) {
                masked = maskCookieValues(value);
            } else {
                masked = placeholderFor(kind, value);
            }
            m.appendReplacement(sb, Matcher.quoteReplacement(name + m.group(2) + masked));
        }
        m.appendTail(sb);
        return sb.toString();
    }

    /** Mask each cookie value but keep cookie names and attributes (Path, HttpOnly, ...). */
    private String maskCookieValues(String header) {
        String[] parts = header.split(";");
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < parts.length; i++) {
            String p = parts[i];
            int eq = p.indexOf('=');
            String name = eq > 0 ? p.substring(0, eq).trim() : p.trim();
            boolean attribute = name.equalsIgnoreCase("path") || name.equalsIgnoreCase("domain")
                    || name.equalsIgnoreCase("expires") || name.equalsIgnoreCase("max-age")
                    || name.equalsIgnoreCase("samesite");
            if (i > 0) out.append(';');
            if (eq > 0 && !attribute && !p.substring(eq + 1).trim().isEmpty()) {
                out.append(p, 0, eq + 1).append(placeholderFor("COOKIE", p.substring(eq + 1).trim()));
            } else {
                out.append(p);
            }
        }
        return out.toString();
    }

    private interface Check { boolean ok(String s); }

    private String replaceAll(String text, Pattern pattern, String kind, Check check) {
        Matcher m = pattern.matcher(text);
        StringBuffer sb = new StringBuffer();
        while (m.find()) {
            String hit = m.group();
            if (PLACEHOLDER.matcher(hit).matches() || (check != null && !check.ok(hit))) {
                m.appendReplacement(sb, Matcher.quoteReplacement(hit));
            } else {
                m.appendReplacement(sb, Matcher.quoteReplacement(placeholderFor(kind, hit)));
            }
        }
        m.appendTail(sb);
        return sb.toString();
    }

    private String placeholderFor(String kind, String value) {
        if (PLACEHOLDER.matcher(value).matches()) return value;
        String existing = valueToPlaceholder.get(value);
        if (existing != null) return existing;
        int n = counters.containsKey(kind) ? counters.get(kind) + 1 : 1;
        counters.put(kind, n);
        String ph = "[[REDACTED_" + kind + "_" + n + "]]";
        valueToPlaceholder.put(value, ph);
        placeholderToValue.put(ph, value);
        return ph;
    }

    /** T.C. kimlik no checksum (10th and 11th digit rules). */
    static boolean isValidTckn(String s) {
        if (s == null || s.length() != 11 || s.charAt(0) == '0') return false;
        int[] d = new int[11];
        for (int i = 0; i < 11; i++) {
            char c = s.charAt(i);
            if (c < '0' || c > '9') return false;
            d[i] = c - '0';
        }
        int odd = d[0] + d[2] + d[4] + d[6] + d[8];
        int even = d[1] + d[3] + d[5] + d[7];
        int d10 = ((odd * 7 - even) % 10 + 10) % 10;
        if (d10 != d[9]) return false;
        int sum = 0;
        for (int i = 0; i < 10; i++) sum += d[i];
        return sum % 10 == d[10];
    }

    /** 13–19 digits (spaces/dashes allowed) passing the Luhn check, with a known card prefix. */
    static boolean isLuhnCard(String raw) {
        String s = raw.replaceAll("[ -]", "");
        if (s.length() < 13 || s.length() > 19) return false;
        char first = s.charAt(0);
        if (first != '3' && first != '4' && first != '5' && first != '6' && first != '2') return false;
        int sum = 0;
        boolean dbl = false;
        for (int i = s.length() - 1; i >= 0; i--) {
            int n = s.charAt(i) - '0';
            if (n < 0 || n > 9) return false;
            if (dbl) {
                n *= 2;
                if (n > 9) n -= 9;
            }
            sum += n;
            dbl = !dbl;
        }
        return sum % 10 == 0;
    }
}
