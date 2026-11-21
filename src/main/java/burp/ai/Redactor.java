package burp.ai;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Strips credentials out of HTTP text before it is put into an LLM prompt.
 *
 * <p>A prompt that explains or documents a finding needs the request's SHAPE (method, path, parameter and
 * header names, which auth scheme is used) — never the session cookie, bearer token or password itself.
 * With a hosted provider those values would otherwise leave the machine, and with any provider they would
 * be echoed back into generated reports and PoC text.
 *
 * <p>Names are kept, values are replaced by {@code <redacted>}: {@code Cookie: sid=<redacted>},
 * {@code Authorization: Bearer <redacted>}, {@code "password":"<redacted>"}. Works on a raw request, a raw
 * response, a header list or a bare body. Pure and locale-independent — unit-tested.
 *
 * @author Zahid Eroglu
 */
public final class Redactor {

    private Redactor() {}

    public static final String MASK = "<redacted>";

    private static final int F = Pattern.CASE_INSENSITIVE | Pattern.MULTILINE;

    private static final Pattern AUTHORIZATION = Pattern.compile(
            "^([ \\t]*(?:proxy-)?authorization[ \\t]*:[ \\t]*)(?:(basic|bearer|digest|negotiate|ntlm|token)[ \\t]+)?[^\\r\\n]*", F);

    private static final Pattern COOKIE = Pattern.compile("^([ \\t]*cookie[ \\t]*:[ \\t]*)([^\\r\\n]*)", F);

    private static final Pattern SET_COOKIE = Pattern.compile(
            "^([ \\t]*set-cookie[ \\t]*:[ \\t]*[^=;\\r\\n]+=)[^;\\r\\n]*", F);

    /** Any other header whose NAME says it carries a secret (X-Api-Key, X-Auth-Token, X-CSRF-Token, …). */
    private static final Pattern SECRET_HEADER = Pattern.compile(
            "^([ \\t]*[a-z0-9_-]*(?:token|secret|session|api-?key|passw)[a-z0-9_-]*[ \\t]*:[ \\t]*)[^\\r\\n]+", F);

    private static final Pattern JWT = Pattern.compile(
            "eyJ[A-Za-z0-9_-]{5,}\\.[A-Za-z0-9_-]{5,}\\.[A-Za-z0-9_-]*");

    /** JSON string members whose key names a secret: "password", "sessionToken", "ExtUSessionKey", "otp" … */
    private static final Pattern JSON_SECRET = Pattern.compile(
            "(\"[^\"\\\\\\r\\n]*(?:passw|secret|token|sessionkey|session_key|apikey|api_key|otp|cvv)[^\"\\\\\\r\\n]*\"\\s*:\\s*)\"(?:[^\"\\\\]|\\\\.)*\"",
            Pattern.CASE_INSENSITIVE);

    /** Form / query members whose key names a secret. */
    private static final Pattern FORM_SECRET = Pattern.compile(
            "((?:^|[?&\\s])[a-z0-9_.\\[\\]-]*(?:passw|pwd|secret|token|apikey|api_key|otp|cvv)[a-z0-9_.\\[\\]-]*=)[^&\\s]+",
            Pattern.CASE_INSENSITIVE | Pattern.MULTILINE);

    /** Redact credentials in any HTTP text. Null/empty is returned as-is. Never throws. */
    public static String redactHttp(String text) {
        if (text == null || text.isEmpty()) return text;
        try {
            String out = text;

            Matcher m = AUTHORIZATION.matcher(out);
            StringBuffer sb = new StringBuffer();
            while (m.find()) {
                String scheme = m.group(2);
                m.appendReplacement(sb, Matcher.quoteReplacement(
                        m.group(1) + (scheme != null ? scheme + " " : "") + MASK));
            }
            m.appendTail(sb);
            out = sb.toString();

            m = COOKIE.matcher(out);
            sb = new StringBuffer();
            while (m.find()) {
                m.appendReplacement(sb, Matcher.quoteReplacement(m.group(1) + maskCookiePairs(m.group(2))));
            }
            m.appendTail(sb);
            out = sb.toString();

            out = SET_COOKIE.matcher(out).replaceAll("$1" + Matcher.quoteReplacement(MASK));
            out = SECRET_HEADER.matcher(out).replaceAll("$1" + Matcher.quoteReplacement(MASK));
            out = JSON_SECRET.matcher(out).replaceAll("$1\"" + Matcher.quoteReplacement(MASK) + "\"");
            out = FORM_SECRET.matcher(out).replaceAll("$1" + Matcher.quoteReplacement(MASK));
            out = JWT.matcher(out).replaceAll(Matcher.quoteReplacement("<redacted:jwt>"));
            return out;
        } catch (Exception e) {
            // Fail closed: if redaction itself breaks, send nothing rather than the raw secrets.
            return "<redaction failed — content withheld>";
        }
    }

    /** "a=1; b=2" → "a=&lt;redacted&gt;; b=&lt;redacted&gt;" (cookie names kept, values dropped). */
    private static String maskCookiePairs(String cookieValue) {
        StringBuilder sb = new StringBuilder();
        for (String pair : cookieValue.split(";")) {
            String p = pair.trim();
            if (p.isEmpty()) continue;
            if (sb.length() > 0) sb.append("; ");
            int eq = p.indexOf('=');
            sb.append(eq > 0 ? p.substring(0, eq) + "=" + MASK : MASK);
        }
        return sb.toString();
    }
}
