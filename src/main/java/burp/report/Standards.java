package burp.report;

import burp.Finding;

import java.util.Locale;

/**
 * Deterministic mapping from a finding's type to the security-industry standard identifiers a triage
 * pipeline expects: a CVSS 3.1 base vector, an OWASP API Security Top-10 (2023) category, and an OWASP
 * WSTG test id. Pure classification — no network, no AI, no state.
 *
 * <p>The CVSS vectors are representative base vectors for the vulnerability class (the numeric base
 * score lives on {@link Finding#getCvssScore()} / {@link Finding#getEffectiveCvss()}); the vector
 * documents the reasoning behind it. WSTG ids are only emitted for classes with a confident mapping —
 * an unknown class yields "" rather than a guessed id.
 *
 * @author Zahid Eroglu
 */
public final class Standards {

    private Standards() {}

    /**
     * The text a finding is classified on: its TYPE only. The description is localized (TR/EN), so
     * classifying on it made the result depend on the UI language — and ordinary words in it selected the
     * wrong class ("resou<b>rce</b>", "enfo<b>rce</b>d" matched the RCE rule).
     */
    private static String t(Finding f) {
        return (f.getType() == null ? "" : f.getType()).toLowerCase(Locale.ROOT);
    }

    /** {@code needle} as a whole word. */
    private static boolean word(String hay, String needle) {
        return java.util.regex.Pattern.compile(
                "(?<![a-z0-9])" + java.util.regex.Pattern.quote(needle) + "(?![a-z0-9])").matcher(hay).find();
    }

    private static boolean objectAccess(String t) {
        return t.contains("idor") || t.contains("insecure direct") || word(t, "bola")
                || t.contains("object level") || t.contains("object access") || t.contains("horizontal access");
    }

    private static boolean functionAccess(String t) {
        return t.contains("function level") || word(t, "bfla") || t.contains("privilege escalation")
                || t.contains("broken access control") || t.contains("vertical access")
                || t.contains("forced browsing");
    }

    /** CVSS 3.1 base vector string for the finding's class. */
    public static String cvssVector(Finding f) {
        String t = t(f);
        if (has(t, "ai application framework"))
            return "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
        if (word(t, "rce") || has(t, "remote code", "command injection", "deserialization"))
            return "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
        if (has(t, "authentication bypass", "auth bypass", "broken authentication"))
            return "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N";
        if (has(t, "write-idor", "write idor"))
            return "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N";
        if (objectAccess(t))
            return "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N";
        if (functionAccess(t) || has(t, "mass assignment", "object property", "excessive data"))
            return "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N";
        if (has(t, "ssrf", "server-side request"))
            return "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N";
        if (has(t, "jwt", "weak token"))
            return "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N";
        if (t.contains("token") && t.contains("url") || has(t, "session in url", "credential in url"))
            return "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N";
        if (has(t, "cors"))
            return "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:N/A:N";
        if (has(t, "csrf"))
            return "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:H/A:N";
        if (has(t, "business logic", "sensitive business"))
            return "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:H/A:N";
        if (has(t, "information disclosure", "info disclosure", "version disclosure", "enumeration"))
            return "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N";
        if (has(t, "header", "clickjack", "transport security", "misconfiguration") || word(t, "csp") || word(t, "hsts"))
            return "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N";
        // fallback from severity
        switch (sev(f)) {
            case 4: case 3: return "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N";
            case 2:         return "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N";
            default:        return "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N";
        }
    }

    /** OWASP API Security Top-10 (2023) category, or "" when the class is not API-access-shaped. */
    public static String owaspApi(Finding f) {
        String t = t(f);
        if (objectAccess(t))
            return "API1:2023 - Broken Object Level Authorization";
        if (has(t, "authentication bypass", "auth bypass", "broken authentication", "jwt", "weak token",
                "brute", "guessable password", "captcha"))
            return "API2:2023 - Broken Authentication";
        if (has(t, "mass assignment", "object property", "excessive data"))
            return "API3:2023 - Broken Object Property Level Authorization";
        if (functionAccess(t))
            return "API5:2023 - Broken Function Level Authorization";
        if (has(t, "business logic", "sensitive business", "rate limit"))
            return "API6:2023 - Unrestricted Access to Sensitive Business Flows";
        if (has(t, "ssrf", "server-side request"))
            return "API7:2023 - Server Side Request Forgery";
        if (has(t, "ai application framework", "version disclosure", "technology", "component disclosure"))
            return "API9:2023 - Improper Inventory Management";
        if (has(t, "cors", "header", "clickjack", "transport security", "misconfiguration")
                || word(t, "csp") || word(t, "hsts") || (t.contains("token") && t.contains("url")))
            return "API8:2023 - Security Misconfiguration";
        return "";
    }

    /** OWASP WSTG test id for classes with a confident mapping, else "". */
    public static String wstg(Finding f) {
        String t = t(f);
        if (objectAccess(t)) return "WSTG-ATHZ-04";
        if (has(t, "privilege escalation", "vertical access")) return "WSTG-ATHZ-03";
        if (functionAccess(t)) return "WSTG-ATHZ-02";
        if (has(t, "authentication bypass", "auth bypass", "broken authentication")) return "WSTG-ATHN-04";
        if (has(t, "brute", "guessable password")) return "WSTG-ATHN-03";
        if (has(t, "jwt", "weak token")) return "WSTG-SESS-10";
        if (has(t, "csrf")) return "WSTG-SESS-05";
        if (has(t, "cors")) return "WSTG-CLNT-07";
        if (has(t, "clickjack", "x-frame")) return "WSTG-CLNT-09";
        if (has(t, "business logic", "sensitive business")) return "WSTG-BUSL-01";
        if (t.contains("token") && t.contains("url") || has(t, "session in url", "credential in url")) return "WSTG-SESS-04";
        if (has(t, "information disclosure", "info disclosure", "version disclosure", "technology")) return "WSTG-INFO-08";
        return "";
    }

    private static boolean has(String hay, String... needles) {
        for (String n : needles) if (hay.contains(n)) return true;
        return false;
    }

    private static int sev(Finding f) {
        String s = f.getEffectiveSeverity();
        if (s == null) return 0;
        switch (s.trim().toLowerCase(Locale.ROOT)) {
            case "critical": return 4;
            case "high":     return 3;
            case "medium":   return 2;
            case "low":      return 1;
            default:         return 0;
        }
    }
}
