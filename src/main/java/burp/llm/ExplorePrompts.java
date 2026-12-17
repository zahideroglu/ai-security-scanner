package burp.llm;

import burp.ai.Redactor;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Prompts for the on-demand AI entry points (Burp AI style): explain a selection, explore a request,
 * explore a scanner issue. Pure string building, no Burp types, so it is unit-tested.
 *
 * <p>Everything here is read-only advice: the model is told it cannot send traffic and must propose
 * requests for the user to try in Repeater. Surrounding HTTP context goes through
 * {@link Redactor#redactHttp(String)} (credentials out); the text the user explicitly selected is kept,
 * and a selected JWT is additionally decoded locally so the model can read its claims.
 */
public final class ExplorePrompts {

    /** Upper bound for one request or response put into a prompt. */
    public static final int MAX_MESSAGE_CHARS = 6000;
    /** Upper bound for the user's selection. */
    public static final int MAX_SELECTION_CHARS = 4000;

    private static final Pattern JWT = Pattern.compile(
            "\\b(eyJ[A-Za-z0-9_-]{5,})\\.(eyJ[A-Za-z0-9_-]{5,})\\.([A-Za-z0-9_-]*)");

    private ExplorePrompts() {}

    /** A ready-to-send pair: the system prompt and the first user turn. */
    public static final class Prompt {
        public final String system;
        public final String user;
        Prompt(String system, String user) { this.system = system; this.user = user; }
    }

    private static String langLine(boolean turkish) {
        return turkish ? "Answer in Turkish." : "Answer in English.";
    }

    private static final String READ_ONLY =
            "You cannot send any traffic yourself. When a test would help, write the exact modified request "
            + "for the user to try in Burp Repeater, and say what response would confirm or rule out the issue. "
            + "Only suggest testing systems the user is authorised to test.";

    /** Burp AI "Explain this" for a piece of selected text inside a request or a response. */
    public static Prompt explainSelection(String selection, boolean inRequest, String surroundingMessage,
                                          boolean turkish) {
        String system = "You are a web security assistant inside Burp Suite. The user selected part of an HTTP "
                + (inRequest ? "request" : "response")
                + " and wants to know what it is. Explain what the selected text is, what it does in this "
                + "message, and whether it matters for security (secrets, identifiers, injection points, "
                + "weak crypto, debug data). Keep it short and concrete. " + READ_ONLY + " " + langLine(turkish);

        StringBuilder u = new StringBuilder();
        u.append("## Selected text\n```\n").append(truncate(nz(selection), MAX_SELECTION_CHARS)).append("\n```\n");
        String jwt = decodeJwt(selection);
        if (!jwt.isEmpty()) {
            u.append("\n## Selected JWT, decoded locally (signature not shown)\n```\n").append(jwt).append("\n```\n");
        }
        if (!nz(surroundingMessage).trim().isEmpty()) {
            u.append("\n## The ").append(inRequest ? "request" : "response")
                    .append(" it came from (credentials redacted)\n```\n")
                    .append(truncate(Redactor.redactHttp(surroundingMessage), MAX_MESSAGE_CHARS))
                    .append("\n```\n");
        }
        return new Prompt(system, u.toString());
    }

    /** Burp AI "Explore" for one request (and its response, if any). */
    public static Prompt exploreRequest(String request, String response, boolean turkish) {
        String system = "You are a senior web penetration tester inside Burp Suite. For the request below: "
                + "(1) say in two sentences what the endpoint does, (2) list its attack surface (parameters, "
                + "identifiers, auth, content type), (3) give up to five ranked test ideas, most promising first, "
                + "each with the exact modified request and what to look for in the response, "
                + "(4) note anything in the response that already looks wrong. Prefer access control, business "
                + "logic and injection ideas that fit this endpoint over generic checklists. "
                + READ_ONLY + " " + langLine(turkish);
        StringBuilder u = new StringBuilder();
        u.append("## Request (credentials redacted)\n```\n")
                .append(truncate(Redactor.redactHttp(nz(request)), MAX_MESSAGE_CHARS)).append("\n```\n");
        if (!nz(response).trim().isEmpty()) {
            u.append("\n## Response (credentials redacted)\n```\n")
                    .append(truncate(Redactor.redactHttp(response), MAX_MESSAGE_CHARS)).append("\n```\n");
        }
        return new Prompt(system, u.toString());
    }

    /** Burp AI "Explore issue" for a scanner finding. */
    public static Prompt exploreIssue(String name, String severity, String confidence, String url,
                                      String detail, String request, String response, boolean turkish) {
        String system = "You are a senior web penetration tester inside Burp Suite reviewing a scanner issue. "
                + "Give: (1) your verdict on whether it is likely a true positive and why, based only on the "
                + "evidence shown, (2) the exact steps to confirm it manually, (3) realistic impact for this "
                + "application, (4) the fix. If the evidence is not enough, say what is missing. "
                + READ_ONLY + " " + langLine(turkish);
        StringBuilder u = new StringBuilder();
        u.append("## Issue\n")
                .append("Name: ").append(nz(name)).append('\n')
                .append("Severity: ").append(nz(severity)).append('\n')
                .append("Confidence: ").append(nz(confidence)).append('\n')
                .append("URL: ").append(nz(url)).append('\n');
        String d = stripHtml(nz(detail)).trim();
        if (!d.isEmpty()) u.append("\n## Scanner detail\n").append(truncate(d, MAX_MESSAGE_CHARS)).append('\n');
        if (!nz(request).trim().isEmpty()) {
            u.append("\n## Evidence request (credentials redacted)\n```\n")
                    .append(truncate(Redactor.redactHttp(request), MAX_MESSAGE_CHARS)).append("\n```\n");
        }
        if (!nz(response).trim().isEmpty()) {
            u.append("\n## Evidence response (credentials redacted)\n```\n")
                    .append(truncate(Redactor.redactHttp(response), MAX_MESSAGE_CHARS)).append("\n```\n");
        }
        return new Prompt(system, u.toString());
    }

    /**
     * Decode the first JWT in {@code text} into its header and payload JSON. Empty when there is none or
     * it does not decode. The signature is never included.
     */
    public static String decodeJwt(String text) {
        if (text == null) return "";
        Matcher m = JWT.matcher(text);
        if (!m.find()) return "";
        try {
            String header = b64url(m.group(1));
            String payload = b64url(m.group(2));
            new org.json.JSONObject(header);   // both parts must be real JSON objects
            new org.json.JSONObject(payload);
            return "header:  " + header + "\npayload: " + payload;
        } catch (IllegalArgumentException | org.json.JSONException e) {
            return "";
        }
    }

    private static String b64url(String s) {
        return new String(Base64.getUrlDecoder().decode(s), StandardCharsets.UTF_8);
    }

    /** Cut to {@code max} characters and say how much was dropped. */
    public static String truncate(String s, int max) {
        if (s == null) return "";
        if (s.length() <= max) return s;
        return s.substring(0, max) + "\n… [" + (s.length() - max) + " more characters not shown]";
    }

    static String stripHtml(String s) {
        return s.replaceAll("(?i)<br\\s*/?>|</p>|</li>", "\n").replaceAll("<[^>]+>", "")
                .replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&amp;", "&");
    }

    private static String nz(String s) { return s == null ? "" : s; }
}
