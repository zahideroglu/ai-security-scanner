package burp.ai;

import burp.*;
import burp.authz.OwnershipOracle;
import org.json.*;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * AI-Powered False Positive Filter
 * Uses AI to verify vulnerability findings and reduce false positives
 *
 * This is a MAJOR DIFFERENTIATING feature!
 * Burp Scanner has HIGH false positive rate and requires manual triage.
 * We use AI to automatically validate findings with high accuracy.
 *
 * @author Zahid Eroglu
 */
public class AIFalsePositiveFilter {

    private AiApiClient aiClient;
    private IExtensionHelpers helpers;
    private PrintWriter stdout;
    private PrintWriter stderr;

    public static class ValidationResult {
        public boolean isValidVulnerability;
        public double confidence;          // 0.0 - 1.0
        public String exploitability;      // "High", "Medium", "Low", "None"
        public String reasoning;
        public List<String> recommendations;
        public boolean needsManualReview;
        public boolean verificationUnavailable; // AI down / unparseable -> verification could not run (fail-closed)

        public ValidationResult() {
            this.recommendations = new ArrayList<>();
        }
    }

    public AIFalsePositiveFilter(AiApiClient aiClient,
                                IExtensionHelpers helpers,
                                PrintWriter stdout,
                                PrintWriter stderr) {
        this.aiClient = aiClient;
        this.helpers = helpers;
        this.stdout = stdout;
        this.stderr = stderr;
    }

    /**
     * Verify a finding using AI
     */
    public ValidationResult verifyFinding(Finding finding,
                                         IHttpRequestResponse baseRequest,
                                         IHttpRequestResponse testRequest,
                                         ContextInfo context) {
        return verifyFinding(finding, baseRequest, testRequest, context, null);
    }

    public ValidationResult verifyFinding(Finding finding,
                                         IHttpRequestResponse baseRequest,
                                         IHttpRequestResponse testRequest,
                                         ContextInfo context,
                                         String localKbContext) {
        try {
            stdout.println("[*] AI verification for: " + finding.getType());

            // Build verification prompt
            String prompt = buildVerificationPrompt(finding, baseRequest,
                                                   testRequest, context, localKbContext);

            // Send to AI
            List<AiApiClient.Message> messages = new ArrayList<>();
            messages.add(new AiApiClient.Message("system", getSystemPrompt()));
            messages.add(new AiApiClient.Message("user", prompt));

            JSONObject aiResponse = ask(messages);

            // Parse AI response
            ValidationResult result = parseAIResponse(aiResponse);

            if (result.verificationUnavailable) {
                stdout.println("[!] AI verdict unusable — finding left for manual review: " + result.reasoning);
            } else if (result.isValidVulnerability) {
                stdout.println("[+] AI confirmed vulnerability (confidence: " +
                             String.format("%.2f", result.confidence * 100) + "%)");
            } else {
                stdout.println("[-] AI marked as false positive");
            }

            return result;

        } catch (Exception e) {
            stderr.println("[!] AI verification error: " + e.getMessage());
            e.printStackTrace(stderr);

            // Fail-CLOSED: verification could not run. Keep the finding but mark it unverified so the
            // caller downgrades a high-severity claim instead of letting it stand.
            ValidationResult result = new ValidationResult();
            result.isValidVulnerability = true;  // don't hard-delete (low findings still survive)
            result.confidence = 0.0;
            result.needsManualReview = true;
            result.verificationUnavailable = true;
            result.reasoning = "AI verification failed: " + e.getMessage();
            return result;
        }
    }

    private static final String[] GENERIC_LENSES = {
        "Be a STRICT skeptic: default to FALSE POSITIVE unless the evidence DIRECTLY proves exploitation.",
        "Require DIRECT evidence: a reflected payload must be unencoded/executed; an 'error' must be a real "
            + "stack/DB error, not a generic or expected message.",
        "Consider benign explanations: could this be intended behavior, a WAF block, caching, or network "
            + "latency rather than a real vulnerability?"
    };

    /**
     * Adversarial multi-lens verification for high-severity (non-access-control) findings: runs the
     * single-finding verifier once per diverse lens and confirms only on a STRICT majority. Reduces
     * false positives without relying on raw model intelligence.
     */
    public ValidationResult verifyConsensus(Finding finding, IHttpRequestResponse baseRequest,
                                            ContextInfo context, String localKbContext) {
        int votes = GENERIC_LENSES.length, yes = 0, unavail = 0;
        double confSum = 0; boolean manual = false; String exploit = "Medium";
        StringBuilder reasons = new StringBuilder();
        for (int i = 0; i < votes; i++) {
            ValidationResult r = verifyFindingLensed(finding, baseRequest, context, localKbContext, GENERIC_LENSES[i]);
            if (r.verificationUnavailable) unavail++;
            if (r.isValidVulnerability) yes++;
            confSum += r.confidence;
            if (r.needsManualReview) manual = true;
            if (r.exploitability != null && !r.exploitability.isEmpty()) exploit = r.exploitability;
            if (r.reasoning != null && !r.reasoning.isEmpty())
                reasons.append("v").append(i + 1).append(": ").append(trunc(r.reasoning, 160)).append("  ");
        }
        ValidationResult agg = new ValidationResult();
        // Exclude fail-open votes (AI down/unparseable force isValidVulnerability=true) from the majority,
        // and fail CLOSED when most lenses couldn't verify — a 503 storm must not manufacture a CONFIRMED.
        agg.isValidVulnerability = ((yes - unavail) * 2 > votes); // strict majority of ACTUALLY-verified yes
        agg.confidence = confSum / votes;
        agg.exploitability = exploit;
        agg.needsManualReview = manual || (yes != 0 && yes != votes);
        agg.verificationUnavailable = (unavail * 2 > votes); // most lenses unavailable -> unverified
        agg.reasoning = "Adversarial oylama " + yes + "/" + votes
                + (agg.isValidVulnerability ? " (DOĞRULANDI)" : " (reddedildi)") + ". " + reasons.toString().trim();
        stdout.println("[*] consensus " + finding.getType() + ": " + yes + "/" + votes);
        return agg;
    }

    private ValidationResult verifyFindingLensed(Finding finding, IHttpRequestResponse baseRequest,
                                                 ContextInfo context, String localKbContext, String lens) {
        try {
            // No separate test exchange is available here: what the test received is the finding's own evidence
            // response (and its control), which buildVerificationPrompt shows from the finding — the same prompt
            // the single-judge path builds. Passing the baseline again as the "test" showed the baseline twice,
            // labelled the second copy as the test response and reported a zero status/length difference.
            String prompt = buildVerificationPrompt(finding, baseRequest, null, context, localKbContext);
            List<AiApiClient.Message> messages = new ArrayList<>();
            messages.add(new AiApiClient.Message("system", getSystemPrompt() + "\n\nVERIFIER LENS: " + lens));
            messages.add(new AiApiClient.Message("user", prompt));
            return parseAIResponse(ask(messages));
        } catch (Exception e) {
            ValidationResult r = new ValidationResult();
            r.isValidVulnerability = true; r.confidence = 0.0; r.needsManualReview = true;
            r.verificationUnavailable = true; r.reasoning = "lens verify failed: " + e.getMessage();
            return r;
        }
    }

    /**
     * AI-driven BOLA/IDOR detection: compares the legitimate (baseline) response with the
     * response returned after changing the object id / swapping identity, and decides if a
     * DIFFERENT owner's object was exposed. {@code isValidVulnerability=true} => BOLA/IDOR confirmed.
     */
    public ValidationResult judgeAccessControl(String findingType, String manipulation,
                                               String baselineBody, String manipulatedBody,
                                               ContextInfo context) {
        return judgeAccessControl(findingType, manipulation, baselineBody, manipulatedBody, null, context);
    }

    /** 3-reference variant: also pass the negative-control body (response to a definitely-invalid id / unauth). */
    public ValidationResult judgeAccessControl(String findingType, String manipulation,
                                               String baselineBody, String manipulatedBody,
                                               String negativeControlBody, ContextInfo context) {
        return judgeAccessControlLensed(findingType, manipulation, null, baselineBody, manipulatedBody,
                negativeControlBody, context);
    }

    /** The lens is kept apart from {@code manipulation} so capping the (target-derived) manipulation text never cuts it. */
    private ValidationResult judgeAccessControlLensed(String findingType, String manipulation, String lens,
                                                      String baselineBody, String manipulatedBody,
                                                      String negativeControlBody, ContextInfo context) {
        try {
            stdout.println("[*] AI access-control (BOLA/IDOR) judgment: " + findingType);
            List<AiApiClient.Message> messages = new ArrayList<>();
            messages.add(new AiApiClient.Message("system", getAccessSystemPrompt()));
            messages.add(new AiApiClient.Message("user",
                    buildAccessControlPrompt(findingType, manipulation, lens, baselineBody, manipulatedBody,
                            negativeControlBody, context)));
            JSONObject aiResponse = ask(messages);
            return parseAIResponse(aiResponse);
        } catch (Exception e) {
            stderr.println("[!] AI access judgment error: " + e.getMessage());
            ValidationResult result = new ValidationResult();
            result.isValidVulnerability = true; // don't hard-delete
            result.confidence = 0.0;
            result.needsManualReview = true;
            result.verificationUnavailable = true; // fail-closed: caller downgrades unverified high-sev
            result.reasoning = "AI access judgment failed: " + e.getMessage();
            return result;
        }
    }

    private static final String[] AC_LENSES = {
        "Be a STRICT skeptic: default to NOT a vulnerability unless the tampered response unmistakably contains "
            + "another principal's object data.",
        "Focus on identity fields: are there foreign owner identifiers (names, emails, user ids, ownership fields) "
            + "in the tampered response that are ABSENT from both the baseline and the negative control?",
        "Focus on the negative control: if the tampered response is not clearly different from the negative-control "
            + "response, the endpoint ignores the identifier and it is NOT a vulnerability."
    };

    /**
     * Adversarial multi-vote BOLA/IDOR judgment: runs {@link #judgeAccessControl} once per
     * diverse verifier lens (skeptic / identity-fields / negative-control) and confirms only
     * on a STRICT majority. Split votes are flagged for manual review. Reduces false positives.
     */
    /**
     * What was changed to produce the "manipulated" body. It decides what body EQUALITY means, so the two
     * cases must never share one rule:
     * <ul>
     *   <li>{@link #ID_SWAP} — same identity, a different object id. Baseline = the caller's own object.
     *       "Manipulated equals baseline" then means the id was ignored / the caller got its own data.</li>
     *   <li>{@link #SESSION_SWAP} — the same request (same id), a different identity. Baseline = what the
     *       first identity received. "Manipulated equals baseline" then means the second identity received
     *       the very same object — the signature of a horizontal-access problem, not evidence against it.</li>
     * </ul>
     */
    public enum AccessMode { ID_SWAP, SESSION_SWAP }

    public ValidationResult judgeAccessControlConsensus(String findingType, String manipulation,
                                                        String baselineBody, String manipulatedBody,
                                                        String negativeControlBody, ContextInfo context) {
        // ---- Deterministic pre-filter GATE (cost + FP): resolve the easy cases WITHOUT spending 3 AI
        // lens calls. AutorizePro spends its LLM only when a cheap comparison is inconclusive; we do the
        // same but with our stronger ownership oracle. This fires on the FIRST encounter (the HTTP-layer
        // response cache only helps on exact repeats), so it is the real token-saving lever.
        ValidationResult gated = accessControlGate(AccessMode.ID_SWAP, baselineBody, manipulatedBody, negativeControlBody);
        if (gated != null) {
            stdout.println("[*] BOLA/IDOR gate: resolved deterministically → AI skipped");
            return gated;
        }
        int votes = AC_LENSES.length;
        int yes = 0;
        int unavail = 0;
        double confSum = 0;
        boolean manual = false;
        String exploit = "Medium";
        StringBuilder reasons = new StringBuilder();
        for (int i = 0; i < votes; i++) {
            ValidationResult r = judgeAccessControlLensed(findingType, manipulation, AC_LENSES[i], baselineBody,
                    manipulatedBody, negativeControlBody, context);
            if (r.verificationUnavailable) unavail++;
            if (r.isValidVulnerability) yes++;
            confSum += r.confidence;
            if (r.needsManualReview) manual = true;
            if (r.exploitability != null && !r.exploitability.isEmpty()) exploit = r.exploitability;
            if (r.reasoning != null && !r.reasoning.isEmpty()) {
                reasons.append("v").append(i + 1).append(": ").append(trunc(r.reasoning, 200)).append("  ");
            }
        }
        ValidationResult agg = new ValidationResult();
        // Fail-open votes (AI down/unparseable) force isValidVulnerability=true; exclude them so a 503
        // storm cannot manufacture a CONFIRMED BOLA. Mark the whole verdict unavailable when most lenses
        // could not verify, so the caller fails CLOSED (downgrades) instead of reporting.
        agg.isValidVulnerability = ((yes - unavail) * 2 > votes); // strict majority of ACTUALLY-verified yes
        agg.verificationUnavailable = (unavail * 2 > votes);
        agg.confidence = confSum / votes;
        agg.exploitability = exploit;
        agg.needsManualReview = manual || (yes != 0 && yes != votes); // a split vote warrants a human look
        agg.reasoning = "Adversarial oylama " + yes + "/" + votes
                + (agg.isValidVulnerability ? " (DOĞRULANDI)" : " (reddedildi)") + ". " + reasons.toString().trim();
        // "false-positive" was printed even when no lens could be asked at all — which reads as a refutation.
        stdout.println("[*] BOLA/IDOR consensus: " + yes + "/" + votes + " -> "
                + (agg.verificationUnavailable ? "unavailable (" + unavail + " of " + votes + " lenses got no answer)"
                   : agg.isValidVulnerability ? "real" : "false-positive"));
        return agg;
    }

    /**
     * Cheap deterministic gate run BEFORE the 3-lens AI vote (AutorizePro's "only spend the LLM on
     * genuinely ambiguous cases", but using our stronger ownership oracle). Static and pure — unit-tested.
     *
     * <p><b>ID_SWAP</b> (same identity, different id):
     *   • manipulated empty / trivially small → cannot judge → unavailable (fail-closed);
     *   • manipulated ≈ negative control (the id is ignored) → not a vulnerability;
     *   • manipulated ≈ baseline AND it carries NO foreign owner tokens → the caller's own data → not a hit.
     *     Equivalence here is fuzzy (token overlap ≥ 0.85) to absorb timestamps and nonces, so two owners'
     *     same-shaped records can also pass it. When the manipulated body carries owner-identity tokens
     *     (e-mail, IBAN, account / customer fields) absent from the baseline and the control, it is a
     *     DIFFERENT owner's record that merely looks alike — that case is never refuted here; it goes to
     *     the AI vote. (It used to be refuted with 0.9 confidence, flagging real cross-owner hits as FPs.)
     *   • otherwise → null: genuinely ambiguous, must go to the AI vote.
     *
     * <p><b>SESSION_SWAP</b> (same request, different identity; control = what an anonymous caller sees).
     * Fully deterministic — never returns null:
     *   • manipulated ≈ control → anonymous gets it too → public → not a vulnerability;
     *   • manipulated ≉ baseline → the second identity received different content (its own scoped data or
     *     an error) → correctly scoped → not a vulnerability;
     *   • manipulated ≈ baseline and it carries owner-identity tokens → two identities received the same
     *     personal object. That is a violation unless the object is legitimately shared, which cannot be
     *     known without ownership ground truth → valid, flagged for manual review, moderate confidence;
     *   • manipulated ≈ baseline with no owner-identity tokens → shared / reference data → not a vulnerability.
     */
    static ValidationResult accessControlGate(AccessMode mode, String baselineBody, String manipulatedBody,
                                              String negativeControlBody) {
        String m = manipulatedBody == null ? "" : manipulatedBody;
        if (m.replaceAll("\\s+", "").length() < 5) {
            ValidationResult r = new ValidationResult();
            r.isValidVulnerability = true; r.confidence = 0.0; r.needsManualReview = true;
            r.verificationUnavailable = true; // fail-closed: an empty body is not judgeable
            r.reasoning = "Deterministik kapı: manipüle yanıt boş/çok küçük — yargılanamaz (fail-closed).";
            return r;
        }
        boolean eqBaseline = baselineBody != null && !baselineBody.isEmpty()
                && OwnershipOracle.bodiesEquivalent(manipulatedBody, baselineBody);
        boolean eqControl = negativeControlBody != null && !negativeControlBody.isEmpty()
                && OwnershipOracle.bodiesEquivalent(manipulatedBody, negativeControlBody);

        if (mode == AccessMode.SESSION_SWAP) {
            if (eqControl) {
                return gateVerdict(false, 0.9, false,
                        "Deterministik kapı: yanıt, kimliksiz (anonim) çağıranın gördüğüyle eşdeğer → genel kaynak.");
            }
            if (!eqBaseline) {
                return gateVerdict(false, 0.8, false,
                        "Deterministik kapı: ikinci kimlik farklı bir içerik aldı (kendi kapsamlı verisi ya da hata) "
                                + "→ erişim kimliğe göre doğru ayrılıyor.");
            }
            boolean personal = !OwnershipOracle.foreignOwnerTokens(manipulatedBody, negativeControlBody).isEmpty();
            if (!personal) {
                return gateVerdict(false, 0.7, false,
                        "Deterministik kapı: iki kimlik aynı içeriği aldı ama içerikte kişiye özel veri yok "
                                + "→ paylaşılan/referans veri.");
            }
            return gateVerdict(true, 0.6, true,
                    "Deterministik kapı: iki FARKLI kimlik, kişiye özel veri içeren AYNI nesneyi aldı. Nesne bu "
                            + "kimlikler arasında meşru olarak paylaşılmıyorsa yatay erişim (BOLA) ihlalidir — "
                            + "sahiplik bilgisi olmadan kesinleştirilemez, manuel doğrulayın.");
        }

        // ---- ID_SWAP ----
        if (eqControl) {
            return gateVerdict(false, 0.9, false,
                    "Deterministik kapı: manipüle yanıt negatif-kontrol (id yok sayılıyor) ile eşdeğer "
                            + "→ çapraz-sahip erişimi yok, AI'ya sorulmadı.");
        }
        if (eqBaseline) {
            boolean foreign = !OwnershipOracle.foreignOwnerTokens(
                    manipulatedBody, baselineBody, negativeControlBody).isEmpty();
            if (!foreign) {
                return gateVerdict(false, 0.9, false,
                        "Deterministik kapı: manipüle yanıt taban (çağıranın kendi verisi) ile eşdeğer ve başka "
                                + "bir sahibe ait kimlik verisi taşımıyor → çapraz-sahip erişimi yok, AI'ya sorulmadı.");
            }
            // Same shape as the caller's own record but another owner's identity data → NOT refutable here.
        }
        return null; // ambiguous → escalate to the AI vote
    }

    private static ValidationResult gateVerdict(boolean valid, double confidence, boolean manualReview, String why) {
        ValidationResult r = new ValidationResult();
        r.isValidVulnerability = valid;
        r.confidence = confidence;
        r.exploitability = valid ? "Medium" : "None";
        r.needsManualReview = manualReview;
        r.verificationUnavailable = false;
        r.reasoning = why;
        return r;
    }

    /** Deterministic judgment for a SESSION_SWAP comparison (authorization matrix): needs no AI. */
    public static ValidationResult judgeSessionSwap(String firstIdentityBody, String secondIdentityBody,
                                                    String anonymousBody) {
        return accessControlGate(AccessMode.SESSION_SWAP, firstIdentityBody, secondIdentityBody, anonymousBody);
    }

    private String getAccessSystemPrompt() {
        return "You are an expert adjudicator for broken access control (BOLA/IDOR). You compare HTTP response "
             + "bodies from the SAME request sent under different identities/ids:\n"
             + "• RESPONSE A = the legitimate owner's response (baseline).\n"
             + "• RESPONSE B = the response after tampering with an object identifier or swapping the "
             + "session/identity (the attacker's view).\n"
             + "• NEGATIVE CONTROL (when provided) = the response to a definitely-invalid id / unauthenticated call.\n"
             + "IGNORE DYNAMIC FIELDS when comparing — timestamps, dates, traceID/requestID/correlationId, "
             + "nonces, CSRF tokens, session ids, pagination cursors, ETags, signed-URL signatures. Compare only "
             + "the stable, ownership-bearing structure and content.\n"
             + "OWNERSHIP RULE: if RESPONSE B shows the CALLER'S OWN identity (the same owner fields as RESPONSE "
             + "A, or the caller's own account/name/email/id), the control is ENFORCED → this is NOT a "
             + "vulnerability. It is a real BOLA/IDOR ONLY if RESPONSE B contains ANOTHER owner's object data "
             + "(names, emails, account/customer/person ids, IBANs, ownership fields) that is ALSO absent from "
             + "BOTH RESPONSE A and the negative control.\n"
             + "CRITICAL: if RESPONSE B is essentially identical to the NEGATIVE CONTROL, the endpoint IGNORES "
             + "the identifier → NOT a vulnerability. Id reflection alone (our injected id echoed back) is NEVER "
             + "proof. An empty / error / access-denied / login body is NOT a leak.\n"
             + "Always respond in STRICT, MINIFIED JSON only — no markdown, no code fences, no prose.";
    }

    private String buildAccessControlPrompt(String findingType, String manipulation, String lens,
                                            String baselineBody, String manipulatedBody,
                                            String negativeControlBody, ContextInfo context) {
        StringBuilder p = new StringBuilder();
        p.append("Analyze a potential ").append(findingType)
         .append(" (broken object/function level access control).\n\n");
        if (context != null) {
            p.append("Technology: ").append(context.getTechnology())
             .append(" | Framework: ").append(context.getFramework()).append("\n");
        }
        // The manipulation text is the finding's evidence (target-derived, may hold raw headers): own line so
        // line-anchored header masking applies, capped like evidence.
        p.append("Manipulation performed:\n")
         .append(manipulation == null ? "(n/a)" : excerpt(manipulation, EVIDENCE_CHARS)).append("\n");
        if (lens != null) p.append("\nVERIFIER LENS: ").append(lens).append("\n");
        p.append("\n");
        p.append("ORACLE (expected-safe): the SAME request under a DIFFERENT id/identity MUST be denied "
                + "(401/403/404) or return ONLY the caller's own data. A 200 that returns ANOTHER owner's "
                + "object is the finding.\n\n");
        p.append("=== RESPONSE A (legitimate owner / baseline) ===\n").append(excerpt(baselineBody, 1800)).append("\n\n");
        p.append("=== RESPONSE B (after tampering: other id / other identity) ===\n")
         .append(excerpt(manipulatedBody, 1800)).append("\n\n");
        if (negativeControlBody != null && !negativeControlBody.isEmpty()) {
            p.append("=== NEGATIVE CONTROL (definitely-invalid id / unauth) ===\n")
             .append(excerpt(negativeControlBody, 1800)).append("\n\n");
            p.append("If RESPONSE B is essentially the same as this NEGATIVE CONTROL, the endpoint ignores the "
                    + "identifier → set isValidVulnerability=false.\n\n");
        }
        p.append("Decide (IGNORE dynamic fields: timestamps, traceID/requestID, nonces, CSRF, session ids, ETags):\n");
        p.append("- Does RESPONSE B expose a DIFFERENT principal's object/data than RESPONSE A?\n");
        p.append("- Or is it the caller's OWN data, the same object, static, empty, an error, or access-denied?\n");
        p.append("- List the specific foreign-owner tokens (names/emails/ids/ownership fields) present in "
                + "RESPONSE B but ABSENT from BOTH RESPONSE A and the negative control — these are the evidence.\n\n");
        p.append("Set isValidVulnerability=true ONLY if it is a real BOLA/IDOR (another owner's data exposed, "
                + "not explained by the negative control, and not the caller's own identity).\n");
        p.append("Respond in STRICT MINIFIED JSON only (no markdown, no prose):\n");
        p.append("{\"isValidVulnerability\":true/false,\"confidence\":0.0-1.0,"
                + "\"exploitability\":\"High\"/\"Medium\"/\"Low\"/\"None\","
                + "\"reasoning\":\"what differs / why (owner fields, ids, names)\","
                + "\"needsManualReview\":true/false,\"recommendations\":[\"...\"]}\n");
        return p.toString();
    }

    private String trunc(String s, int n) {
        if (s == null || s.isEmpty()) return "(empty)";
        return s.length() <= n ? s : s.substring(0, n) + TRUNC_MARK;
    }

    static final String TRUNC_MARK = "…[truncated]";
    /** Caps for text that used to enter the prompt unbounded. Existing excerpt caps (1800/1200/1200/500) unchanged. */
    static final int EVIDENCE_CHARS = 1200;
    static final int DESCRIPTION_CHARS = 600;
    static final int KB_CONTEXT_CHARS = 1500;

    /**
     * HTTP text from the target on its way into a prompt: credentials masked FIRST (so a secret split by the cut
     * is still recognised), then cut by characters with the marker. Owner-identity data (e-mail, IBAN, account /
     * customer numbers) is left alone — {@link Redactor} only masks credential headers, JWTs and secret-named
     * fields — because the judge needs it to tell one owner from another.
     */
    private String excerpt(String s, int n) {
        return trunc(Redactor.redactHttp(s), n);
    }

    /**
     * Response body of a raw HTTP message: decoded as UTF-8 (the charset the other bodies in these prompts are
     * decoded with — ScanManager.bodyOf, the agent's saved exchanges), redacted and cut by characters.
     * Only a bounded window of bytes is decoded.
     */
    private String bodyExcerpt(byte[] raw, int bodyOffset, int n) {
        if (raw == null || bodyOffset < 0 || bodyOffset >= raw.length) return "(empty)";
        int len = Math.min(raw.length - bodyOffset, n * 4 + 4);
        return excerpt(new String(raw, bodyOffset, len, StandardCharsets.UTF_8), n);
    }

    /**
     * The single exit to the model for every judge in this class. Masks credentials in every message for EVERY
     * provider (local, gateway, hosted) — AiApiClient only masks for hosted presets with the setting on.
     */
    private JSONObject ask(List<AiApiClient.Message> messages) throws Exception {
        List<AiApiClient.Message> out = new ArrayList<>(messages.size());
        for (AiApiClient.Message m : messages) {
            out.add(new AiApiClient.Message(m.getRole(), Redactor.redactHttp(m.getContent())));
        }
        return aiClient.chatCompletion(out, JUDGE_TEMPERATURE, JUDGE_MAX_TOKENS);
    }

    /**
     * A verdict must be repeatable: at the client's default temperature (0.3) a local model was seen to answer
     * the same evidence "false positive" in one run and "confirmed" in the next, each at 0.95 confidence. The
     * three consensus lenses differ by their prompt, not by sampling, so nothing here needs randomness.
     */
    static final double JUDGE_TEMPERATURE = 0.0;
    static final int JUDGE_MAX_TOKENS = 2000;

    /**
     * Concrete, per-type false-positive checklist injected into the verification prompt. These encode the
     * exact FP patterns that fooled the deterministic layer in real scans, so the AI rejects them too.
     */
    private String typeSpecificFpChecklist(String type) {
        String t = type == null ? "" : type.toLowerCase(java.util.Locale.ROOT);
        StringBuilder s = new StringBuilder("=== TYPE-SPECIFIC FALSE-POSITIVE CHECKS (apply strictly) ===\n");
        if (t.contains("ssrf")) {
            s.append("- SSRF is REAL only if the EVIDENCE RESPONSE contains ACTUAL fetched internal/cloud-metadata "
                   + "content (e.g. ami-id, instance-id, iam/security-credentials, accessKeyId). If the body is a "
                   + "login page, an HTML page, a redirect, or merely REFLECTS the payload URL (the words 'meta-data'/'169.254' "
                   + "appear only because our payload was echoed), it is a FALSE POSITIVE.\n");
        } else if (t.contains("idor") || t.contains("bola") || t.contains("object")) {
            s.append("- IDOR/BOLA is REAL only if the evidence response exposes ANOTHER user's/tenant's private object "
                   + "(foreign names/emails/ids/ownership fields absent from baseline & control). Different sizes for a "
                   + "PUBLIC asset (chart/graphic/image/market data) keyed by an id are EXPECTED → FALSE POSITIVE. "
                   + "An image/binary body is not an owned object.\n");
        } else if (t.contains("access control") || t.contains("broken access") || t.contains("unauthenticated")) {
            s.append("- A pre-auth endpoint (login, captcha, token issuance, register, password reset, language/culture, "
                   + "warmup, health) returning 200 to an anonymous client is CORRECT, not a flaw. Reaching a public page, "
                   + "an error, a redirect, or a static asset is NOT a bypass. REAL only if a genuinely protected resource "
                   + "(another user's data, an admin function) is served without proper authorization.\n");
        } else if (t.contains("sensitive") || t.contains("path") || t.contains("file") || t.contains("discovery")) {
            s.append("- A 'discovered' path is REAL only if the EVIDENCE RESPONSE is the actual sensitive content "
                   + "(e.g. real .env KEY=VALUE lines, a [core] git config, a directory listing, an admin UI). If it is a "
                   + "WAF/block page, a generic error, a login wall, or the SPA index (same template returned for many "
                   + "paths), it is a FALSE POSITIVE.\n");
        } else if (t.contains("hidden parameter") || t.contains("parameter")) {
            s.append("- A honoured hidden parameter is REAL only if it EXPOSES additional restricted data/behaviour. If "
                   + "the response merely changed because it hit a WAF/block/error page (often SMALLER, generic), it is a "
                   + "FALSE POSITIVE.\n");
        } else if (t.contains("captcha")) {
            s.append("- A CAPTCHA bypass is REAL only if the EVIDENCE RESPONSE shows the server PROCESSED the request "
                   + "without a valid CAPTCHA — it reached credential validation (e.g. 'invalid username/password'), "
                   + "succeeded, issued a token, or advanced to an OTP/next step, OR is indistinguishable from the "
                   + "with-CAPTCHA baseline (control). If the response instead ASKS FOR or REJECTS the CAPTCHA "
                   + "('captcha required/invalid/expired', 'verify you are human', 'güvenlik kodu'), the control IS "
                   + "enforced → FALSE POSITIVE. A generic error/redirect/block page is NOT proof of bypass.\n");
        } else if (t.contains("brute") || t.contains("password")) {
            s.append("- 'Missing brute-force protection' needs enough attempts to be meaningful and no CAPTCHA/lockout in "
                   + "play. A weak-password claim is REAL only if a guess produced a genuinely AUTHENTICATED response.\n");
        } else {
            s.append("- Reject intentional/expected error messages, payload reflection without execution, network-jitter "
                   + "timing, WAF blocks, and bare status codes. Require direct evidence of impact in the evidence response.\n");
        }
        return s.toString();
    }

    /**
     * Build verification prompt
     */
    private String buildVerificationPrompt(Finding finding,
                                          IHttpRequestResponse baseRequest,
                                          IHttpRequestResponse testRequest,
                                          ContextInfo context,
                                          String localKbContext) {
        StringBuilder prompt = new StringBuilder();

        prompt.append("You are a security expert verifying a potential vulnerability finding.\n\n");

        // Context information
        prompt.append("=== CONTEXT ===\n");
        if (context != null) {
            prompt.append("Technology: ").append(context.getTechnology()).append("\n");
            prompt.append("Framework: ").append(context.getFramework()).append("\n");
            prompt.append("Database: ").append(context.getDatabase()).append("\n");
            if (context.isWafDetected()) {
                prompt.append("WAF: ").append(context.getWafSignature()).append("\n");
            }
        }

        if (localKbContext != null && !localKbContext.trim().isEmpty()) {
            prompt.append("\n=== LOCAL KB CONTEXT ===\n");
            prompt.append(trunc(localKbContext.trim(), KB_CONTEXT_CHARS)).append("\n");
        }

        // Finding details
        prompt.append("\n=== FINDING ===\n");
        prompt.append("Type: ").append(finding.getType()).append("\n");
        prompt.append("Severity: ").append(finding.getSeverity()).append("\n");
        prompt.append("Confidence: ").append(finding.getConfidence()).append("\n");
        prompt.append("Description: ").append(excerpt(finding.getDescription(), DESCRIPTION_CHARS)).append("\n");

        if (finding.getEvidence() != null && !finding.getEvidence().isEmpty()) {
            prompt.append("\nEvidence:\n").append(excerpt(finding.getEvidence(), EVIDENCE_CHARS)).append("\n");
        }

        // The ACTUAL response the detector fired on (the probe/manipulated response). Without this the
        // AI only sees the baseline and rubber-stamps reflections/block pages. This is the evidence to judge.
        if (finding.getHttpResponse() != null && !finding.getHttpResponse().isEmpty()) {
            prompt.append("\n=== EVIDENCE RESPONSE (the response that triggered this finding) ===\n")
                  .append(excerpt(finding.getHttpResponse(), 1800)).append("\n");
        }
        if (finding.getControlResponse() != null && !finding.getControlResponse().isEmpty()) {
            prompt.append("\n=== NEGATIVE-CONTROL RESPONSE (invalid id / unauth) ===\n")
                  .append(excerpt(finding.getControlResponse(), 1200))
                  .append("\nIf the evidence response is essentially the same as this control, it is NOT a vulnerability.\n");
        }
        prompt.append("\n").append(typeSpecificFpChecklist(finding.getType())).append("\n");

        // Baseline request
        if (baseRequest != null) {
            IRequestInfo baseReqInfo = helpers.analyzeRequest(baseRequest);
            prompt.append("\n=== BASELINE REQUEST ===\n");
            prompt.append("URL: ").append(Redactor.redactHttp(baseReqInfo.getUrl().toString())).append("\n");
            prompt.append("Method: ").append(baseReqInfo.getMethod()).append("\n");

            if (baseRequest.getResponse() != null) {
                IResponseInfo baseRespInfo = helpers.analyzeResponse(baseRequest.getResponse());
                prompt.append("\nBaseline Response Status: ").append(baseRespInfo.getStatusCode()).append("\n");
                prompt.append("Baseline Response Length: ").append(baseRequest.getResponse().length).append("\n");

                // Response body excerpt
                int bodyOffset = baseRespInfo.getBodyOffset();
                if (bodyOffset < baseRequest.getResponse().length) {
                    String body = bodyExcerpt(baseRequest.getResponse(), bodyOffset, 1200);
                    prompt.append("\nBaseline Response Body (excerpt):\n").append(body).append("\n");
                }
            }
        }

        // Test request with payload
        if (testRequest != null) {
            IRequestInfo testReqInfo = helpers.analyzeRequest(testRequest);
            prompt.append("\n=== TEST REQUEST (with payload) ===\n");
            prompt.append("URL: ").append(Redactor.redactHttp(testReqInfo.getUrl().toString())).append("\n");
            prompt.append("Method: ").append(testReqInfo.getMethod()).append("\n");

            if (testRequest.getResponse() != null) {
                IResponseInfo testRespInfo = helpers.analyzeResponse(testRequest.getResponse());
                prompt.append("\nTest Response Status: ").append(testRespInfo.getStatusCode()).append("\n");
                prompt.append("Test Response Length: ").append(testRequest.getResponse().length).append("\n");

                // Response body excerpt
                int bodyOffset = testRespInfo.getBodyOffset();
                if (bodyOffset < testRequest.getResponse().length) {
                    String body = bodyExcerpt(testRequest.getResponse(), bodyOffset, 500);
                    prompt.append("\nTest Response Body (excerpt):\n").append(body).append("\n");
                }

                // Highlight differences
                if (baseRequest != null && baseRequest.getResponse() != null) {
                    IResponseInfo baseRespInfo = helpers.analyzeResponse(baseRequest.getResponse());
                    int statusDiff = testRespInfo.getStatusCode() - baseRespInfo.getStatusCode();
                    int lengthDiff = testRequest.getResponse().length - baseRequest.getResponse().length;

                    prompt.append("\n=== DIFFERENCES ===\n");
                    prompt.append("Status Code Diff: ").append(statusDiff).append("\n");
                    prompt.append("Response Length Diff: ").append(lengthDiff).append(" bytes\n");
                }
            }
        }

        // Verification questions
        prompt.append("\n=== VERIFICATION REQUIRED ===\n");
        prompt.append("Please analyze this finding and determine:\n\n");
        prompt.append("1. Is this a TRUE POSITIVE or FALSE POSITIVE?\n");
        prompt.append("2. What is your confidence level (0-100%)?\n");
        prompt.append("3. Is the vulnerability actually exploitable?\n");
        prompt.append("4. What is the exploitability level (High/Medium/Low/None)?\n");
        prompt.append("5. Does it need manual review by a human analyst?\n");
        prompt.append("6. What are your specific recommendations?\n\n");

        prompt.append("Common FALSE POSITIVE patterns to watch for:\n");
        prompt.append("- Error messages that are intentional/expected\n");
        prompt.append("- Payload reflection without actual execution\n");
        prompt.append("- Time delays caused by network latency, not injection\n");
        prompt.append("- WAF blocks mistaken for vulnerabilities\n");
        prompt.append("- Honeypot responses\n\n");

        prompt.append("Respond in JSON format:\n");
        prompt.append("{\n");
        prompt.append("  \"isValidVulnerability\": true/false,\n");
        prompt.append("  \"confidence\": 0.0-1.0,\n");
        prompt.append("  \"exploitability\": \"High\"/\"Medium\"/\"Low\"/\"None\",\n");
        prompt.append("  \"reasoning\": \"Detailed explanation...\",\n");
        prompt.append("  \"needsManualReview\": true/false,\n");
        prompt.append("  \"recommendations\": [\"recommendation 1\", \"recommendation 2\"]\n");
        prompt.append("}\n");

        return prompt.toString();
    }

    /**
     * System prompt for AI
     */
    private String getSystemPrompt() {
        return "You are a STRICT security finding adjudicator. Your job is to separate TRUE vulnerabilities "
             + "from FALSE POSITIVES, and you must be rigorous about EVIDENCE QUALITY: when the evidence is weak, "
             + "circumstantial, or single-sample, default to false positive (isValidVulnerability=false).\n"
             + "Rules:\n"
             + "- TIMING-BASED claims (e.g. command injection via 'sleep N'): the measured delay MUST match the "
             + "injected magnitude — a 'sleep 5' must add ~5s, 'sleep 10' ~10s. A sub-second or few-hundred-ms delta "
             + "is NOT proof; it is almost certainly network jitter/load — refute it. Real proof needs the delay to "
             + "SCALE with the sleep value across trials, or an out-of-band signal.\n"
             + "- REFLECTION/XSS: the payload must appear UNENCODED in an executable context; HTML-encoded or "
             + "JSON-escaped reflection is not exploitable.\n"
             + "- ACCESS CONTROL: a real flaw exposes ANOTHER principal's data, or a privileged action succeeding "
             + "under a low-privilege identity — not the caller's own data, an error, a redirect, or a bare status code.\n"
             + "- A status code alone (200/201/302/401/403/500) is NOT a vulnerability without concrete impact evidence.\n"
             + "Consider context and exploitability. Always respond in valid JSON.";
    }

    /**
     * Read the model's verdict — strictly. The reply is model output over attacker-controlled response bodies, so
     * a verdict counts ONLY when the reply carries exactly ONE JSON object of its own whose top-level
     * {@code isValidVulnerability} is a real JSON boolean. "Of its own" = not inside a fenced code block (unless
     * the whole reply is that one block), an inline code span, a blockquote line, a {@code <think>} block, or
     * directly after a quote character. Anything else — no such object, several, a missing / non-boolean verdict
     * ("maybe", "true" as a string, 1, null), legacy {@code res}/{@code is_vulnerable} shapes — is
     * {@code verificationUnavailable} + {@code needsManualReview}: neither CONFIRMED nor FALSE POSITIVE.
     * There is no loose text salvage: a {@code "vulnerable": true} quoted from the target can never supply it.
     *
     * <p>An unavailable result keeps {@code isValidVulnerability=true}: that is the convention every
     * fail-closed path here uses, and the consensus vote subtracts unavailable lenses from the "yes" count on
     * that basis (so an unavailable lens is never a vote either way).
     */
    ValidationResult parseAIResponse(JSONObject aiResponse) {
        String content = extractContent(aiResponse);
        if (content == null || content.trim().isEmpty()) {
            return unavailable("AI response empty/unreadable");
        }
        if (content.length() > MAX_REPLY_CHARS) {
            return unavailable("AI response too long to read safely");
        }
        List<JSONObject> verdicts = verdictObjects(content);
        if (verdicts.isEmpty()) {
            return unavailable("AI response carried no verdict object of its own (isValidVulnerability)");
        }
        if (verdicts.size() > 1) {
            return unavailable("AI response carried " + verdicts.size() + " verdict objects — ambiguous");
        }
        JSONObject analysis = verdicts.get(0);
        Object verdict = analysis.opt("isValidVulnerability");
        if (!(verdict instanceof Boolean)) {
            return unavailable("AI verdict isValidVulnerability is not a JSON boolean");
        }

        ValidationResult result = new ValidationResult();
        result.isValidVulnerability = (Boolean) verdict;
        result.confidence = confidenceOf(analysis.opt("confidence"));
        // Everything below is informational and stays tolerant.
        result.exploitability = analysis.optString("exploitability", "Unknown");
        result.reasoning = analysis.optString("reasoning", analysis.optString("reason", "No reasoning provided"));
        result.needsManualReview = analysis.optBoolean("needsManualReview", false);
        JSONArray recs = analysis.optJSONArray("recommendations");
        if (recs != null) {
            for (int i = 0; i < recs.length(); i++) {
                String r = recs.optString(i, null);
                if (r != null && !r.isEmpty()) result.recommendations.add(r);
            }
        }
        return result;
    }

    private static final int MAX_REPLY_CHARS = 200_000;

    private static ValidationResult unavailable(String why) {
        ValidationResult r = new ValidationResult();
        r.isValidVulnerability = true; // fail-closed convention: no hard delete; callers check verificationUnavailable first
        r.confidence = 0.0;
        r.needsManualReview = true;
        r.verificationUnavailable = true;
        r.reasoning = why;
        return r;
    }

    /** A number in 0–1, or 0–100 folded to 0–1; anything else (missing, string, negative, >100, NaN) → 0. */
    static double confidenceOf(Object v) {
        if (!(v instanceof Number)) return 0.0;
        double d = ((Number) v).doubleValue();
        if (Double.isNaN(d) || Double.isInfinite(d) || d < 0) return 0.0;
        if (d <= 1.0) return d;
        if (d <= 100.0) return d / 100.0;
        return 0.0;
    }

    /** Pull the assistant message text out of the completion, tolerant of OpenAI/Ollama/text shapes. */
    private String extractContent(JSONObject aiResponse) {
        if (aiResponse == null) return null;
        try { return aiResponse.getJSONArray("choices").getJSONObject(0)
                .getJSONObject("message").getString("content"); } catch (Exception ignore) {}
        try { String t = aiResponse.getJSONArray("choices").getJSONObject(0).optString("text", null);
              if (t != null && !t.isEmpty()) return t; } catch (Exception ignore) {}
        try { return aiResponse.getJSONObject("message").getString("content"); } catch (Exception ignore) {}
        return null;
    }

    private static final Pattern THINK_OPEN = Pattern.compile("<think>", Pattern.CASE_INSENSITIVE);
    private static final Pattern THINK_CLOSE = Pattern.compile("</think>", Pattern.CASE_INSENSITIVE);

    /** Brace groups in one reply that turn out not to be JSON before the reply is given up as unreadable. */
    private static final int MAX_BROKEN_OBJECTS = 500;

    /**
     * When the whole (trimmed) reply is ONE fenced block (```json … ```), its content is the model's own text:
     * that content, else null. A plain scan, not a pattern: it reads the reply once, whatever is in it.
     */
    private static String wholeFence(String s) {
        if (s.length() < 6 || !s.startsWith("```") || !s.endsWith("```")) return null;
        int end = s.length() - 3;
        int i = 3;
        while (i < end && isFenceInfo(s.charAt(i))) i++;
        while (i < end && (s.charAt(i) == ' ' || s.charAt(i) == '\t')) i++;
        String inner = s.substring(i, end);
        return inner.contains("```") ? null : inner.trim();
    }

    private static boolean isFenceInfo(char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-';
    }

    /** Top-level JSON objects of the model's own (outside quoted regions) that carry an isValidVulnerability member. */
    static List<JSONObject> verdictObjects(String content) {
        String s = content.trim();
        String fenced = wholeFence(s);
        if (fenced != null) s = fenced;
        boolean[] quoted = quotedRegions(s);
        List<JSONObject> out = new ArrayList<>();
        int i = 0;
        int broken = 0;
        while (i < s.length()) {
            // Each broken group costs a scan of the rest. A reply made of them holds no verdict: fail closed.
            if (broken > MAX_BROKEN_OBJECTS) return new ArrayList<>();
            if (s.charAt(i) != '{' || quoted[i] || precededByQuote(s, i)) { i++; continue; }
            int end = matchingBrace(s, i);
            if (end < 0) { broken++; i++; continue; }
            JSONObject o = null;
            try { o = new JSONObject(s.substring(i, end + 1)); } catch (Exception ignore) { /* not JSON */ }
            if (o == null) { broken++; i++; continue; }
            if (o.has("isValidVulnerability")) out.add(o);
            i = end + 1; // nested objects belong to this one; never read them as separate verdicts
        }
        return out;
    }

    /** Marks fenced blocks, inline code spans, blockquote lines and think blocks — text the model is quoting. */
    private static boolean[] quotedRegions(String s) {
        int n = s.length();
        boolean[] q = new boolean[n];
        Matcher open = THINK_OPEN.matcher(s);
        Matcher close = THINK_CLOSE.matcher(s);
        int i = 0;
        while (open.find(i)) { // think blocks (an unterminated one runs to the end)
            int stop = close.find(open.end()) ? close.end() : n;
            mark(q, open.start(), stop);
            i = stop;
        }
        i = 0;
        while (i < n) { // fenced blocks (an unterminated fence runs to the end)
            int from = s.indexOf("```", i);
            if (from < 0) break;
            int to = s.indexOf("```", from + 3);
            int stop = to < 0 ? n : to + 3;
            mark(q, from, stop);
            i = stop;
        }
        for (i = 0; i < n; i++) { // inline `code` spans on one line
            if (q[i] || s.charAt(i) != '`') continue;
            int j = i + 1;
            while (j < n && s.charAt(j) != '`' && s.charAt(j) != '\n') j++;
            if (j < n && s.charAt(j) == '`') { mark(q, i, j + 1); i = j; }
        }
        int lineStart = 0;
        while (lineStart < n) { // "> quoted" lines
            int lineEnd = s.indexOf('\n', lineStart);
            if (lineEnd < 0) lineEnd = n;
            int k = lineStart;
            while (k < lineEnd && (s.charAt(k) == ' ' || s.charAt(k) == '\t')) k++;
            if (k < lineEnd && s.charAt(k) == '>') mark(q, lineStart, lineEnd);
            lineStart = lineEnd + 1;
        }
        return q;
    }

    private static void mark(boolean[] q, int from, int to) {
        for (int k = Math.max(0, from); k < Math.min(q.length, to); k++) q[k] = true;
    }

    /** An object written right after a quote character is a quotation, not the model's verdict. */
    private static boolean precededByQuote(String s, int i) {
        int k = i - 1;
        while (k >= 0 && (s.charAt(k) == ' ' || s.charAt(k) == '\t')) k--;
        if (k < 0) return false;
        char c = s.charAt(k);
        return c == '"' || c == '\'' || c == '“' || c == '”' || c == '‘' || c == '’'
                || c == '«' || c == '»';
    }

    /** Index of the brace closing the object that opens at {@code open}, string-aware; -1 if unbalanced. */
    private static int matchingBrace(String s, int open) {
        int depth = 0;
        boolean inStr = false, esc = false;
        for (int j = open; j < s.length(); j++) {
            char ch = s.charAt(j);
            if (inStr) {
                if (esc) esc = false;
                else if (ch == '\\') esc = true;
                else if (ch == '"') inStr = false;
                continue;
            }
            if (ch == '"') inStr = true;
            else if (ch == '{') depth++;
            else if (ch == '}' && --depth == 0) return j;
        }
        return -1;
    }

    /**
     * Quick validation for simple checks (without full AI analysis)
     */
    public boolean quickValidate(Finding finding, IHttpRequestResponse response) {
        if (response == null || response.getResponse() == null) {
            return false;
        }

        String responseStr = new String(response.getResponse()).toLowerCase(java.util.Locale.ROOT);

        // Check for obvious false positives
        if (finding.getType().contains("SQL")) {
            // If we see WAF blocks, might be false positive
            if (responseStr.contains("blocked") ||
                responseStr.contains("suspicious activity") ||
                responseStr.contains("security violation")) {
                stdout.println("[-] Possible WAF block detected, marking for AI review");
                return false;
            }

            // Look for actual SQL errors
            if (!responseStr.contains("sql") &&
                !responseStr.contains("mysql") &&
                !responseStr.contains("ora-") &&
                !responseStr.contains("sqlexception")) {
                stdout.println("[-] No SQL error indicators found");
                return false;
            }
        }

        // XSS validation
        if (finding.getType().contains("XSS")) {
            // Check if payload is actually reflected
            if (finding.getEvidence() != null) {
                String evidence = finding.getEvidence().toLowerCase(java.util.Locale.ROOT);
                if (!responseStr.contains(evidence.toLowerCase(java.util.Locale.ROOT))) {
                    stdout.println("[-] Payload not reflected in response");
                    return false;
                }
            }
        }

        return true;  // Looks valid, proceed with full AI verification
    }
}
