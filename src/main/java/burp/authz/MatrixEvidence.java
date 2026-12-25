package burp.authz;

import burp.Finding;
import burp.i18n.I18n;

/**
 * Which evidence an authorization-matrix violation can be judged on. Pure — no I/O.
 *
 * <p>A violation is about what an identity that should NOT have access actually received. The judge must be
 * shown that response; the request as it was captured (the legitimate identity's exchange) says nothing about
 * it. A violation whose unauthorized response is missing or empty cannot be judged at all: it is not sent to
 * the AI and is surfaced as needs-review instead of standing on a verdict nobody could check.
 */
public final class MatrixEvidence {

    private MatrixEvidence() {}

    public enum Route {
        /** V3: the same request under two identities (plus the anonymous control) — deterministic session-swap judge. */
        SESSION_SWAP,
        /** V1/V2: the response the unauthorized identity received is available — judge it. */
        UNAUTHORIZED_RESPONSE,
        /** The unauthorized identity's response is missing or empty — cannot be judged; needs review. */
        MISSING_RESPONSE
    }

    /** Confidence cap for a violation that could not be judged (below 0.5 → effective severity capped). */
    public static final double UNJUDGED_CONFIDENCE_CAP = 0.45;

    public static Route route(AuthMatrix.Violation v) {
        if (v == null) return Route.MISSING_RESPONSE;
        if (v.manipulatedBody != null && v.baselineBody != null) return Route.SESSION_SWAP;
        return isJudgeable(v.unauthorizedBody) ? Route.UNAUTHORIZED_RESPONSE : Route.MISSING_RESPONSE;
    }

    /** Same threshold the access-control gate uses: fewer than 5 non-blank characters cannot be judged. */
    public static boolean isJudgeable(String body) {
        return body != null && body.replaceAll("\\s+", "").length() >= 5;
    }

    /** Reason prefix of a refutation made by a deterministic rule, not by a model. */
    static final String RULE_PREFIX = "Deterministik kapı";

    /**
     * May a verifier's "not a vulnerability" hide a V1/V2 violation as a false positive? Only when a
     * deterministic rule decided it. A model alone may not: on a test bank a model called a real vertical
     * escalation (a customer reading the admin customer list) a false positive and the finding vanished.
     */
    public static boolean refutationMayHide(String reasoning) {
        return reasoning != null && reasoning.startsWith(RULE_PREFIX);
    }

    /** The model refuted a violation the matrix rule found: keep it visible under review, never confirmed. */
    public static void keepForReview(Finding f, String modelReason) {
        if (f == null) return;
        f.setOracleVerdict(Finding.OracleVerdict.INCONCLUSIVE);
        f.setNeedsReview(true);
        f.setConfidence(Math.min(f.getConfidence(), UNJUDGED_CONFIDENCE_CAP));
        f.addVerificationStep(I18n.t("f.sm.matrix.modelRefutedKept",
                modelReason == null || modelReason.isEmpty() ? "-" : modelReason));
    }

    /** No evidence to judge: never confirmed, flagged for review with the reason recorded. */
    public static void markUnjudgeable(Finding f) {
        if (f == null) return;
        f.setOracleVerdict(Finding.OracleVerdict.INCONCLUSIVE);
        f.setNeedsReview(true);
        f.setConfidence(Math.min(f.getConfidence(), UNJUDGED_CONFIDENCE_CAP));
        String reason = I18n.t("f.sm.matrix.noUnauthResp");
        f.addVerificationStep(reason);
        String ex = f.getExploitation() == null || f.getExploitation().isEmpty() ? "" : f.getExploitation() + "\n";
        f.setExploitation(ex + reason);
    }
}
