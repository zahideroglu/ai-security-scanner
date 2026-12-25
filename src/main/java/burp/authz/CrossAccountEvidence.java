package burp.authz;

import burp.Finding;
import burp.i18n.I18n;

import java.util.Iterator;
import java.util.Locale;
import java.util.Set;

/**
 * Deterministic check behind an AI-agent claim of cross-account access (IDOR / BOLA / broken access control).
 * Pure CPU — no I/O. The agent is a language model: its claim, its severity and its confidence are untrusted
 * input. A claim of this kind is shown as confirmed only when the responses the agent actually obtained back
 * it up under the same {@link OwnershipOracle} rules the deterministic scanners use; otherwise it is surfaced
 * as needs-review with the reason, and its confidence is a fixed value set here, never the model's number.
 *
 * <p>What counts as backing evidence depends on what the agent changed to get the response:
 * <ul>
 *   <li>{@link Mode#ID_SWAP} — same identity, another object id ({@code send_request}). The baseline is the
 *       caller's own object. Evidence: the response carries owner-identity data (e-mail, IBAN, labelled
 *       account / customer / user fields) that is in neither the caller's own response, nor the control, nor
 *       the request the agent sent (an echoed id is the agent's own input, never proof). A control response
 *       for the same endpoint is REQUIRED, as in {@code IdorModule}: without one, public or shared data that
 *       happens to carry identity fields cannot be told from another owner's object.</li>
 *   <li>{@link Mode#SESSION_SWAP} — the same request under another identity ({@code replay_as_session}). Two
 *       identities receiving the same personal object is a lead, not proof: the two sessions may be the same
 *       account, or the object may be legitimately shared. Without ownership ground truth this is never
 *       confirmed here (the same rule the authorization matrix applies to its session-swap comparisons).</li>
 * </ul>
 */
public final class CrossAccountEvidence {

    private CrossAccountEvidence() {}

    /** How the cited response was obtained. */
    public enum Mode { ID_SWAP, SESSION_SWAP }

    /** The deterministic outcome. Only {@link #CROSS_OWNER} backs a confirmed finding. */
    public enum Outcome {
        /** Another owner's identity data, absent from the caller's own response and the control. */
        CROSS_OWNER,
        /** Unknown how the response was obtained, or the owner's / other response is empty. */
        NOT_JUDGEABLE,
        /** The response is not a granted 2xx, or it is a sign-in / session-ended page. */
        DENIED,
        /** The response equals the control: the endpoint ignores the id, or the data is public. */
        PUBLIC_OR_IGNORED,
        /** The response is the caller's own data again. */
        OWN_DATA,
        /** No identity data that the caller's own response or the control does not also contain. */
        NO_FOREIGN_OWNER_DATA,
        /** Foreign identity data seen, but no control response to rule out public / shared data. */
        NO_CONTROL,
        /** Two identities received the same personal object; ownership is not proven. */
        SAME_OBJECT_UNPROVEN,
        /** The other identity received different content: access is scoped per identity. */
        SCOPED
    }

    /** Confidence of a claim the evidence backs and the verifier confirmed. A code constant, not the model's. */
    public static final double CONFIRMED_CONFIDENCE = 0.85;
    /** Confidence of a claim left for review. Below 0.5 so the effective severity is capped. */
    public static final double REVIEW_CONFIDENCE = 0.45;

    public static final class Result {
        public final Outcome outcome;
        /** Number of foreign owner-identity tokens found (values are personal data and are not kept). */
        public final int foreignTokenCount;

        Result(Outcome outcome, int foreignTokenCount) {
            this.outcome = outcome;
            this.foreignTokenCount = foreignTokenCount;
        }

        public boolean backsConfirmation() { return outcome == Outcome.CROSS_OWNER; }
    }

    /**
     * Is this an agent claim of the id-swap / cross-account kind? IDOR, BOLA, object-level and horizontal
     * access, and broken access control. Function-level / vertical privilege claims are a different kind and
     * keep their own handling.
     */
    public static boolean isCrossAccountClaim(String type) {
        if (type == null) return false;
        String t = type.toLowerCase(Locale.ROOT);
        if (t.contains("privilege") || t.contains("function level") || t.contains("bfla")
                || t.contains("vertical")) {
            return false;
        }
        return t.contains("idor") || t.contains("insecure direct") || t.contains("bola")
                || t.contains("object level") || t.contains("horizontal") || t.contains("cross-account")
                || t.contains("cross account") || t.contains("access control");
    }

    private static boolean blank(String s) {
        return s == null || s.replaceAll("\\s+", "").length() < 5;
    }

    /**
     * Judge the responses the agent obtained.
     *
     * @param mode         how the cited response was obtained; null = unknown → not judgeable
     * @param otherStatus  HTTP status of the cited response
     * @param ownerBody    the baseline response body (the original identity's view)
     * @param otherBody    the cited response body (what the changed request / other identity received)
     * @param controlBody  a control response body for the same endpoint, or null when there is none
     * @param sentRequest  the request the agent sent for the cited response (values in it are its own input)
     */
    public static Result assess(Mode mode, int otherStatus, String ownerBody, String otherBody,
                                String controlBody, String sentRequest) {
        if (mode == null || blank(ownerBody) || blank(otherBody)) return new Result(Outcome.NOT_JUDGEABLE, 0);
        if (otherStatus < 200 || otherStatus >= 300 || AccessOracle.looksLikeLoginOrDeadSession(otherBody)) {
            return new Result(Outcome.DENIED, 0);
        }
        String control = blank(controlBody) ? null : controlBody;
        if (control != null && OwnershipOracle.bodiesEquivalent(otherBody, control)) {
            return new Result(Outcome.PUBLIC_OR_IGNORED, 0);
        }
        boolean sameAsOwner = OwnershipOracle.bodiesEquivalent(otherBody, ownerBody);

        if (mode == Mode.SESSION_SWAP) {
            if (!sameAsOwner) return new Result(Outcome.SCOPED, 0);
            Set<String> personal = OwnershipOracle.foreignOwnerTokens(otherBody, control);
            if (personal.isEmpty()) return new Result(Outcome.NO_FOREIGN_OWNER_DATA, 0);
            return new Result(Outcome.SAME_OBJECT_UNPROVEN, personal.size());
        }

        // ID_SWAP
        Set<String> foreign = OwnershipOracle.foreignOwnerTokens(otherBody, ownerBody, control);
        removeEchoedInput(foreign, sentRequest);
        if (foreign.isEmpty()) {
            return new Result(sameAsOwner ? Outcome.OWN_DATA : Outcome.NO_FOREIGN_OWNER_DATA, 0);
        }
        if (control == null) return new Result(Outcome.NO_CONTROL, foreign.size());
        return new Result(Outcome.CROSS_OWNER, foreign.size());
    }

    /** A token that appears in the request the agent sent is its own input echoed back, not another owner's data. */
    private static void removeEchoedInput(Set<String> tokens, String sentRequest) {
        if (sentRequest == null || sentRequest.isEmpty()) return;
        String req = sentRequest.toLowerCase(Locale.ROOT);
        for (Iterator<String> it = tokens.iterator(); it.hasNext(); ) {
            if (req.contains(it.next())) it.remove();
        }
    }

    /**
     * Is {@code controlRequest} a request to the same endpoint as {@code evidenceRequest}: same method, and the
     * same path once ids are templated? A "control" for another endpoint proves nothing about this one.
     */
    public static boolean sameEndpoint(String evidenceRequest, String controlRequest) {
        String a = endpointOf(evidenceRequest), b = endpointOf(controlRequest);
        return a != null && a.equals(b);
    }

    private static String endpointOf(String rawRequest) {
        if (rawRequest == null) return null;
        int eol = rawRequest.indexOf('\n');
        String line = (eol < 0 ? rawRequest : rawRequest.substring(0, eol)).trim();
        String[] parts = line.split("\\s+");
        if (parts.length < 2) return null;
        String target = parts[1];
        int scheme = target.indexOf("://");
        if (scheme >= 0) {
            int slash = target.indexOf('/', scheme + 3);
            target = slash < 0 ? "/" : target.substring(slash);
        }
        int q = target.indexOf('?');
        if (q >= 0) target = target.substring(0, q);
        return burp.scan.EndpointKey.of(parts[0], target);
    }

    /**
     * Apply the outcome to an agent finding after the AI verifier ran.
     *
     * @param aiConfirmed the verifier confirmed it (and was available). Required in addition to the evidence,
     *                    never instead of it.
     * @return the needs-review reason, or null when the finding is confirmed
     */
    public static String applyTo(Finding f, Result r, boolean aiConfirmed) {
        if (f == null || r == null) return null;
        if (r.backsConfirmation() && aiConfirmed) {
            f.setOracleVerdict(Finding.OracleVerdict.CONFIRMED);
            f.markDeterministicProof(); // CROSS_OWNER: the ownership check over the obtained responses passed
            f.setConfidence(CONFIRMED_CONFIDENCE);
            f.addVerificationStep(I18n.t("f.agent.xacct.confirmed", r.foreignTokenCount));
            return null;
        }
        String reason = r.backsConfirmation()
                ? I18n.t("f.agent.xacct.aiNotConfirmed")
                : I18n.t("f.agent.xacct." + r.outcome.name().toLowerCase(Locale.ROOT));
        f.setOracleVerdict(Finding.OracleVerdict.INCONCLUSIVE);
        f.setNeedsReview(true);
        f.setConfidence(REVIEW_CONFIDENCE);
        f.addVerificationStep(reason);
        String ex = f.getExploitation() == null || f.getExploitation().isEmpty() ? "" : f.getExploitation() + "\n";
        f.setExploitation(ex + I18n.t("f.agent.xacct.review", reason));
        return reason;
    }
}
