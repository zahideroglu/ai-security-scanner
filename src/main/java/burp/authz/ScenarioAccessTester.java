package burp.authz;

import burp.Finding;
import burp.i18n.I18n;
import burp.IBurpExtenderCallbacks;
import burp.IExtensionHelpers;
import burp.IHttpRequestResponse;
import burp.IHttpService;
import burp.IParameter;
import burp.IRequestInfo;
import burp.MultiSessionTester;
import burp.MultiSessionTester.UserSession;
import burp.AiApiClient;
import burp.ai.AIFalsePositiveFilter;
import burp.scan.Signals;
import burp.engine.DetectionStage;
import burp.engine.SharedRateLimiter;
import burp.engine.StageListener;
import burp.spec.SyntheticHttpRequestResponse;

import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Ground-truth BOLA tester: for each attacker identity A and each object provably
 * owned by another identity B, replays B's request to that object AS A. If A gets
 * HTTP 200, AI compares A's response (B's object) vs a baseline + a negative control
 * (same endpoint, invalid id) to confirm a real cross-owner access. The ground truth
 * ("this object belongs to B") makes the finding provable, not a guess.
 *
 * @author Zahid Eroglu
 */
public class ScenarioAccessTester {

    private static final String INVALID_ID = "2147483646";
    private static final int MAX_TESTS = 80;

    private final IBurpExtenderCallbacks callbacks;
    private final IExtensionHelpers helpers;
    private final MultiSessionTester mtester;
    private final AiApiClient aiClient;
    private final SharedRateLimiter limiter;
    private final PrintWriter stdout, stderr;
    private final AccessOracle oracle;

    public ScenarioAccessTester(IBurpExtenderCallbacks callbacks, IExtensionHelpers helpers,
                                MultiSessionTester mtester, AiApiClient aiClient, SharedRateLimiter limiter,
                                PrintWriter stdout, PrintWriter stderr) {
        this.callbacks = callbacks;
        this.helpers = helpers;
        this.mtester = mtester;
        this.aiClient = aiClient;
        this.limiter = limiter;
        this.stdout = stdout;
        this.stderr = stderr;
        this.oracle = new AccessOracle(helpers);
    }

    /** role name → account key (the login-profile username), for the roles where it is known. Two roles
     *  whose keys differ are certainly two different accounts. Optional. */
    private Map<String, String> accountKeys = new HashMap<>();

    public void setAccountKeys(Map<String, String> roleToAccount) {
        this.accountKeys = roleToAccount != null ? roleToAccount : new HashMap<String, String>();
    }

    /** One cross-owner GRANTED result, held until we know whether attacker and owner are provably different. */
    private static final class Hit {
        final String attacker;
        final AccessModel.OwnedObject victim;
        final Finding finding;
        final boolean write;
        final String baseBody, manipBody, negBody;
        final boolean ownerMatch;
        Hit(String attacker, AccessModel.OwnedObject victim, Finding finding, boolean write,
            String baseBody, String manipBody, String negBody, boolean ownerMatch) {
            this.attacker = attacker; this.victim = victim; this.finding = finding; this.write = write;
            this.baseBody = baseBody; this.manipBody = manipBody; this.negBody = negBody; this.ownerMatch = ownerMatch;
        }
    }

    public List<Finding> run(AccessModel model, List<UserSession> roleSessions, boolean includeMutating,
                             StageListener l) {
        List<Finding> findings = new ArrayList<>();
        Map<String, UserSession> byName = new HashMap<>();
        for (UserSession s : roleSessions) byName.put(s.roleName, s);
        AIFalsePositiveFilter ai = (aiClient != null)
                ? new AIFalsePositiveFilter(aiClient, helpers, stdout, stderr) : null;

        // "Identity A read an object recorded under identity B" is only a finding if A and B are different
        // PEOPLE. The model cannot know that by itself: one account shows up as several identities whenever
        // it has more than one live session (a second login, a login-profile session for the account that was
        // browsed with, a rotating cookie). So every GRANTED result is collected first, and it is reported as
        // a confirmed cross-owner access only when the two identities are PROVEN distinct (see Evidence).
        Evidence evidence = new Evidence(accountKeys);
        for (String role : model.roles) evidence.setIdentityTokens(role, identityTokensOf(model.ownedBy(role)));
        List<Hit> hits = new ArrayList<>();

        int tests = 0;
        boolean capped = false;
        outer:
        for (String attacker : model.roles) {
            UserSession aSess = byName.get(attacker);
            if (aSess == null) continue;
            for (AccessModel.OwnedObject victim : model.objectsNotOwnedBy(attacker)) {
                if (burp.engine.RunControl.stopped(l)) break outer; // Stop pressed / extension unloading
                if (tests >= MAX_TESTS) {
                    if (l != null) l.onStageProgress(DetectionStage.EXECUTE,
                            "BOLA testi sınırı (" + MAX_TESTS + ") — kalanlar atlandı");
                    capped = true;
                    break outer;
                }
                // Method policy (burp.scan.MethodPolicy): safe reads always; POST/PUT/PATCH only with the
                // test-environment consent; DELETE (and anything else) is NEVER replayed under another identity
                // — on a vulnerable target that would really destroy the victim's object.
                if (!burp.scan.MethodPolicy.crossOwnerReplayAllowed(methodOf(victim.request), includeMutating)) continue;
                // Skip pre-auth / public / benign endpoints (login, captcha, token, register, reset, health,
                // logout, .well-known, language) — reaching them is not cross-owner access.
                if (oracle.isBenignPath(pathOf(victim.request))) continue;
                tests++;

                // Manipulated: A requests B's object (B's id, A's session).
                if (limiter != null) limiter.acquire();
                IHttpRequestResponse manip = safeReplay(victim.request, aSess);
                // Use the oracle verdict (folds in 401/403=DENIED, 3xx-redirect=DENIED, 200-login-page=DENIED)
                // instead of a bare 200, so a silently-expired attacker session redirected to /login is not a hit.
                if (manip == null || oracle.verdict(manip.getResponse()) != AuthMatrix.Verdict.GRANTED) {
                    // An AUTHORIZATION denial (403/404) is evidence too: the application told this caller and
                    // the object's owner apart. (An auth failure / dead session is not — see AccessOracle.)
                    if (manip != null && oracle.isAuthorizationDenial(manip.getResponse())) {
                        evidence.record(victim.role, victim.accessKey(), attacker, false);
                    }
                    continue;
                }
                String manipBody = bodyOf(manip);
                // A binary/image payload or a WAF/block page is never cross-owner object data.
                String manipCt = manip.getResponse() == null ? "" : Signals.contentTypeOf(
                        String.join("\n", helpers.analyzeResponse(manip.getResponse()).getHeaders()));
                // Only skip IMAGE/MEDIA (charts/avatars) — a PDF/ZIP/octet-stream export CAN be sensitive
                // cross-owner data, so it must stay in scope for the BOLA check.
                if (Signals.isImageOrMediaType(manipCt) || Signals.looksLikeBlockPage(manipBody)) continue;

                // ── WRITE-IDOR / mutating BOLA ──────────────────────────────────────────────────────
                // For a mutating request the response body is a confirmation, not the object, so the read
                // body-comparison oracle below does not apply. Use a STATUS oracle: the attacker was GRANTED
                // (2xx) replaying the VICTIM's own request (the body the owner already sent); confirm the id
                // MATTERS by checking the SAME request with an INVALID id is DENIED. GRANTED-on-foreign +
                // DENIED-on-invalid = the attacker can WRITE another owner's object.
                // (Only idempotent PUT/PATCH take this path; DELETE is never replayed at all.)
                String method = methodOf(victim.request);
                if (burp.scan.MethodPolicy.isIdempotentWrite(method)) {
                    // The status oracle is only as good as its control, so the control must be PROVEN: built,
                    // answered, and DENIED by the application itself (not by a WAF block page). Anything less
                    // — no control could be built, it failed, or it timed out — is NOT a confirmation.
                    boolean controlRan = false, controlDenied = false;
                    byte[] invW = withInvalidId(victim);
                    if (invW != null) {
                        if (limiter != null) limiter.acquire();
                        IHttpRequestResponse negW = safeReplay(
                                new SyntheticHttpRequestResponse(invW, victim.request.getHttpService()), aSess);
                        if (negW != null && negW.getResponse() != null) {
                            controlRan = true;
                            controlDenied = oracle.verdict(negW.getResponse()) != AuthMatrix.Verdict.GRANTED
                                    && !Signals.looksLikeBlockPage(bodyOf(negW));
                        }
                    }
                    if (controlRan && !controlDenied) {
                        if (l != null) l.onStageProgress(DetectionStage.EXECUTE,
                                "Write-IDOR atlandı (uç id'yi yok sayıyor): " + method + " " + victim.type + ":" + victim.id);
                        continue;
                    }
                    boolean proven = controlRan && controlDenied;
                    Finding wf = new Finding("Write-IDOR / BOLA (" + method + ")", proven ? "Critical" : "High",
                            proven ? 0.9 : 0.5,
                            I18n.t("f.sat.writeidor.desc", attacker, method, victim.type + ":" + victim.id, victim.role),
                            "", I18n.t("f.sat.writeidor.ev", attacker, victim.role, method, victim.type + ":" + victim.id, reqLine(victim.request)),
                            I18n.t("f.sat.writeidor.exp"),
                            I18n.t("f.sat.writeidor.rem"));
                    wf.setHttpRequest(reqLine(victim.request));
                    try { wf.setAffectedUrl(helpers.analyzeRequest(victim.request).getUrl().toString()); } catch (Exception ignore) {}
                    wf.setHttpResponse(manipBody);
                    if (proven) {
                        wf.setOracleVerdict(burp.Finding.OracleVerdict.CONFIRMED);
                        wf.markDeterministicProof(); // victim write granted while the invalid-id control was denied
                    } else {
                        // 2xx on the victim's write with NO usable control: a lead, not a proof.
                        wf.setOracleVerdict(burp.Finding.OracleVerdict.INCONCLUSIVE);
                        wf.setNeedsReview(true);
                        note(wf, I18n.t("f.sat.writeidor.nocontrol"));
                    }
                    note(wf, I18n.t("f.sat.writeidor.note"));
                    attachRepro(wf, victim, manip, null, attacker);
                    evidence.record(victim.role, victim.accessKey(), attacker, true);
                    hits.add(new Hit(attacker, victim, wf, true, "", manipBody, "", false));
                    continue; // handled as write-IDOR; skip the read body-comparison path below
                }
                // ────────────────────────────────────────────────────────────────────────────────────

                // Public/shared-resource discriminator: fetch the SAME victim object with NO session at all
                // (every credential stripped). If an anonymous caller ALSO gets a real GRANTED 200 with an
                // equivalent body, the object is public/shared (a shop product, a public page) — the ownership
                // model only recorded it as "owned by B" because B happened to view it. Reaching it
                // cross-session is NOT a violation. Only probe safe (GET) reads.
                if (isGet(victim.request)) {
                    byte[] anonReq = OwnershipOracle.stripAuthHeaders(helpers, victim.request.getRequest());
                    if (anonReq != null) {
                        if (limiter != null) limiter.acquire();
                        IHttpRequestResponse anon = safeSend(anonReq, victim.request.getHttpService());
                        if (anon != null && oracle.verdict(anon.getResponse()) == AuthMatrix.Verdict.GRANTED
                                && OwnershipOracle.bodiesEquivalent(manipBody, bodyOf(anon))) {
                            if (l != null) l.onStageProgress(DetectionStage.EXECUTE,
                                    "BOLA atlandı (genel/paylaşılan kaynak): " + victim.type + ":" + victim.id);
                            continue; // public/shared resource → not cross-owner access
                        }
                    }
                }

                // Negative control: same endpoint AS A but with a definitely-invalid id.
                String negBody = "";
                IHttpRequestResponse neg = null;
                byte[] inv = withInvalidId(victim);
                if (inv != null) {
                    if (limiter != null) limiter.acquire();
                    neg = safeReplay(
                            new SyntheticHttpRequestResponse(inv, victim.request.getHttpService()), aSess);
                    negBody = bodyOf(neg);
                }

                // Baseline: A's own object of the same type, on the same endpoint when A has one (reference shape).
                String baseBody = "";
                AccessModel.OwnedObject own = model.ownObjectOfType(attacker, victim.type, victim.endpoint);
                if (own != null && own.request.getResponse() != null) baseBody = bodyBytes(own.request.getResponse());

                // The attacker got a GRANTED response to the VICTIM's object. It must be a real body AND
                // distinct from the invalid-id negative control AND from the attacker's own object of that
                // type: id-ignoring endpoints (same body for any id) and "returns my own data" are NOT vulns.
                if (manipBody.trim().isEmpty()
                        || norm(manipBody).equals(norm(negBody))
                        || norm(manipBody).equals(norm(baseBody))) {
                    continue; // indistinguishable from control / own data → not a cross-owner hit
                }

                // The attacker's body is equivalent to the OWNER's OWN recorded view of this exact object, yet
                // differs from the attacker's own object — the attacker is seeing precisely this object.
                String ownerBody = (victim.request.getResponse() != null)
                        ? bodyBytes(victim.request.getResponse()) : "";
                boolean ownerMatch = !ownerBody.trim().isEmpty()
                        && OwnershipOracle.bodiesEquivalent(manipBody, ownerBody)
                        && !OwnershipOracle.bodiesEquivalent(manipBody, baseBody);

                Finding f = new Finding("BOLA (Ground-Truth)", "High", 0.9,
                        I18n.t("f.sat.bola.desc", attacker, victim.type + ":" + victim.id, victim.role),
                        "", I18n.t("f.sat.bola.ev", attacker, victim.role, victim.type + ":" + victim.id, reqLine(victim.request)),
                        I18n.t("f.sat.bola.exp"),
                        I18n.t("f.sat.bola.rem"));
                f.setHttpRequest(reqLine(victim.request));
                try { f.setAffectedUrl(helpers.analyzeRequest(victim.request).getUrl().toString()); } catch (Exception ignore) {}
                f.setHttpResponse(manipBody);
                if (!negBody.isEmpty()) f.setControlResponse(negBody);
                attachRepro(f, victim, manip, neg, attacker);
                evidence.record(victim.role, victim.accessKey(), attacker, true);
                hits.add(new Hit(attacker, victim, f, false, baseBody, manipBody, negBody, ownerMatch));
            }
        }

        finalizeHits(hits, evidence, ai, findings, l);
        if (capped && stdout != null) stdout.println("[BOLA] test cap reached (" + MAX_TESTS + ")");
        return findings;
    }

    /**
     * Turn the collected GRANTED results into findings.
     *   • attacker and owner PROVEN distinct → a confirmed cross-owner finding per object (AI may still refine);
     *   • not proven → the pair may be ONE account seen twice. Its results are folded into a single
     *     needs-review finding that says exactly that, instead of N "confirmed" findings about an account
     *     reading its own data.
     */
    private void finalizeHits(List<Hit> hits, Evidence evidence, AIFalsePositiveFilter ai,
                              List<Finding> findings, StageListener l) {
        Map<String, List<Hit>> unprovenByPair = new java.util.LinkedHashMap<>();
        for (Hit h : hits) {
            String proof = evidence.proof(h.attacker, h.victim.role, h.victim.accessKey());
            if (proof == null) {
                String pair = h.attacker + "→" + h.victim.role;
                List<Hit> list = unprovenByPair.get(pair);
                if (list == null) { list = new ArrayList<>(); unprovenByPair.put(pair, list); }
                list.add(h);
                continue;
            }
            Finding f = h.finding;
            note(f, I18n.t("f.sat.distinct." + proof.split(":")[0],
                    h.attacker, h.victim.role, proof.contains(":") ? proof.substring(proof.indexOf(':') + 1) : ""));
            if (!h.write) {
                // Cross-owner access proven by ground truth → CONFIRMED. The AI below is only a refinement: it
                // may DOWNGRADE on an active refutation, but an unavailable AI never weakens a proven hit.
                f.setOracleVerdict(burp.Finding.OracleVerdict.CONFIRMED);
                f.markDeterministicProof(); // attacker and owner proven distinct by ground truth
                if (h.ownerMatch) {
                    f.setConfidence(Math.max(f.getConfidence(), 0.95));
                    note(f, I18n.t("f.sat.ownermatch"));
                }
                if (ai != null) {
                    AIFalsePositiveFilter.ValidationResult r = ai.judgeAccessControlConsensus(
                            "BOLA (Ground-Truth)",
                            "attacker '" + h.attacker + "' replayed victim '" + h.victim.role + "' object "
                                    + h.victim.type + ":" + h.victim.id + " with the attacker's own session",
                            h.baseBody, h.manipBody, h.negBody, null);
                    String why = (r.reasoning == null) ? "" : r.reasoning;
                    if (!r.verificationUnavailable && !r.isValidVulnerability) {
                        f.setFalsePositive(true);
                        f.setOracleVerdict(burp.Finding.OracleVerdict.REFUTED);
                        if (r.confidence > 0) f.setConfidence(Math.min(f.getConfidence(), r.confidence));
                        note(f, "AI: olası FALSE POSITIVE — " + why);
                    } else if (r.verificationUnavailable) {
                        note(f, "AI doğrulanamadı — bulgu ground-truth (çapraz-sahip) deterministik kanıta dayanıyor, doğrudan işaretlendi.");
                    } else {
                        if (r.confidence > 0) f.setConfidence(Math.max(f.getConfidence(), r.confidence));
                        note(f, "AI doğrulaması (ground-truth BOLA): " + why);
                    }
                } else {
                    note(f, "AI yok — ground-truth (çapraz-sahip) deterministik kanıt; doğrudan işaretlendi.");
                }
            }
            findings.add(f);
            if (l != null) l.onStageProgress(DetectionStage.EXECUTE,
                    (h.write ? "⚠ Write-IDOR: " : "BOLA: ") + h.attacker + " → " + h.victim.role + " "
                            + h.victim.type + ":" + h.victim.id + " (" + (f.isFalsePositive() ? "FP" : "HIT") + ")");
        }

        for (Map.Entry<String, List<Hit>> e : unprovenByPair.entrySet()) {
            List<Hit> list = e.getValue();
            Hit rep = list.get(0);
            Finding f = rep.finding;
            f.setOracleVerdict(burp.Finding.OracleVerdict.INCONCLUSIVE);
            f.setNeedsReview(true);
            f.setConfidence(Math.min(f.getConfidence(), 0.5));
            note(f, I18n.t("f.sat.sameaccount", rep.attacker, rep.victim.role, list.size()));
            findings.add(f);
            if (l != null) l.onStageProgress(DetectionStage.EXECUTE,
                    "BOLA? " + rep.attacker + " → " + rep.victim.role + ": " + list.size()
                            + " nesneye erişti ama iki kimliğin FARKLI hesap olduğu kanıtlanamadı → incele");
        }
    }

    /**
     * Attach the replayable proof trail to a cross-owner finding: the OWNER's own request and response as
     * recorded, the same request replayed under the attacker's session, and the invalid-id control. A record
     * of what was already sent — nothing is re-sent here. Best-effort.
     */
    private void attachRepro(Finding f, AccessModel.OwnedObject victim, IHttpRequestResponse manip,
                             IHttpRequestResponse control, String attacker) {
        try {
            IHttpService svc = victim.request.getHttpService();
            if (svc == null) return;
            String host = svc.getHost();
            int port = svc.getPort();
            boolean https = "https".equalsIgnoreCase(svc.getProtocol());
            String object = victim.type + ":" + victim.id;
            if (victim.request.getRequest() != null) {
                f.addReproStep(burp.report.ReproStep.victim(victim.request.getRequest(),
                        victim.request.getResponse(), host, port, https, victim.role + " · " + object));
            }
            if (manip != null && manip.getRequest() != null) {
                f.addReproStep(burp.report.ReproStep.attack(manip.getRequest(), manip.getResponse(),
                        host, port, https, attacker + " · " + object));
            }
            if (control != null && control.getRequest() != null) {
                f.addReproStep(burp.report.ReproStep.control(control.getRequest(), control.getResponse(),
                        host, port, https, INVALID_ID));
            }
        } catch (Exception ignore) {
            // a finding is still valid without its bundle
        }
    }

    /** Owner-identity tokens (e-mails, customer / account / user ids …) found in an identity's own objects. */
    private java.util.Set<String> identityTokensOf(List<AccessModel.OwnedObject> owned) {
        java.util.Set<String> out = new java.util.HashSet<>();
        int n = 0;
        for (AccessModel.OwnedObject o : owned) {
            if (n++ >= 25) break; // bounded: a sample is enough to characterise an identity
            try {
                if (o.request != null && o.request.getResponse() != null) {
                    out.addAll(OwnershipOracle.ownerTokens(bodyBytes(o.request.getResponse())));
                }
            } catch (Exception ignore) {
            }
        }
        return out;
    }

    /**
     * What is known about whether two identities are different accounts. Pure — unit-tested.
     *
     * <p>A GRANTED result for attacker X on an object recorded under owner H is a cross-owner access only if
     * X is not H. That holds when ANY of these is true:
     * <ol>
     *   <li><b>denied</b> — X received an authorization denial (403/404) on another object of H. The owner is
     *       never refused its own object, so X is someone else;</li>
     *   <li><b>corroborated</b> — another identity Y, known to be a different account from X, was granted the
     *       same object. At most one of them can be the owner, so a non-owner read it;</li>
     *   <li><b>identity</b> — X and H each have objects of their own, and the identity data in them
     *       (e-mail, customer / account / user ids) is disjoint.</li>
     * </ol>
     * Two identities are known to be different accounts when their login-profile usernames differ, or when
     * they received opposite verdicts on the same object.
     */
    static final class Evidence {
        private final Map<String, String> accountKey;
        private final Map<String, java.util.Set<String>> identityTokens = new HashMap<>();
        private final Map<String, Map<String, Boolean>> verdicts = new java.util.LinkedHashMap<>(); // object → attacker → granted
        private final Map<String, String> ownerOf = new HashMap<>();                               // object → owner

        Evidence(Map<String, String> accountKey) {
            this.accountKey = accountKey != null ? accountKey : new HashMap<String, String>();
        }

        void setIdentityTokens(String role, java.util.Set<String> tokens) {
            if (role != null && tokens != null) identityTokens.put(role, tokens);
        }

        void record(String owner, String objectKey, String attacker, boolean granted) {
            String id = owner + "|" + objectKey;
            ownerOf.put(id, owner);
            Map<String, Boolean> m = verdicts.get(id);
            if (m == null) { m = new java.util.LinkedHashMap<>(); verdicts.put(id, m); }
            m.put(attacker, granted);
        }

        boolean distinctAccounts(String x, String y) {
            if (x == null || y == null || x.equals(y)) return false;
            String kx = accountKey.get(x), ky = accountKey.get(y);
            if (kx != null && ky != null && !kx.trim().isEmpty() && !ky.trim().isEmpty()
                    && !kx.trim().equalsIgnoreCase(ky.trim())) {
                return true;
            }
            for (Map<String, Boolean> m : verdicts.values()) {
                Boolean a = m.get(x), b = m.get(y);
                if (a != null && b != null && !a.equals(b)) return true;
            }
            return false;
        }

        /** "denied" | "corroborated:&lt;other identity&gt;" | "identity", or null when distinctness is unproven. */
        String proof(String attacker, String owner, String objectKey) {
            for (Map.Entry<String, Map<String, Boolean>> e : verdicts.entrySet()) {
                if (owner.equals(ownerOf.get(e.getKey())) && Boolean.FALSE.equals(e.getValue().get(attacker))) {
                    return "denied";
                }
            }
            Map<String, Boolean> onThis = verdicts.get(owner + "|" + objectKey);
            if (onThis != null) {
                for (Map.Entry<String, Boolean> e : onThis.entrySet()) {
                    if (Boolean.TRUE.equals(e.getValue()) && !e.getKey().equals(attacker)
                            && distinctAccounts(attacker, e.getKey())) {
                        return "corroborated:" + e.getKey();
                    }
                }
            }
            java.util.Set<String> ta = identityTokens.get(attacker), th = identityTokens.get(owner);
            if (ta != null && th != null && !ta.isEmpty() && !th.isEmpty()
                    && java.util.Collections.disjoint(ta, th)) {
                return "identity";
            }
            return null;
        }
    }

    private IHttpRequestResponse safeReplay(IHttpRequestResponse req, UserSession session) {
        try { return mtester.replayAs(req, session); } catch (Exception e) { return null; }
    }

    /** Send a raw request as-is (used for the anonymous public probe — no session at all). */
    private IHttpRequestResponse safeSend(byte[] request, IHttpService service) {
        try { return callbacks.makeHttpRequest(service, request); } catch (Exception e) { return null; }
    }

    /** Build the same request with the object id replaced by a definitely-invalid value. */
    private byte[] withInvalidId(AccessModel.OwnedObject o) {
        try {
            byte[] req = o.request.getRequest();
            IRequestInfo ri = helpers.analyzeRequest(req);
            if ("param".equals(o.location)) {
                for (IParameter p : ri.getParameters()) {
                    if (!p.getName().equals(o.param)) continue;
                    byte pt = p.getType();
                    if (pt == IParameter.PARAM_URL || pt == IParameter.PARAM_BODY || pt == IParameter.PARAM_COOKIE) {
                        return helpers.updateParameter(req, helpers.buildParameter(o.param, INVALID_ID, pt));
                    }
                    // JSON/XML/multipart body ids (e.g. {"customerId":123}): Burp's updateParameter throws
                    // "Action is not supported for this parameter type", so splice INVALID_ID into the value
                    // range instead. Without this, body-id BOLA had NO negative control and a weaker verdict.
                    byte[] spliced = spliceValue(req, p, INVALID_ID);
                    if (spliced != null) return spliced;
                }
                return null;
            }
            // path
            List<String> headers = ri.getHeaders();
            if (headers.isEmpty()) return null;
            String[] parts = headers.get(0).split(" ");
            if (parts.length < 2) return null;
            String path = parts[1];
            String replaced = path.replaceFirst("/" + Pattern.quote(o.id) + "(/|$|\\?)", "/" + INVALID_ID + "$1");
            if (replaced.equals(path)) return null;
            parts[1] = replaced;
            headers.set(0, String.join(" ", parts));
            byte[] body = Arrays.copyOfRange(req, ri.getBodyOffset(), req.length);
            return helpers.buildHttpMessage(headers, body);
        } catch (Exception e) {
            return null;
        }
    }

    /** Splice a replacement value into a parameter's value range (for JSON/XML/multipart body ids that
     *  Burp's updateParameter rejects). Rebuilds via buildHttpMessage so Content-Length stays correct. */
    private byte[] spliceValue(byte[] req, IParameter p, String value) {
        try {
            int s = p.getValueStart(), e = p.getValueEnd();
            if (s < 0 || e < s || e > req.length) return null;
            byte[] pay = value.getBytes("UTF-8");
            java.io.ByteArrayOutputStream bos = new java.io.ByteArrayOutputStream();
            bos.write(req, 0, s);
            bos.write(pay, 0, pay.length);
            bos.write(req, e, req.length - e);
            byte[] spliced = bos.toByteArray();
            IRequestInfo si = helpers.analyzeRequest(spliced);
            byte[] body = Arrays.copyOfRange(spliced, si.getBodyOffset(), spliced.length);
            return helpers.buildHttpMessage(si.getHeaders(), body);
        } catch (Exception e) {
            return null;
        }
    }

    /** Path of a request, or "" — for benign/pre-auth skipping. */
    private String pathOf(IHttpRequestResponse h) {
        try { return helpers.analyzeRequest(h).getUrl().getPath(); } catch (Exception e) { return ""; }
    }

    /** Normalize a body for comparison: lower-case + strip whitespace only. We KEEP digits — for financial
     *  / PII objects the distinguishing data (account no, IBAN, balance, the id itself) is numeric, and
     *  stripping it would make a real cross-owner body look identical to the attacker's own object. */
    private String norm(String s) {
        return s == null ? "" : s.toLowerCase(java.util.Locale.ROOT).replaceAll("\\s+", "");
    }

    private void note(Finding f, String n) {
        String ex = (f.getExploitation() == null || f.getExploitation().isEmpty()) ? "" : f.getExploitation() + "\n";
        f.setExploitation(ex + n);
    }

    private boolean isGet(IHttpRequestResponse h) {
        try { return "GET".equalsIgnoreCase(helpers.analyzeRequest(h).getMethod()); }
        catch (Exception e) { return false; }
    }

    private String methodOf(IHttpRequestResponse h) {
        try { return helpers.analyzeRequest(h).getMethod(); } catch (Exception e) { return ""; }
    }

    private String reqLine(IHttpRequestResponse h) {
        try {
            IRequestInfo ri = helpers.analyzeRequest(h);
            return ri.getMethod() + " " + ri.getUrl().getPath();
        } catch (Exception e) { return "?"; }
    }

    private int statusOf(IHttpRequestResponse m) {
        try { return (m == null || m.getResponse() == null) ? 0 : helpers.analyzeResponse(m.getResponse()).getStatusCode(); }
        catch (Exception e) { return 0; }
    }

    private String bodyOf(IHttpRequestResponse m) {
        return m == null ? "" : bodyBytes(m.getResponse());
    }

    private String bodyBytes(byte[] resp) {
        try {
            if (resp == null) return "";
            int off = helpers.analyzeResponse(resp).getBodyOffset();
            // 8 KB, like every other body comparison here (2 KB made long server-rendered pages look
            // identical to their control, because the differing data sat past the cut).
            return new String(resp, off, Math.min(8192, Math.max(0, resp.length - off)), "UTF-8");
        } catch (Exception e) {
            return "";
        }
    }
}
