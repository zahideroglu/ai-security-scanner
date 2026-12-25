package burp.chat;

import burp.Finding;
import burp.report.ReproStep;
import org.json.JSONArray;
import org.json.JSONObject;

import java.nio.charset.StandardCharsets;

/**
 * A finding as a saved task keeps it. {@link Finding#toJSON()} is the report format and leaves out what decides
 * whether a finding counts as verified; restored from that, a proven finding and a mere lead would look the same.
 */
final class SavedFinding {

    private SavedFinding() { }

    static JSONObject write(Finding f, Blobs b) {
        JSONObject o = new JSONObject();
        o.put("type", f.getType()).put("severity", f.getSeverity()).put("confidence", f.getConfidence());
        o.putOpt("description", f.getDescription());
        o.putOpt("url", f.getAffectedUrl());
        o.putOpt("evidence", f.getEvidence());
        o.putOpt("exploitation", f.getExploitation());
        o.putOpt("remediation", f.getRemediation());
        o.put("fp", f.isFalsePositive()).put("review", f.isNeedsReview()).put("needsAi", f.needsAiConfirmation());
        o.put("oracle", f.getOracleVerdict().name()).put("proof", f.isDeterministicProofRecorded());
        o.put("cvss", f.getCvssScore()).putOpt("priority", f.getPriority());
        o.put("dbId", f.getDbId());
        o.put("retest", f.getRetestStatus().name()).put("retestDetail", f.getRetestDetail()).put("retestAt", f.getRetestAtMs());
        o.put("steps", new JSONArray(f.getVerificationSteps()));
        o.putOpt("req", text(b, f.getHttpRequest()));
        o.putOpt("resp", text(b, f.getHttpResponse()));
        o.putOpt("base", text(b, f.getBaselineResponse()));
        o.putOpt("control", text(b, f.getControlResponse()));
        JSONArray repro = new JSONArray();
        for (ReproStep s : f.getReproSteps()) {
            repro.put(new JSONObject().put("role", s.getRole().name()).put("detail", s.getDetail())
                    .put("host", s.getHost()).put("port", s.getPort()).put("https", s.isHttps())
                    .putOpt("req", b.put(s.getRequest())).putOpt("resp", b.put(s.getResponse())));
        }
        return o.put("repro", repro);
    }

    static Finding read(JSONObject o, Blobs b) {
        Finding f = new Finding(o.getString("type"), o.getString("severity"), o.getDouble("confidence"),
                o.optString("description", null), o.optString("url", null), o.optString("evidence", null),
                o.optString("exploitation", null), o.optString("remediation", null));
        f.setFalsePositive(o.optBoolean("fp"));
        f.setNeedsReview(o.optBoolean("review", true));
        f.setNeedsAiConfirmation(o.optBoolean("needsAi"));
        f.setOracleVerdict(Finding.OracleVerdict.valueOf(o.optString("oracle", "INCONCLUSIVE")));
        if (o.optBoolean("proof")) f.markDeterministicProof();
        f.setCvssScore(o.optDouble("cvss", f.getCvssScore()));
        f.setPriority(o.optString("priority", f.getPriority()));
        f.setDbId(o.optInt("dbId", -1));
        f.setRetestStatus(Finding.RetestStatus.valueOf(o.optString("retest", "NOT_TESTED")));
        f.setRetestDetail(o.optString("retestDetail", ""));
        f.setRetestAtMs(o.optLong("retestAt"));
        JSONArray steps = o.optJSONArray("steps");
        for (int i = 0; steps != null && i < steps.length(); i++) f.addVerificationStep(steps.getString(i));
        f.setHttpRequest(text(b.get(o.optString("req"))));
        f.setHttpResponse(text(b.get(o.optString("resp"))));
        f.setBaselineResponse(text(b.get(o.optString("base"))));
        f.setControlResponse(text(b.get(o.optString("control"))));
        JSONArray repro = o.optJSONArray("repro");
        for (int i = 0; repro != null && i < repro.length(); i++) {
            JSONObject s = repro.getJSONObject(i);
            byte[] req = b.get(s.optString("req"));
            if (req == null) continue; // did not fit: a step without its request cannot be repeated
            f.addReproStep(new ReproStep(ReproStep.Role.valueOf(s.getString("role")), s.optString("detail"), req,
                    b.get(s.optString("resp")), s.getString("host"), s.getInt("port"), s.getBoolean("https")));
        }
        return f;
    }

    private static String text(Blobs b, String s) { return s == null ? null : b.put(s.getBytes(StandardCharsets.UTF_8)); }

    private static String text(byte[] b) { return b == null ? null : new String(b, StandardCharsets.UTF_8); }
}
