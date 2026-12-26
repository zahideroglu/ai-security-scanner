package burp.chat;

import burp.Finding;
import org.json.JSONObject;

/** One item of a conversation as the user sees it. Immutable: a change is a new Entry with the same id. */
public final class Entry {

    public enum Kind {
        /** The user's message. */
        USER,
        /** What the agent says. */
        AGENT,
        /** A tool call: {@link #title} is what it does, {@link #text} its outcome. */
        TOOL,
        /** A call waiting for (or answered by) the user; {@link #detail} is exactly what would be sent. */
        APPROVAL,
        /** A finding the agent filed. */
        FINDING,
        /** Something about the conversation itself: stopped, model unreachable, goal reached. */
        NOTICE
    }

    public enum State { NONE, RUNNING, OK, FAILED, WAITING, APPROVED, REJECTED, CANCELLED }

    public final long id;
    public final Kind kind;
    public final State state;
    /** Tool name for TOOL and APPROVAL; empty otherwise. */
    public final String tool;
    public final String title;
    public final String text;
    public final String detail;
    public final ChatTool.Risk risk;
    /** APPROVAL: "approve for this task" may be offered. */
    public final boolean rememberable;
    public final byte[] request;
    public final byte[] response;
    public final Finding finding;
    public final long at;

    Entry(long id, Kind kind, State state, String tool, String title, String text, String detail,
          ChatTool.Risk risk, boolean rememberable, byte[] request, byte[] response, Finding finding, long at) {
        this.id = id;
        this.kind = kind;
        this.state = state;
        this.tool = tool == null ? "" : tool;
        this.title = title == null ? "" : title;
        this.text = text == null ? "" : text;
        this.detail = detail == null ? "" : detail;
        this.risk = risk;
        this.rememberable = rememberable;
        this.request = request;
        this.response = response;
        this.finding = finding;
        this.at = at;
    }

    Entry with(State s, String newText) {
        return new Entry(id, kind, s, tool, title, newText, detail, risk, rememberable, request, response, finding, at);
    }

    Entry withExchange(State s, String newText, byte[] req, byte[] resp) {
        return new Entry(id, kind, s, tool, title, newText, detail, risk, rememberable, req, resp, finding, at);
    }

    JSONObject save(Blobs b) {
        JSONObject o = new JSONObject().put("id", id).put("kind", kind.name()).put("state", state.name()).put("tool", tool)
                .put("title", title).put("text", text).put("detail", detail).put("rememberable", rememberable).put("at", at);
        if (risk != null) o.put("risk", risk.name());
        // A request without its response would look unanswered, so either both fit or neither is kept.
        String resp = b.put(response);
        if (response == null || resp != null) {
            String req = b.put(request);
            if (req != null) o.put("req", req).putOpt("resp", resp);
        }
        if (finding != null) o.put("finding", SavedFinding.write(finding, b));
        return o;
    }

    static Entry load(JSONObject o, Blobs b) {
        return new Entry(o.getLong("id"), Kind.valueOf(o.getString("kind")), State.valueOf(o.getString("state")),
                o.optString("tool"), o.optString("title"), o.optString("text"), o.optString("detail"),
                o.has("risk") ? ChatTool.Risk.valueOf(o.getString("risk")) : null, o.optBoolean("rememberable"),
                b.get(o.optString("req")), b.get(o.optString("resp")),
                o.has("finding") ? SavedFinding.read(o.getJSONObject("finding"), b) : null, o.optLong("at"));
    }
}
