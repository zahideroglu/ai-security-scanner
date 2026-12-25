package burp.authz;

import burp.IHttpRequestResponse;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Ground-truth object-ownership model: which concrete objects each identity is
 * known to own/access (observed returning HTTP 200 for that identity). This is the
 * basis for PROVABLE BOLA: "object O belongs to identity B, yet identity A can
 * access it." Built by {@link AccessModelBuilder}; consumed by {@link ScenarioAccessTester}.
 *
 * @author Zahid Eroglu
 */
public class AccessModel {

    /** One object an identity is known to own/access. */
    public static class OwnedObject {
        public final String role;     // owning identity
        public final String type;     // object type (path segment / id-param name)
        public final String id;       // the object identifier value
        public final String location; // "path" | "param"
        public final String param;    // path segment value or parameter name
        public final IHttpRequestResponse request; // the request that accessed it (carries the endpoint)
        /** The endpoint the object was reached through, ids replaced: "GET /api/accounts/{id}/transactions". */
        public final String endpoint;

        public OwnedObject(String role, String type, String id, String location, String param,
                           IHttpRequestResponse request) {
            this(role, type, id, location, param, request, "");
        }

        public OwnedObject(String role, String type, String id, String location, String param,
                           IHttpRequestResponse request, String endpoint) {
            this.role = role; this.type = type; this.id = id;
            this.location = location; this.param = param; this.request = request;
            this.endpoint = endpoint == null ? "" : endpoint;
        }

        /** The object: its type and id, whichever endpoint it was seen on. */
        public String key() { return type.toLowerCase(java.util.Locale.ROOT) + "|" + id; }

        /** The object as reached through one endpoint. An application checks ownership per endpoint. */
        public String accessKey() { return key() + "@" + endpoint; }
    }

    /** How many different endpoints are kept (and so tested) for one object. */
    public static final int MAX_ENDPOINTS_PER_OBJECT = 4;

    public final Map<String, List<OwnedObject>> ownedByRole = new LinkedHashMap<>();
    public final List<String> roles = new ArrayList<>();
    private final Set<String> seen = new HashSet<>();
    private final Map<String, Integer> endpointsPerObject = new HashMap<>();

    /**
     * Record an owned object as reached through one endpoint. The same object on another endpoint (a
     * sub-resource such as {@code /accounts/{id}/transactions}) is kept as well, up to
     * {@link #MAX_ENDPOINTS_PER_OBJECT}: every endpoint has its own ownership check to get wrong. Keeping
     * only the first request seen for an object meant a sub-resource was never tested.
     */
    public void add(OwnedObject o) {
        if (o == null || o.id == null || o.id.isEmpty()) return;
        String object = o.role + "|" + o.key();
        if (!seen.add(object + "@" + o.endpoint)) return;
        Integer n = endpointsPerObject.get(object);
        if (n != null && n >= MAX_ENDPOINTS_PER_OBJECT) return;
        endpointsPerObject.put(object, n == null ? 1 : n + 1);
        List<OwnedObject> list = ownedByRole.get(o.role);
        if (list == null) { list = new ArrayList<>(); ownedByRole.put(o.role, list); }
        list.add(o);
        if (!roles.contains(o.role)) roles.add(o.role);
    }

    public List<OwnedObject> ownedBy(String role) {
        List<OwnedObject> l = ownedByRole.get(role);
        return l != null ? l : Collections.<OwnedObject>emptyList();
    }

    /** Objects owned by OTHER identities (the cross-owner BOLA targets for {@code role}). */
    public List<OwnedObject> objectsNotOwnedBy(String role) {
        Set<String> mine = new HashSet<>();
        for (OwnedObject o : ownedBy(role)) mine.add(o.key());
        List<OwnedObject> out = new ArrayList<>();
        for (Map.Entry<String, List<OwnedObject>> e : ownedByRole.entrySet()) {
            if (e.getKey().equals(role)) continue;
            for (OwnedObject o : e.getValue()) if (!mine.contains(o.key())) out.add(o);
        }
        return out;
    }

    /** Attacker's own object of the same type (a baseline reference), or null. */
    public OwnedObject ownObjectOfType(String role, String type) {
        for (OwnedObject o : ownedBy(role)) {
            if (o.type.equalsIgnoreCase(type)) return o;
        }
        return null;
    }

    /**
     * As {@link #ownObjectOfType(String, String)}, preferring one reached through {@code endpoint}: the
     * caller's own account transactions are the reference for someone else's account transactions, not the
     * caller's own account details.
     */
    public OwnedObject ownObjectOfType(String role, String type, String endpoint) {
        if (endpoint != null && !endpoint.isEmpty()) {
            for (OwnedObject o : ownedBy(role)) {
                if (o.type.equalsIgnoreCase(type) && endpoint.equals(o.endpoint)) return o;
            }
        }
        return ownObjectOfType(role, type);
    }

    /** Distinct objects still in the model (an object reached through several endpoints counts once). */
    public int totalObjects() {
        Set<String> objects = new HashSet<>();
        for (List<OwnedObject> l : ownedByRole.values()) {
            for (OwnedObject o : l) objects.add(o.role + "|" + o.key());
        }
        return objects.size();
    }

    public String summary() {
        StringBuilder sb = new StringBuilder("ACCESS MODEL (ground-truth ownership):\n");
        for (String role : roles) {
            sb.append("  ").append(role).append(": ");
            Set<String> labels = new LinkedHashSet<>();
            for (OwnedObject o : ownedBy(role)) labels.add(o.type + ":" + o.id);
            int shown = 0;
            for (String label : labels) {
                if (shown++ >= 8) break;
                sb.append(label).append(" ");
            }
            if (labels.size() > 8) sb.append("… (+").append(labels.size() - 8).append(")");
            sb.append("\n");
        }
        return sb.toString();
    }
}
