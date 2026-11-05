#include "gui.h"

static char *escape_json_string(const char *src) {
    GString *str = g_string_new("");
    for (const char *p = src ? src : ""; *p; p++) {
        switch (*p) {
            case '\\': g_string_append(str, "\\\\"); break;
            case '"': g_string_append(str, "\\\""); break;
            case '\n': g_string_append(str, "\\n"); break;
            case '\r': g_string_append(str, "\\r"); break;
            case '\t': g_string_append(str, "\\t"); break;
            default:
                if ((unsigned char)*p < 0x20) g_string_append_printf(str, "\\u%04x", (unsigned char)*p);
                else g_string_append_c(str, *p);
        }
    }
    return g_string_free(str, FALSE);
}

// returns NULL if the key is missing, its value is not a string, or the string is unterminated
char *extract_sub_json_str(const char *json, const char *key) {
    char *needle = g_strdup_printf("\"%s\"", key);
    const char *k = strstr(json, needle);
    const char *v = k ? strchr(k + strlen(needle), ':') : NULL;
    g_free(needle);
    if (!v) return NULL;
    v++;
    while (*v == ' ' || *v == '\t' || *v == '\n' || *v == '\r') v++;
    if (*v != '"') return NULL;
    v++;

    GString *out = g_string_new("");
    while (*v && *v != '"') {
        if (*v == '\\' && v[1]) {
            v++;
            g_string_append_c(out, *v == 'n' ? '\n' : *v == 'r' ? '\r' : *v == 't' ? '\t' : *v);
        } else {
            g_string_append_c(out, *v);
        }
        v++;
    }
    if (*v != '"') { g_string_free(out, TRUE); return NULL; }
    return g_string_free(out, FALSE);
}

static bool json_has_key(const char *json, const char *key) {
    char *needle = g_strdup_printf("\"%s\"", key);
    bool found = strstr(json, needle) != NULL;
    g_free(needle);
    return found;
}

static bool json_bool(const char *json, const char *key, bool def) {
    if (!json_has_key(json, key)) return def;
    char *needle = g_strdup_printf("\"%s\"", key);
    const char *colon = strchr(strstr(json, needle) + strlen(needle), ':');
    g_free(needle);
    if (!colon) return def;
    colon++;
    while (*colon == ' ' || *colon == '\t' || *colon == '\n' || *colon == '\r') colon++;
    return strncmp(colon, "true", 4) == 0;
}

// '}' closing the object that starts at p, skipping braces inside strings
static const char *object_end(const char *p) {
    bool in_str = false;
    for (p++; *p; p++) {
        if (in_str) {
            if (*p == '\\' && p[1]) p++;
            else if (*p == '"') in_str = false;
        } else if (*p == '"') {
            in_str = true;
        } else if (*p == '}') {
            return p;
        }
    }
    return NULL;
}

static char *first_str(const char *obj, const char *key, const char *alt) {
    char *s = extract_sub_json_str(obj, key);
    return s ? s : extract_sub_json_str(obj, alt);
}

static bool name_is(const char *s, const char *want) {
    return s && g_ascii_strcasecmp(s, want) == 0;
}

// accepts our keys and the macOS ones. unknown action strings (macOS stores a proxy id) mean PROXY
int rules_from_json(const char *json, RuleImportCb cb, void *ud) {
    int count = 0;
    for (const char *cur = json; (cur = strchr(cur, '{')) != NULL; ) {
        const char *end = object_end(cur);
        if (!end) break;
        char *obj = g_strndup(cur, end - cur + 1);
        cur = end + 1;

        RuleData r = {0};
        r.name = extract_sub_json_str(obj, "name");
        r.localhost = json_bool(obj, "localhostViaProxy", false);
        r.process_name = extract_sub_json_str(obj, "processNames");
        r.target_hosts = extract_sub_json_str(obj, "targetHosts");
        r.target_ports = extract_sub_json_str(obj, "targetPorts");
        char *proto = first_str(obj, "protocol", "ruleProtocol");
        char *act = first_str(obj, "action", "ruleAction");
        r.proxy_name = extract_sub_json_str(obj, "proxy");
        r.enabled = json_bool(obj, "enabled", true);
        if (!r.target_hosts) r.target_hosts = g_strdup("*");
        if (!r.target_ports) r.target_ports = g_strdup("*");
        r.protocol = name_is(proto, "TCP") ? RULE_PROTOCOL_TCP : name_is(proto, "UDP") ? RULE_PROTOCOL_UDP : RULE_PROTOCOL_BOTH;
        r.action = name_is(act, "DIRECT") ? RULE_ACTION_DIRECT : name_is(act, "BLOCK") ? RULE_ACTION_BLOCK : RULE_ACTION_PROXY;

        cb(&r, ++count, ud);

        g_free(r.name); g_free(r.process_name); g_free(r.target_hosts); g_free(r.target_ports); g_free(r.proxy_name);
        g_free(proto); g_free(act); g_free(obj);
    }
    return count;
}

char *rules_to_json(GList *rules, bool only_selected) {
    GString *out = g_string_new("[\n");
    bool first = true;
    for (GList *l = rules; l != NULL; l = l->next) {
        RuleData *r = (RuleData *)l->data;
        if (only_selected && !r->selected) continue;
        char *proc = escape_json_string(r->process_name);
        char *host = escape_json_string(r->target_hosts);
        char *port = escape_json_string(r->target_ports);
        char *pxy = escape_json_string(r->action == RULE_ACTION_PROXY ? r->proxy_name : NULL);
        const char *proto = r->protocol == RULE_PROTOCOL_TCP ? "TCP" : r->protocol == RULE_PROTOCOL_UDP ? "UDP" : "BOTH";
        const char *act = r->action == RULE_ACTION_PROXY ? "PROXY" : r->action == RULE_ACTION_DIRECT ? "DIRECT" : "BLOCK";
        char *nm = escape_json_string(r->name);
        g_string_append_printf(out, "%s  {\n    \"name\": \"%s\",\n    \"localhostViaProxy\": %s,\n    \"processNames\": \"%s\",\n    \"targetHosts\": \"%s\",\n    \"targetPorts\": \"%s\",\n"
            "    \"protocol\": \"%s\",\n    \"ruleProtocol\": \"%s\",\n    \"action\": \"%s\",\n    \"ruleAction\": \"%s\",\n"
            "    \"proxy\": \"%s\",\n    \"enabled\": %s\n  }",
            first ? "" : ",\n", nm, r->localhost && r->action == RULE_ACTION_PROXY ? "true" : "false", proc, host, port, proto, proto, act, act, pxy, r->enabled ? "true" : "false");
        g_free(nm);
        g_free(proc); g_free(host); g_free(port); g_free(pxy);
        first = false;
    }
    g_string_append(out, "\n]\n");
    return g_string_free(out, FALSE);
}


static const char* ppx_tag(const char* start, const char* end, const char* tag,
                           const char** as, const char** ae, const char** is, const char** ie)
{
    char open_tag[64];
    snprintf(open_tag, sizeof(open_tag), "<%s", tag);
    const char* cur = start;
    size_t tlen = strlen(open_tag);
    while (cur < end) {
        const char* p = cur;
        while (p + tlen <= end && memcmp(p, open_tag, tlen) != 0) p++;
        if (p + tlen > end) return NULL;
        const char* body = p + tlen;
        if (body < end && (*body == ' ' || *body == '\t' || *body == '\r' || *body == '\n' || *body == '>' || *body == '/')) {
            const char* cb = body;
            while (cb < end && *cb != '>') cb++;
            if (cb >= end) return NULL;
            *as = body;
            *ae = cb;
            if (cb > body && *(cb - 1) == '/') {
                *ae = cb - 1;
                *is = cb; *ie = cb;
                return cb + 1;
            }
            *is = cb + 1;
            char close_tag[64];
            snprintf(close_tag, sizeof(close_tag), "</%s>", tag);
            size_t clen = strlen(close_tag);
            const char* ep = *is;
            while (ep + clen <= end && memcmp(ep, close_tag, clen) != 0) ep++;
            if (ep + clen > end) { *ie = end; return end; }
            *ie = ep;
            return ep + clen;
        }
        cur = p + 1;
    }
    return NULL;
}

static int ppx_attr(const char* as, const char* ae, const char* attr, char* out, size_t out_sz)
{
    if (!as || !ae || as >= ae) return 0;
    char key[64];
    snprintf(key, sizeof(key), "%s=\"", attr);
    size_t klen = strlen(key);
    const char* p = as;
    while (p + klen <= ae && memcmp(p, key, klen) != 0) p++;
    if (p + klen > ae) return 0;
    p += klen;
    const char* q = p;
    while (q < ae && *q != '"') q++;
    size_t len = (size_t)(q - p);
    if (len >= out_sz) len = out_sz - 1;
    memcpy(out, p, len);
    out[len] = '\0';
    return 1;
}

static int ppx_child(const char* start, const char* end, const char* tag, char* out, size_t out_sz)
{
    out[0] = '\0';
    const char *as, *ae, *is, *ie;
    if (!ppx_tag(start, end, tag, &as, &ae, &is, &ie)) return 0;
    while (is < ie && ((unsigned char)*is <= ' ')) is++;
    while (ie > is && ((unsigned char)*(ie - 1) <= ' ')) ie--;
    size_t len = (size_t)(ie - is);
    if (len >= out_sz) len = out_sz - 1;
    memcpy(out, is, len);
    out[len] = '\0';
    return 1;
}

int rules_from_xml(const char *xml, RuleImportCb cb, void *ud) {
    int count = 0;
    const char *end = xml + strlen(xml);
    const char *p = xml;
    const char *ras, *rae, *is, *ie;
    while (p < end && (p = ppx_tag(p, end, "Rule", &ras, &rae, &is, &ie))) {
        char enabled_str[16] = "true", name_str[128] = "", apps_str[4096] = "";
        char targets_str[8192] = "", ports_str[128] = "";
        char act_type[32] = "", act_val[32] = "";

        ppx_attr(ras, rae, "enabled", enabled_str, sizeof(enabled_str));
        ppx_child(is, ie, "Name", name_str, sizeof(name_str));
        ppx_child(is, ie, "Applications", apps_str, sizeof(apps_str));
        ppx_child(is, ie, "Targets", targets_str, sizeof(targets_str));
        ppx_child(is, ie, "Ports", ports_str, sizeof(ports_str));

        const char *aas, *aae, *ais, *aie;
        if (ppx_tag(is, ie, "Action", &aas, &aae, &ais, &aie)) {
            ppx_attr(aas, aae, "type", act_type, sizeof(act_type));
            while (ais < aie && ((unsigned char)*ais <= ' ')) ais++;
            while (aie > ais && ((unsigned char)*(aie - 1) <= ' ')) aie--;
            size_t l = (size_t)(aie - ais);
            if (l >= sizeof(act_val)) l = sizeof(act_val) - 1;
            memcpy(act_val, ais, l);
            act_val[l] = '\0';
        }

        RuleData r = {0};
        r.name = g_strdup(name_str);

        char clean_apps[4096];
        size_t cj = 0;
        for (size_t ci = 0; apps_str[ci] && cj + 1 < sizeof(clean_apps); ci++) {
            if (apps_str[ci] != '"' && apps_str[ci] != '\'') clean_apps[cj++] = apps_str[ci];
        }
        clean_apps[cj] = '\0';
        r.process_name = g_strdup(clean_apps[0] ? clean_apps : "*");

        r.target_hosts = g_strdup(targets_str[0] ? targets_str : "*");
        r.target_ports = g_strdup(ports_str[0] ? ports_str : "*");
        r.protocol = RULE_PROTOCOL_BOTH;
        r.enabled = (strcasecmp(enabled_str, "false") != 0 && strcasecmp(enabled_str, "0") != 0);
        r.localhost = false;

        if (!strcasecmp(act_type, "Proxy")) {
            r.action = RULE_ACTION_PROXY;
            r.proxy_name = act_val[0] ? g_strdup(act_val) : NULL;
        } else if (!strcasecmp(act_type, "Block")) {
            r.action = RULE_ACTION_BLOCK;
            r.proxy_name = NULL;
        } else {
            r.action = RULE_ACTION_DIRECT;
            r.proxy_name = NULL;
        }

        cb(&r, ++count, ud);

        g_free(r.name);
        g_free(r.process_name);
        g_free(r.target_hosts);
        g_free(r.target_ports);
        g_free(r.proxy_name);
    }
    return count;
}
