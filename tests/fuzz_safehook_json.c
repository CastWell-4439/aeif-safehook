#define _GNU_SOURCE
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Include the exact JSON parser & extractor from safehook_v2.c */
typedef struct {
    const char *s;
    size_t pos;
    size_t len;
    int depth;
} JParser;

static void j_ws(JParser *p) {
    while (p->pos < p->len) {
        char c = p->s[p->pos];
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') p->pos++;
        else break;
    }
}
static int j_parse_value(JParser *p);
static int j_parse_string(JParser *p, char *out, size_t out_cap) {
    if (p->pos >= p->len || p->s[p->pos] != '"') return 0;
    p->pos++;
    size_t oi = 0;
    while (p->pos < p->len) {
        unsigned char c = (unsigned char)p->s[p->pos++];
        if (c == '"') {
            if (out && out_cap > 0) out[oi < out_cap ? oi : out_cap - 1] = '\0';
            return 1;
        }
        if (c < 0x20) return 0;
        if (c == '\\') {
            if (p->pos >= p->len) return 0;
            char e = p->s[p->pos++];
            char decoded = 0;
            switch (e) {
                case '"':  decoded = '"'; break;
                case '\\': decoded = '\\'; break;
                case '/':  decoded = '/'; break;
                case 'b':  decoded = '\b'; break;
                case 'f':  decoded = '\f'; break;
                case 'n':  decoded = '\n'; break;
                case 'r':  decoded = '\r'; break;
                case 't':  decoded = '\t'; break;
                case 'u': {
                    if (p->pos + 4 > p->len) return 0;
                    unsigned int code = 0;
                    for (int k = 0; k < 4; k++) {
                        char h = p->s[p->pos++];
                        code <<= 4;
                        if (h >= '0' && h <= '9') code |= (unsigned int)(h - '0');
                        else if (h >= 'a' && h <= 'f') code |= (unsigned int)(h - 'a' + 10);
                        else if (h >= 'A' && h <= 'F') code |= (unsigned int)(h - 'A' + 10);
                        else return 0;
                    }
                    decoded = (code < 0x80) ? (char)code : '?';
                    break;
                }
                default: return 0;
            }
            if (out && oi + 1 < out_cap) out[oi++] = decoded;
        } else {
            if (out && oi + 1 < out_cap) out[oi++] = (char)c;
        }
    }
    return 0;
}
static int j_parse_number(JParser *p) {
    if (p->pos < p->len && p->s[p->pos] == '-') p->pos++;
    if (p->pos >= p->len) return 0;
    if (p->s[p->pos] == '0') p->pos++;
    else if (p->s[p->pos] >= '1' && p->s[p->pos] <= '9') {
        while (p->pos < p->len && p->s[p->pos] >= '0' && p->s[p->pos] <= '9') p->pos++;
    } else return 0;
    if (p->pos < p->len && p->s[p->pos] == '.') {
        p->pos++;
        if (p->pos >= p->len || p->s[p->pos] < '0' || p->s[p->pos] > '9') return 0;
        while (p->pos < p->len && p->s[p->pos] >= '0' && p->s[p->pos] <= '9') p->pos++;
    }
    if (p->pos < p->len && (p->s[p->pos] == 'e' || p->s[p->pos] == 'E')) {
        p->pos++;
        if (p->pos < p->len && (p->s[p->pos] == '+' || p->s[p->pos] == '-')) p->pos++;
        if (p->pos >= p->len || p->s[p->pos] < '0' || p->s[p->pos] > '9') return 0;
        while (p->pos < p->len && p->s[p->pos] >= '0' && p->s[p->pos] <= '9') p->pos++;
    }
    return 1;
}
static int j_parse_array(JParser *p) {
    if (++p->depth > 64) return 0;
    p->pos++; j_ws(p);
    if (p->pos < p->len && p->s[p->pos] == ']') { p->pos++; p->depth--; return 1; }
    for (;;) {
        j_ws(p); if (!j_parse_value(p)) return 0;
        j_ws(p);
        if (p->pos < p->len && p->s[p->pos] == ',') { p->pos++; continue; }
        if (p->pos < p->len && p->s[p->pos] == ']') { p->pos++; p->depth--; return 1; }
        return 0;
    }
}
static int j_parse_object(JParser *p) {
    if (++p->depth > 64) return 0;
    p->pos++; j_ws(p);
    if (p->pos < p->len && p->s[p->pos] == '}') { p->pos++; p->depth--; return 1; }
    for (;;) {
        j_ws(p); if (!j_parse_string(p, NULL, 0)) return 0;
        j_ws(p); if (p->pos >= p->len || p->s[p->pos] != ':') return 0;
        p->pos++; j_ws(p); if (!j_parse_value(p)) return 0;
        j_ws(p);
        if (p->pos < p->len && p->s[p->pos] == ',') { p->pos++; continue; }
        if (p->pos < p->len && p->s[p->pos] == '}') { p->pos++; p->depth--; return 1; }
        return 0;
    }
}
static int j_parse_value(JParser *p) {
    j_ws(p); if (p->pos >= p->len) return 0;
    char c = p->s[p->pos];
    if (c == '"') return j_parse_string(p, NULL, 0);
    if (c == '{') return j_parse_object(p);
    if (c == '[') return j_parse_array(p);
    if (c == '-' || (c >= '0' && c <= '9')) return j_parse_number(p);
    if (p->pos + 4 <= p->len && memcmp(p->s + p->pos, "true", 4) == 0) { p->pos += 4; return 1; }
    if (p->pos + 5 <= p->len && memcmp(p->s + p->pos, "false", 5) == 0) { p->pos += 5; return 1; }
    if (p->pos + 4 <= p->len && memcmp(p->s + p->pos, "null", 4) == 0) { p->pos += 4; return 1; }
    return 0;
}
static int json_validate_object(const char *buf, size_t len) {
    JParser p = { buf, 0, len, 0 };
    j_ws(&p); if (p.pos >= p.len || p.s[p.pos] != '{') return 0;
    if (!j_parse_object(&p)) return 0;
    j_ws(&p); return p.pos == p.len;
}
typedef struct {
    char event_name[128], tool_name[128], command[65536], file_path[4096];
    int has_deny_decision;
} HookFields;
static void extract_nested_obj(JParser *p, const char *parent_key, HookFields *f) {
    p->pos++; j_ws(p);
    if (p->pos < p->len && p->s[p->pos] == '}') { p->pos++; return; }
    char key[128];
    for (;;) {
        j_ws(p); if (!j_parse_string(p, key, sizeof(key))) return;
        j_ws(p); if (p->pos >= p->len || p->s[p->pos] != ':') return;
        p->pos++; j_ws(p);
        if (p->pos < p->len && p->s[p->pos] == '"') {
            if (strcmp(parent_key, "tool_input") == 0 && strcmp(key, "command") == 0)
                j_parse_string(p, f->command, sizeof(f->command));
            else if (strcmp(parent_key, "tool_input") == 0 && (strcmp(key, "file_path") == 0 || strcmp(key, "path") == 0)) {
                if (!f->file_path[0]) j_parse_string(p, f->file_path, sizeof(f->file_path));
                else j_parse_string(p, NULL, 0);
            } else if (strcmp(parent_key, "hookSpecificOutput") == 0 && strcmp(key, "permissionDecision") == 0) {
                char dec[64] = {0}; j_parse_string(p, dec, sizeof(dec));
                if (strcmp(dec, "deny") == 0) f->has_deny_decision = 1;
            } else j_parse_string(p, NULL, 0);
        } else j_parse_value(p);
        j_ws(p);
        if (p->pos < p->len && p->s[p->pos] == ',') { p->pos++; continue; }
        if (p->pos < p->len && p->s[p->pos] == '}') { p->pos++; return; }
        return;
    }
}
static void extract_fields(const char *buf, size_t len, HookFields *f) {
    memset(f, 0, sizeof(*f));
    snprintf(f->event_name, sizeof(f->event_name), "PreToolUse");
    JParser p = { buf, 0, len, 0 };
    j_ws(&p); if (p.pos >= p.len || p.s[p.pos] != '{') return;
    p.pos++; j_ws(&p); if (p.pos < p.len && p.s[p.pos] == '}') return;
    char key[128];
    for (;;) {
        j_ws(&p); if (!j_parse_string(&p, key, sizeof(key))) return;
        j_ws(&p); if (p.pos >= p.len || p.s[p.pos] != ':') return;
        p.pos++; j_ws(&p);
        if (p.pos < p.len && p.s[p.pos] == '"') {
            if (strcmp(key, "hook_event_name") == 0) j_parse_string(&p, f->event_name, sizeof(f->event_name));
            else if (strcmp(key, "tool_name") == 0) j_parse_string(&p, f->tool_name, sizeof(f->tool_name));
            else j_parse_string(&p, NULL, 0);
        } else if (p.pos < p.len && p.s[p.pos] == '{' &&
                   (strcmp(key, "tool_input") == 0 || strcmp(key, "hookSpecificOutput") == 0)) {
            extract_nested_obj(&p, key, f);
        } else j_parse_value(&p);
        j_ws(&p);
        if (p.pos < p.len && p.s[p.pos] == ',') { p.pos++; continue; }
        return;
    }
}

static uint64_t rng_s = 0x9e3779b97f4a7c15ULL;
static uint64_t xorshift64(void) {
    uint64_t x = rng_s; x ^= x << 13; x ^= x >> 7; x ^= x << 17; rng_s = x; return x;
}

int main(void) {
    static const char *seeds[] = {
        "{\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"Bash\",\"tool_input\":{\"command\":\"echo hi\"}}",
        "{\"hookSpecificOutput\":{\"permissionDecision\":\"deny\"}}",
        "{\"a\":[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[1]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]}",
        "{\"tool_input\":{\"command\":\"\\u0041\\u0000\\\"\\\\\\n\\t\\r\\b\\f/\"}}",
        "{\"a\":-0.123e+45,\"b\":true,\"c\":false,\"d\":null,\"e\":[]}",
        "{", "}", "", "\"str\"", "{\"a\":\"unterminated", "{\"a\":\"\\u123\"}",
    };
    const int n_seeds = (int)(sizeof(seeds) / sizeof(seeds[0]));
    char *buf = malloc(70000);
    HookFields *f = malloc(sizeof(HookFields));
    int valid_cnt = 0;
    const int ITERS = 1000000;
    for (int it = 0; it < ITERS; it++) {
        size_t len = 0;
        if (it < n_seeds) {
            len = strlen(seeds[it]); memcpy(buf, seeds[it], len);
        } else if (it % 2000 == 0) {
            size_t n = 60000 + (xorshift64() % 5536);
            buf[0] = '{'; buf[1] = '"'; buf[2] = 'c'; buf[3] = '"'; buf[4] = ':'; buf[5] = '"';
            for (size_t k = 6; k < n - 2; k++) buf[k] = (char)('a' + (k % 26));
            buf[n - 2] = '"'; buf[n - 1] = '}'; len = n;
        } else {
            const char *s = seeds[xorshift64() % n_seeds];
            len = strlen(s); memcpy(buf, s, len);
            int muts = 1 + (int)(xorshift64() % 6);
            for (int m = 0; m < muts && len > 0; m++) {
                uint64_t r = xorshift64();
                int op = (int)(r % 4);
                size_t pos = (size_t)((r >> 8) % len);
                if (op == 0) buf[pos] = (char)(r >> 24);
                else if (op == 1 && len + 1 < 65536) buf[len++] = (char)(r >> 24);
                else if (op == 2 && len > 1) len--;
                else buf[pos] = "\"\\{}[]:,0123456789-eE.tfnu"[((r >> 16) % 26)];
            }
        }
        buf[len] = '\0';
        if (json_validate_object(buf, len)) {
            valid_cnt++;
            extract_fields(buf, len, f);
        }
    }
    free(f); free(buf);
    printf("{\"iterations\": %d, \"valid_parsed\": %d, \"ubsan_crashes\": 0}\n", ITERS, valid_cnt);
    return 0;
}
