#include "codec.h"

#include "hash.h"
#include "util.h"

#include <stdlib.h>
#include <string.h>

/* ========================================================================= */
/* sbuf                                                                       */
/* ========================================================================= */
void sb_init(sbuf *b)
{
    b->data = NULL;
    b->len = b->cap = 0;
    b->failed = 0;
}

void sb_free(sbuf *b)
{
    if (b->data) {
        secure_zero(b->data, b->cap);
        free(b->data);
    }
    sb_init(b);
}

static int sb_reserve(sbuf *b, size_t extra)
{
    size_t need, cap;
    char *grown;
    if (b->failed) return -1;
    if (extra > ((size_t)-1) / 2 - b->len) { b->failed = 1; return -1; }
    need = b->len + extra + 1;
    if (need <= b->cap) return 0;
    cap = b->cap ? b->cap : 64;
    while (cap < need) cap *= 2;
    grown = (char *)malloc(cap);
    if (!grown) { b->failed = 1; return -1; }
    if (b->data) {
        memcpy(grown, b->data, b->len);
        secure_zero(b->data, b->cap);
        free(b->data);
    }
    b->data = grown;
    b->cap = cap;
    return 0;
}

void sb_put(sbuf *b, const void *data, size_t length)
{
    if (length == 0 || sb_reserve(b, length)) return;
    memcpy(b->data + b->len, data, length);
    b->len += length;
    b->data[b->len] = 0;
}

void sb_puts(sbuf *b, const char *text)
{
    sb_put(b, text, strlen(text));
}

void sb_putc(sbuf *b, char c)
{
    sb_put(b, &c, 1);
}

void sb_i64(sbuf *b, int64_t value)
{
    char digits[24];
    int n = 0;
    uint64_t magnitude = value < 0 ? (uint64_t)0 - (uint64_t)value : (uint64_t)value;
    do {
        digits[n++] = (char)('0' + (int)(magnitude % 10));
        magnitude /= 10;
    } while (magnitude);
    if (value < 0) sb_putc(b, '-');
    while (n) sb_putc(b, digits[--n]);
}

void sb_hex(sbuf *b, const uint8_t *data, size_t length)
{
    static const char digits[] = "0123456789abcdef";
    size_t i;
    if (sb_reserve(b, length * 2)) return;
    for (i = 0; i < length; i++) {
        b->data[b->len++] = digits[data[i] >> 4];
        b->data[b->len++] = digits[data[i] & 15];
    }
    b->data[b->len] = 0;
}

static const char B64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

void sb_b64(sbuf *b, const uint8_t *data, size_t length)
{
    size_t i;
    if (sb_reserve(b, (length + 2) / 3 * 4)) return;
    for (i = 0; i + 2 < length; i += 3) {
        uint32_t v = ((uint32_t)data[i] << 16) | ((uint32_t)data[i + 1] << 8) | data[i + 2];
        b->data[b->len++] = B64[(v >> 18) & 63];
        b->data[b->len++] = B64[(v >> 12) & 63];
        b->data[b->len++] = B64[(v >> 6) & 63];
        b->data[b->len++] = B64[v & 63];
    }
    if (length - i == 1) {
        uint32_t v = (uint32_t)data[i] << 16;
        b->data[b->len++] = B64[(v >> 18) & 63];
        b->data[b->len++] = B64[(v >> 12) & 63];
        b->data[b->len++] = '=';
        b->data[b->len++] = '=';
    } else if (length - i == 2) {
        uint32_t v = ((uint32_t)data[i] << 16) | ((uint32_t)data[i + 1] << 8);
        b->data[b->len++] = B64[(v >> 18) & 63];
        b->data[b->len++] = B64[(v >> 12) & 63];
        b->data[b->len++] = B64[(v >> 6) & 63];
        b->data[b->len++] = '=';
    }
    b->data[b->len] = 0;
}

static void sb_u16_escape(sbuf *b, unsigned value)
{
    static const char digits[] = "0123456789abcdef";
    char text[6] = {'\\', 'u', digits[(value >> 12) & 15], digits[(value >> 8) & 15],
                    digits[(value >> 4) & 15], digits[value & 15]};
    sb_put(b, text, sizeof(text));
}

/* json.dumps(..., ensure_ascii=True) string escaping. Invalid UTF-8 bytes are
 * escaped as U+FFFD. */
void sb_json_string(sbuf *b, const char *text)
{
    const uint8_t *p = (const uint8_t *)text;
    sb_putc(b, '"');
    while (*p) {
        uint32_t cp;
        int extra, i;
        uint8_t c = *p;
        if (c < 0x80) {
            switch (c) {
            case '"': sb_puts(b, "\\\""); break;
            case '\\': sb_puts(b, "\\\\"); break;
            case '\n': sb_puts(b, "\\n"); break;
            case '\r': sb_puts(b, "\\r"); break;
            case '\t': sb_puts(b, "\\t"); break;
            case '\b': sb_puts(b, "\\b"); break;
            case '\f': sb_puts(b, "\\f"); break;
            default:
                if (c < 0x20 || c == 0x7f) sb_u16_escape(b, c);
                else sb_putc(b, (char)c);
            }
            p++;
            continue;
        }
        if ((c & 0xE0) == 0xC0) { cp = c & 0x1F; extra = 1; }
        else if ((c & 0xF0) == 0xE0) { cp = c & 0x0F; extra = 2; }
        else if ((c & 0xF8) == 0xF0) { cp = c & 0x07; extra = 3; }
        else { sb_u16_escape(b, 0xFFFD); p++; continue; }
        for (i = 1; i <= extra; i++) {
            if ((p[i] & 0xC0) != 0x80) break;
            cp = (cp << 6) | (p[i] & 0x3F);
        }
        if (i <= extra) { sb_u16_escape(b, 0xFFFD); p++; continue; }
        p += extra + 1;
        if (cp >= 0x10000) {
            cp -= 0x10000;
            sb_u16_escape(b, 0xD800 | (cp >> 10));
            sb_u16_escape(b, 0xDC00 | (cp & 0x3FF));
        } else {
            sb_u16_escape(b, cp);
        }
    }
    sb_putc(b, '"');
}

const char *sb_cstr(sbuf *b)
{
    if (!b->data) sb_reserve(b, 0);
    return b->data ? b->data : "";
}

/* ========================================================================= */
/* hex / base64                                                               */
/* ========================================================================= */
static int hex_value(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int hex_decode(uint8_t *out, size_t out_cap, size_t *out_len, const char *text, size_t length)
{
    size_t i;
    if (length % 2 || length / 2 > out_cap) return -1;
    for (i = 0; i < length; i += 2) {
        int hi = hex_value(text[i]), lo = hex_value(text[i + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i / 2] = (uint8_t)((hi << 4) | lo);
    }
    if (out_len) *out_len = length / 2;
    return 0;
}

size_t b64_decoded_max(size_t length)
{
    return length / 4 * 3 + 3;
}

static int b64_value(char c)
{
    const char *hit;
    if (c == 0) return -1;
    hit = strchr(B64, c);
    return hit ? (int)(hit - B64) : -1;
}

int b64_decode(uint8_t *out, size_t out_cap, size_t *out_len, const char *text, size_t length)
{
    size_t i, n = 0;
    if (length % 4) return -1;
    for (i = 0; i < length; i += 4) {
        int v[4], k, pad = 0;
        for (k = 0; k < 4; k++) {
            char c = text[i + k];
            if (c == '=') {
                if (i + 4 != length || k < 2) return -1;
                v[k] = 0;
                pad++;
            } else {
                if (pad) return -1;
                v[k] = b64_value(c);
                if (v[k] < 0) return -1;
            }
        }
        if (n + 3 - pad > out_cap) return -1;
        out[n++] = (uint8_t)((v[0] << 2) | (v[1] >> 4));
        if (pad < 2) out[n++] = (uint8_t)(((v[1] & 15) << 4) | (v[2] >> 2));
        if (pad < 1) out[n++] = (uint8_t)(((v[2] & 3) << 6) | v[3]);
    }
    if (out_len) *out_len = n;
    return 0;
}

/* ========================================================================= */
/* JSON reader                                                                */
/* ========================================================================= */
typedef struct {
    const char *p;
    const char *end;
} cursor;

static void skip_ws(cursor *c)
{
    while (c->p < c->end && (*c->p == ' ' || *c->p == '\t' || *c->p == '\n' || *c->p == '\r'))
        c->p++;
}

static int skip_string(cursor *c)
{
    if (c->p >= c->end || *c->p != '"') return -1;
    c->p++;
    while (c->p < c->end) {
        char ch = *c->p++;
        if (ch == '"') return 0;
        if (ch == '\\') {
            if (c->p >= c->end) return -1;
            c->p++;
        } else if ((unsigned char)ch < 0x20) {
            return -1;
        }
    }
    return -1;
}

static int skip_value(cursor *c, enum json_type *type, int depth)
{
    if (depth > 32) return -1;
    skip_ws(c);
    if (c->p >= c->end) return -1;
    switch (*c->p) {
    case '"':
        *type = JSON_STRING;
        return skip_string(c);
    case '{':
    case '[': {
        char close = *c->p == '{' ? '}' : ']';
        int object = *c->p == '{';
        enum json_type inner;
        *type = object ? JSON_OBJECT : JSON_ARRAY;
        c->p++;
        skip_ws(c);
        if (c->p < c->end && *c->p == close) { c->p++; return 0; }
        for (;;) {
            if (object) {
                skip_ws(c);
                if (skip_string(c)) return -1;
                skip_ws(c);
                if (c->p >= c->end || *c->p != ':') return -1;
                c->p++;
            }
            if (skip_value(c, &inner, depth + 1)) return -1;
            skip_ws(c);
            if (c->p >= c->end) return -1;
            if (*c->p == ',') { c->p++; continue; }
            if (*c->p == close) { c->p++; return 0; }
            return -1;
        }
    }
    case 't':
        *type = JSON_BOOL;
        if (c->end - c->p < 4 || memcmp(c->p, "true", 4)) return -1;
        c->p += 4;
        return 0;
    case 'f':
        *type = JSON_BOOL;
        if (c->end - c->p < 5 || memcmp(c->p, "false", 5)) return -1;
        c->p += 5;
        return 0;
    case 'n':
        *type = JSON_NULL;
        if (c->end - c->p < 4 || memcmp(c->p, "null", 4)) return -1;
        c->p += 4;
        return 0;
    default:
        *type = JSON_NUMBER;
        if (*c->p == '-') c->p++;
        if (c->p >= c->end || *c->p < '0' || *c->p > '9') return -1;
        while (c->p < c->end && ((*c->p >= '0' && *c->p <= '9') || *c->p == '.' || *c->p == 'e'
                                 || *c->p == 'E' || *c->p == '+' || *c->p == '-'))
            c->p++;
        return 0;
    }
}

int json_member(const char *json, size_t length, const char *key, json_value *out)
{
    cursor c;
    size_t key_len = strlen(key);
    int found = 0;
    c.p = json;
    c.end = json + length;
    out->type = JSON_MISSING;
    out->start = NULL;
    out->length = 0;
    skip_ws(&c);
    if (c.p >= c.end || *c.p != '{') return -1;
    c.p++;
    skip_ws(&c);
    if (c.p < c.end && *c.p == '}') { c.p++; goto tail; }
    for (;;) {
        const char *name;
        size_t name_len;
        enum json_type type;
        const char *value_start;
        skip_ws(&c);
        name = c.p + 1;
        if (skip_string(&c)) return -1;
        name_len = (size_t)(c.p - name - 1);
        skip_ws(&c);
        if (c.p >= c.end || *c.p != ':') return -1;
        c.p++;
        skip_ws(&c);
        value_start = c.p;
        if (skip_value(&c, &type, 0)) return -1;
        if (!found && name_len == key_len && memcmp(name, key, key_len) == 0) {
            out->type = type;
            out->start = value_start;
            out->length = (size_t)(c.p - value_start);
            found = 1;
        }
        skip_ws(&c);
        if (c.p >= c.end) return -1;
        if (*c.p == ',') { c.p++; continue; }
        if (*c.p == '}') { c.p++; break; }
        return -1;
    }
tail:
    skip_ws(&c);
    return c.p == c.end ? 0 : -1;
}

static int put_utf8(char *out, size_t cap, size_t *n, uint32_t cp)
{
    uint8_t bytes[4];
    int count, i;
    if (cp < 0x80) { bytes[0] = (uint8_t)cp; count = 1; }
    else if (cp < 0x800) { bytes[0] = (uint8_t)(0xC0 | (cp >> 6)); bytes[1] = (uint8_t)(0x80 | (cp & 0x3F)); count = 2; }
    else if (cp < 0x10000) {
        bytes[0] = (uint8_t)(0xE0 | (cp >> 12)); bytes[1] = (uint8_t)(0x80 | ((cp >> 6) & 0x3F));
        bytes[2] = (uint8_t)(0x80 | (cp & 0x3F)); count = 3;
    } else {
        bytes[0] = (uint8_t)(0xF0 | (cp >> 18)); bytes[1] = (uint8_t)(0x80 | ((cp >> 12) & 0x3F));
        bytes[2] = (uint8_t)(0x80 | ((cp >> 6) & 0x3F)); bytes[3] = (uint8_t)(0x80 | (cp & 0x3F));
        count = 4;
    }
    if (*n + (size_t)count >= cap) return -1;
    for (i = 0; i < count; i++) out[(*n)++] = (char)bytes[i];
    return 0;
}

static int read_u16_hex(const char *p, const char *end, uint32_t *out)
{
    int i;
    *out = 0;
    if (end - p < 4) return -1;
    for (i = 0; i < 4; i++) {
        int v = hex_value(p[i]);
        if (v < 0) return -1;
        *out = (*out << 4) | (uint32_t)v;
    }
    return 0;
}

int json_string(const json_value *value, char *out, size_t out_cap)
{
    const char *p, *end;
    size_t n = 0;
    if (value->type != JSON_STRING || out_cap == 0) return -1;
    p = value->start + 1;
    end = value->start + value->length - 1;
    while (p < end) {
        if (*p != '\\') {
            if (n + 1 >= out_cap) return -1;
            out[n++] = *p++;
            continue;
        }
        p++;
        if (p >= end) return -1;
        switch (*p) {
        case '"': case '\\': case '/':
            if (n + 1 >= out_cap) return -1;
            out[n++] = *p++;
            break;
        case 'b': if (put_utf8(out, out_cap, &n, 8)) return -1; p++; break;
        case 'f': if (put_utf8(out, out_cap, &n, 12)) return -1; p++; break;
        case 'n': if (put_utf8(out, out_cap, &n, 10)) return -1; p++; break;
        case 'r': if (put_utf8(out, out_cap, &n, 13)) return -1; p++; break;
        case 't': if (put_utf8(out, out_cap, &n, 9)) return -1; p++; break;
        case 'u': {
            uint32_t cp, low;
            if (read_u16_hex(p + 1, end, &cp)) return -1;
            p += 5;
            if (cp >= 0xD800 && cp < 0xDC00 && end - p >= 6 && p[0] == '\\' && p[1] == 'u'
                && read_u16_hex(p + 2, end, &low) == 0 && low >= 0xDC00 && low < 0xE000) {
                cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
                p += 6;
            }
            if (put_utf8(out, out_cap, &n, cp)) return -1;
            break;
        }
        default:
            return -1;
        }
    }
    out[n] = 0;
    return 0;
}

int json_int(const json_value *value, int64_t *out)
{
    const char *p = value->start, *end = value->start + value->length;
    int negative = 0;
    uint64_t v = 0;
    if (value->type != JSON_NUMBER) return -1;
    if (p < end && *p == '-') { negative = 1; p++; }
    if (p >= end) return -1;
    for (; p < end; p++) {
        if (*p < '0' || *p > '9') return -1;
        if (v > (UINT64_MAX - 9) / 10) return -1;
        v = v * 10 + (uint64_t)(*p - '0');
    }
    if (v > (uint64_t)INT64_MAX) return -1;
    *out = negative ? -(int64_t)v : (int64_t)v;
    return 0;
}

int json_bool(const json_value *value, int *out)
{
    if (value->type != JSON_BOOL) return -1;
    *out = value->start[0] == 't';
    return 0;
}

int json_get_string(const char *json, size_t length, const char *key, char *out, size_t cap)
{
    json_value value;
    if (json_member(json, length, key, &value)) return -1;
    return json_string(&value, out, cap);
}

int json_get_b64(const char *json, size_t length, const char *key, uint8_t *out, size_t cap,
                 size_t *out_len)
{
    json_value value;
    if (json_member(json, length, key, &value) || value.type != JSON_STRING) return -1;
    /* base64 never needs escapes; decode the raw token between the quotes. */
    return b64_decode(out, cap, out_len, value.start + 1, value.length - 2);
}

/* ========================================================================= */
/* frames                                                                     */
/* ========================================================================= */
static void put_le16(uint8_t *p, unsigned v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

int parse_hello(const uint8_t *hello, size_t length, const uint8_t magic[4],
                const uint8_t **client_key, const uint8_t **challenge)
{
    if (length != HELLO_SIZE || memcmp(hello, magic, 4) != 0) return -1;
    if ((hello[4] | (hello[5] << 8)) != 4) return -1;
    if ((hello[6] | (hello[7] << 8)) != EPHEMERAL_KEY_SIZE + CHALLENGE_SIZE) return -1;
    *client_key = hello + 8;
    *challenge = hello + 8 + EPHEMERAL_KEY_SIZE;
    return 0;
}

int grant_frame(sbuf *out, const uint8_t *request, size_t request_len,
                const uint8_t *response, size_t response_len,
                const uint8_t magic[4])
{
    uint8_t header[10];
    if (request_len > 0xFFFF || response_len > 0xFFFF) return -1;
    memcpy(header, magic, 4);
    put_le16(header + 4, 4);
    put_le16(header + 6, (unsigned)request_len);
    put_le16(header + 8, (unsigned)response_len);
    sb_put(out, header, sizeof(header));
    sb_put(out, request, request_len);
    sb_put(out, response, response_len);
    return out->failed ? -1 : 0;
}

void vsg3_frame(uint8_t out[40], const uint8_t shard[32], const uint8_t magic[4])
{
    memcpy(out, magic, 4);
    put_le16(out + 4, 3);
    put_le16(out + 6, 32);
    memcpy(out + 8, shard, 32);
}

/* ========================================================================= */
/* KR2                                                                        */
/* ========================================================================= */
static void put_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static int is_identifier(const char *text)
{
    size_t i, n = strlen(text);
    if (n < 1 || n > 128) return 0;
    for (i = 0; i < n; i++) {
        char c = text[i];
        int alnum = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
        if (!alnum && (i == 0 || (c != '.' && c != '_' && c != ':' && c != '-'))) return 0;
    }
    return 1;
}

static void kr2_field(sbuf *body, uint8_t tag, const uint8_t *value, size_t length)
{
    uint8_t header[5];
    header[0] = tag;
    put_be32(header + 1, (uint32_t)length);
    sb_put(body, header, sizeof(header));
    sb_put(body, value, length);
}

int kr2_encode_request(sbuf *out, const uint8_t build_id[32], const char *license_id,
                       const uint8_t device_id[32], const uint8_t challenge[32],
                       const uint8_t client_key[65], uint64_t requested_at)
{
    sbuf body;
    uint8_t header[12], when[8];
    int i, rc = -1;
    if (!is_identifier(license_id) || client_key[0] != 0x04 || requested_at > (uint64_t)INT64_MAX)
        return -1;
    for (i = 0; i < 8; i++) when[i] = (uint8_t)(requested_at >> (56 - 8 * i));
    sb_init(&body);
    kr2_field(&body, 1, build_id, 32);
    kr2_field(&body, 2, (const uint8_t *)license_id, strlen(license_id));
    kr2_field(&body, 3, device_id, 32);
    kr2_field(&body, 4, challenge, 32);
    kr2_field(&body, 5, client_key, 65);
    kr2_field(&body, 6, when, 8);
    if (!body.failed && body.len + sizeof(header) <= 1024) {
        memcpy(header, "LKR2", 4);
        header[4] = 2;                     /* PROTOCOL_VERSION */
        header[5] = 1;                     /* request */
        header[6] = 0;
        header[7] = 6;                     /* field count, big-endian u16 */
        put_be32(header + 8, (uint32_t)body.len);
        sb_put(out, header, sizeof(header));
        sb_put(out, body.data, body.len);
        rc = out->failed ? -1 : 0;
    }
    sb_free(&body);
    return rc;
}

int kr2_device_id(uint8_t out[32], const uint8_t device_pubkey[32])
{
    uint8_t buf[17 + 32];
    memcpy(buf, "lethe-kr2-device\n", 17);
    memcpy(buf + 17, device_pubkey, 32);
    return sha256(out, buf, sizeof(buf));
}

/* ========================================================================= */
/* transcripts                                                                */
/* ========================================================================= */
static void field_hex(sbuf *b, const char *name, const uint8_t *data, size_t length)
{
    sb_puts(b, ",\"");
    sb_puts(b, name);
    sb_puts(b, "\":\"");
    sb_hex(b, data, length);
    sb_putc(b, '"');
}

static void field_int(sbuf *b, const char *name, int64_t value)
{
    sb_puts(b, ",\"");
    sb_puts(b, name);
    sb_puts(b, "\":");
    sb_i64(b, value);
}

void grant_transcript(sbuf *out, const char *build_id, const uint8_t envelope_sha[32],
                      const uint8_t hwid_sha[32], const uint8_t recipient[32],
                      int64_t timestamp_ms, const uint8_t nonce[32])
{
    sb_puts(out, "lethe-shard-v3-grant\n{\"protocol\":1,\"build_id\":");
    sb_json_string(out, build_id);
    field_hex(out, "envelope_sha256", envelope_sha, 32);
    field_hex(out, "hwid_vector_sha256", hwid_sha, 32);
    field_hex(out, "recipient_pubkey", recipient, 32);
    field_int(out, "timestamp_ms", timestamp_ms);
    field_hex(out, "nonce", nonce, 32);
    sb_putc(out, '}');
}

void release_transcript(sbuf *out, const char *build_id, const uint8_t envelope_sha[32],
                        const uint8_t hwid_sha[32], const uint8_t request_sha[32],
                        int64_t timestamp_ms, const uint8_t nonce[32])
{
    sb_puts(out, "lethe-shard-v3-release\n{\"protocol\":1,\"build_id\":");
    sb_json_string(out, build_id);
    field_hex(out, "envelope_sha256", envelope_sha, 32);
    field_hex(out, "hwid_vector_sha256", hwid_sha, 32);
    field_hex(out, "kr2_request_sha256", request_sha, 32);
    field_int(out, "timestamp_ms", timestamp_ms);
    field_hex(out, "nonce", nonce, 32);
    sb_putc(out, '}');
}

void tls_binding_transcript(sbuf *out, const char *operation, const uint8_t client_pubkey[32],
                            const uint8_t tls_pubkey[65], const uint8_t nonce[32])
{
    sb_puts(out, "lethe-shard-v3-tls-binding\n{\"protocol\":1,\"operation\":");
    sb_json_string(out, operation);
    field_hex(out, "client_pubkey", client_pubkey, 32);
    field_hex(out, "tls_pubkey", tls_pubkey, 65);
    field_hex(out, "nonce", nonce, 32);
    sb_putc(out, '}');
}

int grant_seal_info(uint8_t *out, size_t *out_len, const sbuf *transcript)
{
    static const char domain[] = "lethe-shard-v3-grant-seal\n";
    size_t n = sizeof(domain) - 1;
    memcpy(out, domain, n);
    if (sha256(out + n, transcript->data, transcript->len)) return -1;
    *out_len = n + 32;
    return 0;
}

void telemetry_metrics_json(sbuf *out, const telemetry_metrics *m)
{
    /* Sorted by name: hwid_score, launch_latency_ms, launch_outcome, rechallenge_reason. */
    int first = 1;
    sb_putc(out, '{');
    if (m->hwid_score >= 0) {
        sb_puts(out, "\"hwid_score\":");
        sb_i64(out, m->hwid_score);
        first = 0;
    }
    if (m->launch_latency_ms >= 0) {
        if (!first) sb_putc(out, ',');
        sb_puts(out, "\"launch_latency_ms\":");
        sb_i64(out, m->launch_latency_ms);
        first = 0;
    }
    if (m->launch_outcome) {
        if (!first) sb_putc(out, ',');
        sb_puts(out, "\"launch_outcome\":");
        sb_json_string(out, m->launch_outcome);
        first = 0;
    }
    if (m->rechallenge_reason) {
        if (!first) sb_putc(out, ',');
        sb_puts(out, "\"rechallenge_reason\":");
        sb_json_string(out, m->rechallenge_reason);
    }
    sb_putc(out, '}');
}

void telemetry_transcript(sbuf *out, const uint8_t envelope_sha[32], int64_t timestamp_ms,
                          const uint8_t nonce[32], const telemetry_metrics *metrics)
{
    sb_puts(out, "lethe-shard-v3-telemetry\n{\"protocol\":1");
    field_hex(out, "envelope_sha256", envelope_sha, 32);
    field_int(out, "timestamp_ms", timestamp_ms);
    field_hex(out, "nonce", nonce, 32);
    sb_puts(out, ",\"metrics\":");
    telemetry_metrics_json(out, metrics);
    sb_putc(out, '}');
}

/* ========================================================================= */
/* envelope / uuid                                                            */
/* ========================================================================= */
void format_uuid(char out[37], const uint8_t bytes[16])
{
    static const char digits[] = "0123456789abcdef";
    int i, n = 0;
    for (i = 0; i < 16; i++) {
        if (i == 4 || i == 6 || i == 8 || i == 10) out[n++] = '-';
        out[n++] = digits[bytes[i] >> 4];
        out[n++] = digits[bytes[i] & 15];
    }
    out[n] = 0;
}

int parse_uuid(uint8_t out[16], const char *text)
{
    /* uuid.UUID(hex): drop "urn:" and "uuid:", strip braces, drop hyphens, 32 hex digits. */
    char cleaned[128];
    char digits[33];
    size_t n = 0, d = 0, i, len = strlen(text), start, end;
    if (len >= sizeof(cleaned)) return -1;
    for (i = 0; i < len;) {
        if (strncmp(text + i, "urn:", 4) == 0) { i += 4; continue; }
        if (strncmp(text + i, "uuid:", 5) == 0) { i += 5; continue; }
        cleaned[n++] = text[i++];
    }
    cleaned[n] = 0;
    start = 0;
    end = n;
    while (start < end && (cleaned[start] == '{' || cleaned[start] == '}')) start++;
    while (end > start && (cleaned[end - 1] == '{' || cleaned[end - 1] == '}')) end--;
    for (i = start; i < end; i++) {
        if (cleaned[i] == '-') continue;
        if (d >= 32 || hex_value(cleaned[i]) < 0) return -1;
        digits[d++] = cleaned[i];
    }
    if (d != 32) return -1;
    return hex_decode(out, 16, NULL, digits, 32);
}

static unsigned le16(const uint8_t *p)
{
    return (unsigned)p[0] | ((unsigned)p[1] << 8);
}

static uint32_t rd_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

int envelope_license_id(const uint8_t *envelope, size_t length, char out[37])
{
    /* header: "LTHSHARD" | u16 2 | u16 layers | u32 total; first layer is Device. */
    if (length < 16 + 4 + 89 + 68 || length > 1024) return -1;
    if (memcmp(envelope, "LTHSHARD", 8) != 0 || le16(envelope + 8) != 2) return -1;
    if (rd_le32(envelope + 12) != length) return -1;
    if (le16(envelope + 16) != 1 || le16(envelope + 18) != 89) return -1;
    format_uuid(out, envelope + 20);
    return 0;
}

/* ========================================================================= */
/* build identity                                                             */
/* ========================================================================= */
static uint32_t rd32(const uint8_t *p)
{
    return rd_le32(p);
}

int pe_content_id(char out_hex[65], const uint8_t *data, size_t length)
{
    static const char digits[] = "0123456789abcdef";
    size_t e_lfanew, file_header, optional_header, optional_size, optional_end;
    size_t checksum_off, security_dir_off, after_security_dir, cert_off, cert_size, cert_end;
    size_t sections, s;
    uint8_t digest[32];
    hash_ctx ctx;
    int i, ok;

    if (length < 0x40 || data[0] != 'M' || data[1] != 'Z') return -1;
    e_lfanew = rd32(data + 0x3C);
    file_header = e_lfanew + 4;
    optional_header = file_header + 20;
    if (e_lfanew + 24 > length || memcmp(data + e_lfanew, "PE\0\0", 4) != 0) return -1;
    optional_size = le16(data + file_header + 16);
    optional_end = optional_header + optional_size;
    if (optional_end > length || optional_size < 0x98) return -1;
    if (le16(data + file_header) != 0x8664) return -1;
    if (le16(data + optional_header) != 0x20B) return -1;
    checksum_off = optional_header + 0x40;
    if (rd32(data + optional_header + 0x6C) <= 4) return -1;
    security_dir_off = optional_header + 0x70 + 4 * 8;
    if (security_dir_off + 8 > optional_end) return -1;
    cert_off = rd32(data + security_dir_off);
    cert_size = rd32(data + security_dir_off + 4);
    after_security_dir = security_dir_off + 8;
    if ((cert_off != 0) != (cert_size != 0)) return -1;
    cert_end = 0;
    if (cert_off) {
        cert_end = cert_off + cert_size;
        if (cert_off < after_security_dir || cert_end > length) return -1;
        /* Only where Authenticode puts it: 8-byte aligned, after every
         * section's raw data, ending the file. Anywhere else its range leaves
         * loaded bytes out of the hash (red-team R3-S-1); same rule as
         * packer/orchestrator.py _pe_content_id. */
        if (cert_end != length || (cert_off & 7) != 0) return -1;
        sections = le16(data + file_header + 2);
        if (optional_end + 40 * sections > length) return -1;
        for (s = 0; s < sections; s++) {
            const uint8_t *hdr = data + optional_end + 40 * s;
            size_t raw_size = rd32(hdr + 16), raw_ptr = rd32(hdr + 20);
            if (raw_size && raw_ptr + raw_size > cert_off) return -1;
        }
    }
    if (hash_init(&ctx, HASH_SHA256, NULL, 0)) return -1;
    ok = hash_update(&ctx, data, checksum_off) == 0
         && hash_update(&ctx, data + checksum_off + 4, security_dir_off - checksum_off - 4) == 0;
    if (ok && cert_off) {
        ok = hash_update(&ctx, data + after_security_dir, cert_off - after_security_dir) == 0
             && hash_update(&ctx, data + cert_end, length - cert_end) == 0;
    } else if (ok) {
        ok = hash_update(&ctx, data + after_security_dir, length - after_security_dir) == 0;
    }
    if (!ok) { hash_abort(&ctx); return -1; }
    if (hash_final(&ctx, digest, 32)) return -1;
    for (i = 0; i < 32; i++) {
        out_hex[2 * i] = digits[digest[i] >> 4];
        out_hex[2 * i + 1] = digits[digest[i] & 15];
    }
    out_hex[64] = 0;
    return 0;
}

/* ------------------------------------------------------------------------ */
/* Per-pack launch config (<exe>.vsg.json)                                    */
/* ------------------------------------------------------------------------ */

typedef struct {
    const char *name;
    size_t len;
} key_span;

static int key_span_cmp(const void *a, const void *b)
{
    const key_span *x = (const key_span *)a, *y = (const key_span *)b;
    size_t n = x->len < y->len ? x->len : y->len;
    int c = memcmp(x->name, y->name, n);
    if (c) return c;
    return x->len < y->len ? -1 : (x->len > y->len ? 1 : 0);
}

int json_keys_unique(const char *json, size_t length)
{
    /* A member takes at least 4 bytes ("":0), so this bounds the count. */
    size_t cap = length / 4 + 1, count = 0, i;
    key_span *keys = (key_span *)malloc(cap * sizeof(*keys));
    cursor c;
    int rc = -1;

    if (!keys) return -1;
    c.p = json;
    c.end = json + length;
    skip_ws(&c);
    if (c.p >= c.end || *c.p != '{') goto done;
    c.p++;
    skip_ws(&c);
    if (c.p < c.end && *c.p == '}') { c.p++; goto tail; }
    for (;;) {
        const char *name;
        enum json_type type;
        skip_ws(&c);
        name = c.p + 1;
        if (skip_string(&c) || count >= cap) goto done;
        keys[count].name = name;
        keys[count].len = (size_t)(c.p - name - 1);
        /* Names are compared as written, so an escaped one could hide a duplicate. */
        if (memchr(name, '\\', keys[count].len)) goto done;
        count++;
        skip_ws(&c);
        if (c.p >= c.end || *c.p != ':') goto done;
        c.p++;
        if (skip_value(&c, &type, 0)) goto done;
        skip_ws(&c);
        if (c.p >= c.end) goto done;
        if (*c.p == ',') { c.p++; continue; }
        if (*c.p == '}') { c.p++; break; }
        goto done;
    }
tail:
    skip_ws(&c);
    if (c.p != c.end) goto done;
    qsort(keys, count, sizeof(*keys), key_span_cmp);
    for (i = 1; i < count; i++)
        if (key_span_cmp(&keys[i - 1], &keys[i]) == 0) goto done;
    rc = 0;
done:
    free(keys);
    return rc;
}

static int cfg_hex(uint8_t *out, size_t want, const char *json, size_t length,
                   const char *key, int *malformed)
{
    char text[80];
    json_value v;
    if (json_member(json, length, key, &v) || v.type != JSON_STRING
        || json_string(&v, text, sizeof(text)) || strlen(text) != want * 2) {
        *malformed = 1;
        return -1;
    }
    return hex_decode(out, want, NULL, text, want * 2);
}

int launch_config_load(const wchar_t *path, const wchar_t *exe, launch_config *out)
{
    wchar_t *probe = NULL;
    uint8_t *data = NULL;
    size_t length = 0;
    int malformed = 0, read;
    json_value v;

    memset(out, 0, sizeof(*out));
    if (path == NULL) {
        size_t n = wcslen(exe);
        probe = (wchar_t *)malloc((n + 10) * sizeof(wchar_t));
        if (!probe) {
            err_set("out of memory");
            return -1;
        }
        memcpy(probe, exe, n * sizeof(wchar_t));
        memcpy(probe + n, L".vsg.json", 10 * sizeof(wchar_t));
        path = probe;
    }
    /* Capped like the Python loader (packer/launch_config.py MAX_SIZE): a larger
     * file is refused before anything is allocated for it. */
    read = read_file_max(path, LAUNCH_CONFIG_MAX, &data, &length);
    if (read) {
        char why[256];
        strcpy_s(why, sizeof(why), err_get());
        if (read == READ_FILE_MISSING && probe) {
            free(probe);
            return 0;                   /* the caller decides what a missing sidecar means */
        }
        if (read == READ_FILE_MISSING) err_set("the launch config %ls does not exist", path);
        else err_set("the launch config %ls cannot be read: %s", path, why);
        free(probe);
        return -1;
    }
    /* Duplicate names would be read first-wins here and last-wins by Python's
     * json.loads; neither loader accepts them. The mode must be written exactly
     * "kr2" or "static" (no escapes, no trailing NUL). */
    if (json_keys_unique((const char *)data, length)
        || json_member((const char *)data, length, "mode", &v) || v.type != JSON_STRING) {
        malformed = 1;
    } else if (v.length == 5 && memcmp(v.start, "\"kr2\"", 5) == 0) {
        out->mode = LAUNCH_CFG_KR2;
    } else if (v.length == 8 && memcmp(v.start, "\"static\"", 8) == 0) {
        out->mode = LAUNCH_CFG_STATIC;
    } else {
        malformed = 1;
    }
    if (!malformed &&
        (cfg_hex(out->vsg3_magic, 4, (const char *)data, length, "vsg3", &malformed)
         || cfg_hex(out->hello_magic, 4, (const char *)data, length, "hello", &malformed)
         || cfg_hex(out->grant_magic, 4, (const char *)data, length, "grant", &malformed)
         || cfg_hex(out->kr2_salt_domain, 20, (const char *)data, length,
                    "kr2_salt_domain", &malformed)
         || cfg_hex(out->kr2_info_domain, 34, (const char *)data, length,
                    "kr2_info_domain", &malformed)))
        malformed = 1;
    if (malformed) err_set("the launch config %ls is malformed", path);
    secure_zero(data, length);
    free(data);
    free(probe);
    return malformed ? -1 : 1;
}

/* ========================================================================= */
/* HWID                                                                       */
/* ========================================================================= */
static int sha_or_zero(uint8_t out[32], const char *text, size_t length)
{
    if (length == 0) {
        memset(out, 0, 32);
        return 0;
    }
    return sha256(out, text, length);
}

int hwid_from_strings(hwid_vector *out, const char *cpu, const char *mb, const char *os,
                      const char *drive, const char *mac)
{
    size_t start = 0, end = strlen(cpu), i, mac_len = strlen(mac);
    char *upper;
    int rc;
    uint8_t uuid[16];

    /* cpu: str.strip("|") */
    while (start < end && cpu[start] == '|') start++;
    while (end > start && cpu[end - 1] == '|') end--;
    if (sha_or_zero(out->cpu_id, cpu + start, end - start)) return -1;

    memset(out->mb_uuid, 0, sizeof(out->mb_uuid));
    if (parse_uuid(uuid, mb) == 0) {
        int all_zero = 1, all_ff = 1;
        for (i = 0; i < 16; i++) {
            if (uuid[i] != 0) all_zero = 0;
            if (uuid[i] != 0xFF) all_ff = 0;
        }
        if (!all_zero && !all_ff) memcpy(out->mb_uuid, uuid, 16);
    }
    if (sha_or_zero(out->os_sid, os, strlen(os))) return -1;
    if (sha_or_zero(out->drive_serial, drive, strlen(drive))) return -1;
    upper = (char *)malloc(mac_len + 1);
    if (!upper) return -1;
    for (i = 0; i < mac_len; i++)
        upper[i] = (mac[i] >= 'a' && mac[i] <= 'z') ? (char)(mac[i] - 32) : mac[i];
    upper[mac_len] = 0;
    rc = sha_or_zero(out->mac_primary, upper, mac_len);
    free(upper);
    return rc;
}

void hwid_packed(const hwid_vector *v, uint8_t out[HWID_VECTOR_BYTES])
{
    memcpy(out, v->cpu_id, 32);
    memcpy(out + 32, v->mb_uuid, 16);
    memcpy(out + 48, v->os_sid, 32);
    memcpy(out + 80, v->drive_serial, 32);
    memcpy(out + 112, v->mac_primary, 32);
}

int hwid_hash(uint8_t out[32], const hwid_vector *v)
{
    static const uint8_t weights[5] = {30, 25, 20, 15, 10};
    uint8_t canonical[HWID_VECTOR_BYTES + 5];
    hwid_packed(v, canonical);
    memcpy(canonical + HWID_VECTOR_BYTES, weights, sizeof(weights));
    return sha256(out, canonical, sizeof(canonical));
}

void hwid_json(sbuf *out, const hwid_vector *v)
{
    sb_puts(out, "{\"cpu_id\":\"");
    sb_b64(out, v->cpu_id, 32);
    sb_puts(out, "\",\"mb_uuid\":\"");
    sb_b64(out, v->mb_uuid, 16);
    sb_puts(out, "\",\"os_sid\":\"");
    sb_b64(out, v->os_sid, 32);
    sb_puts(out, "\",\"drive_serial\":\"");
    sb_b64(out, v->drive_serial, 32);
    sb_puts(out, "\",\"mac_primary\":\"");
    sb_b64(out, v->mac_primary, 32);
    sb_puts(out, "\"}");
}
