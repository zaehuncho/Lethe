#include "state.h"

#include "hash.h"
#include "util.h"

#include <windows.h>
#include <dpapi.h>
#include <shlobj.h>
#include <stdlib.h>
#include <string.h>

static const char ENTROPY[] = "lethe-shard-broker-native-v1";

void state_init(broker_state *s)
{
    memset(s, 0, sizeof(*s));
}

void state_free(broker_state *s)
{
    if (s->pin_pem_data) free(s->pin_pem_data);
    if (s->envelope) free(s->envelope);
    if (s->client_certificate) free(s->client_certificate);
    secure_zero(s, sizeof(*s));
}

static void put_str(sbuf *b, const char *name, const char *value, int first)
{
    if (!first) sb_putc(b, ',');
    sb_json_string(b, name);
    sb_putc(b, ':');
    sb_json_string(b, value);
}

static void put_hex(sbuf *b, const char *name, const uint8_t *data, size_t length)
{
    sb_putc(b, ',');
    sb_json_string(b, name);
    sb_puts(b, ":\"");
    sb_hex(b, data, length);
    sb_putc(b, '"');
}

static void put_wide(sbuf *b, const char *name, const wchar_t *value)
{
    char *utf8 = wide_to_utf8(value);
    put_str(b, name, utf8 ? utf8 : "", 0);
    free(utf8);
}

int state_to_json(sbuf *b, const broker_state *s)
{
    sb_puts(b, "{\"version\":1");
    put_str(b, "server", s->server, 0);
    put_str(b, "pin_pem", s->pin_pem, 0);
    put_str(b, "pin_pem_data", s->pin_pem_data ? s->pin_pem_data : "", 0);
    sb_puts(b, s->telemetry ? ",\"telemetry\":true" : ",\"telemetry\":false");
    put_str(b, "license_id", s->license_id, 0);
    put_hex(b, "envelope", s->envelope, s->envelope_len);
    put_hex(b, "rechallenge_token", s->rechallenge_token, 32);
    sb_puts(b, ",\"issued_at\":");
    sb_i64(b, s->issued_at);
    put_hex(b, "client_certificate", s->client_certificate, s->client_certificate_len);
    put_hex(b, "device_pubkey", s->device_pubkey, 32);
    put_hex(b, "device_key_sealed", s->device_key_sealed, s->device_key_sealed_len);
    put_hex(b, "tls_pubkey", s->tls_pubkey, 65);
    put_str(b, "key_storage", s->key_storage, 0);
    put_wide(b, "seal_key_name", s->seal_key_name);
    put_wide(b, "tls_key_name", s->tls_key_name);
    put_str(b, "seal_padding", s->seal_padding, 0);
    sb_putc(b, '}');
    return b->failed ? -1 : 0;
}

static int get_str(const char *json, size_t length, const char *name, char *out, size_t cap)
{
    return json_get_string(json, length, name, out, cap);
}

static int get_hex_fixed(const char *json, size_t length, const char *name, uint8_t *out,
                         size_t size)
{
    json_value v;
    size_t n;
    if (json_member(json, length, name, &v) || v.type != JSON_STRING) return -1;
    if (hex_decode(out, size, &n, v.start + 1, v.length - 2) || n != size) return -1;
    return 0;
}

static int get_hex_alloc(const char *json, size_t length, const char *name, uint8_t **out,
                         size_t *out_len)
{
    json_value v;
    size_t n = 0, chars;
    if (json_member(json, length, name, &v) || v.type != JSON_STRING) return -1;
    chars = v.length - 2;
    *out = (uint8_t *)malloc(chars / 2 + 1);
    if (!*out) return -1;
    if (hex_decode(*out, chars / 2 + 1, &n, v.start + 1, chars)) {
        free(*out);
        *out = NULL;
        return -1;
    }
    *out_len = n;
    return 0;
}

static int get_wide(const char *json, size_t length, const char *name, wchar_t *out, size_t cap)
{
    char text[256];
    wchar_t *wide;
    if (get_str(json, length, name, text, sizeof(text))) return -1;
    wide = utf8_to_wide(text);
    if (!wide || wcslen(wide) >= cap) {
        free(wide);
        return -1;
    }
    wcscpy_s(out, cap, wide);
    free(wide);
    return 0;
}

int state_from_json(broker_state *s, const char *json, size_t length)
{
    json_value v;
    int64_t version = 0;
    size_t n = 0;
    if (json_member(json, length, "version", &v) || json_int(&v, &version) || version != 1) {
        err_set("the broker state has an unknown version");
        return -1;
    }
    if (get_str(json, length, "server", s->server, sizeof(s->server))
        || get_str(json, length, "pin_pem", s->pin_pem, sizeof(s->pin_pem))
        || get_str(json, length, "license_id", s->license_id, sizeof(s->license_id))
        || get_str(json, length, "key_storage", s->key_storage, sizeof(s->key_storage))
        || get_str(json, length, "seal_padding", s->seal_padding, sizeof(s->seal_padding))
        || get_wide(json, length, "seal_key_name", s->seal_key_name, 64)
        || get_wide(json, length, "tls_key_name", s->tls_key_name, 64)
        || get_hex_fixed(json, length, "rechallenge_token", s->rechallenge_token, 32)
        || get_hex_fixed(json, length, "device_pubkey", s->device_pubkey, 32)
        || get_hex_fixed(json, length, "tls_pubkey", s->tls_pubkey, 65)
        || get_hex_alloc(json, length, "envelope", &s->envelope, &s->envelope_len)
        || get_hex_alloc(json, length, "client_certificate", &s->client_certificate,
                         &s->client_certificate_len)) {
        err_set("the broker state is malformed");
        return -1;
    }
    if (json_member(json, length, "device_key_sealed", &v) || v.type != JSON_STRING
        || hex_decode(s->device_key_sealed, sizeof(s->device_key_sealed), &n, v.start + 1,
                      v.length - 2)) {
        err_set("the broker state has no sealed device key");
        return -1;
    }
    s->device_key_sealed_len = n;
    if (json_member(json, length, "issued_at", &v) || json_int(&v, &s->issued_at)
        || json_member(json, length, "telemetry", &v) || json_bool(&v, &s->telemetry)) {
        err_set("the broker state is malformed");
        return -1;
    }
    if (json_member(json, length, "pin_pem_data", &v) || v.type != JSON_STRING) {
        err_set("the broker state has no pinned CA");
        return -1;
    }
    s->pin_pem_data = (char *)malloc(v.length);
    if (!s->pin_pem_data || json_string(&v, s->pin_pem_data, v.length)) {
        err_set("the broker state has a malformed pinned CA");
        return -1;
    }
    return 0;
}

static wchar_t *state_path(const wchar_t *dir)
{
    size_t n = wcslen(dir) + 2 + wcslen(STATE_FILE);
    wchar_t *path = (wchar_t *)malloc(n * sizeof(wchar_t));
    if (path) swprintf(path, n, L"%s\\%s", dir, STATE_FILE);
    return path;
}

int state_save(const wchar_t *dir, const broker_state *s)
{
    sbuf json;
    DATA_BLOB in, out, entropy;
    wchar_t *path;
    int rc = -1;
    int created = SHCreateDirectoryExW(NULL, dir, NULL);
    if (created != ERROR_SUCCESS && created != ERROR_ALREADY_EXISTS
        && created != ERROR_FILE_EXISTS) {
        err_set_win("creating the state directory", (unsigned long)created);
        return -1;
    }
    sb_init(&json);
    if (state_to_json(&json, s)) {
        sb_free(&json);
        err_set("out of memory");
        return -1;
    }
    in.pbData = (BYTE *)json.data;
    in.cbData = (DWORD)json.len;
    entropy.pbData = (BYTE *)ENTROPY;
    entropy.cbData = (DWORD)(sizeof(ENTROPY) - 1);
    out.pbData = NULL;
    if (!CryptProtectData(&in, L"Lethe shard broker", &entropy, NULL, NULL,
                          CRYPTPROTECT_UI_FORBIDDEN, &out)) {
        err_set_win("CryptProtectData", GetLastError());
        sb_free(&json);
        return -1;
    }
    sb_free(&json);
    path = state_path(dir);
    if (path) rc = write_file_atomic(path, out.pbData, out.cbData);
    free(path);
    LocalFree(out.pbData);
    return rc;
}

int state_load(const wchar_t *dir, broker_state *s)
{
    DATA_BLOB in, out, entropy;
    uint8_t *data = NULL;
    size_t length = 0;
    wchar_t *path = state_path(dir);
    int rc;
    if (!path || read_file(path, &data, &length)) {
        free(path);
        err_set("no broker state in this directory (run register first)");
        return -1;
    }
    free(path);
    in.pbData = data;
    in.cbData = (DWORD)length;
    entropy.pbData = (BYTE *)ENTROPY;
    entropy.cbData = (DWORD)(sizeof(ENTROPY) - 1);
    out.pbData = NULL;
    if (!CryptUnprotectData(&in, NULL, &entropy, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &out)) {
        err_set_win("CryptUnprotectData (state from another user or machine?)", GetLastError());
        free(data);
        return -1;
    }
    free(data);
    rc = state_from_json(s, (const char *)out.pbData, out.cbData);
    secure_zero(out.pbData, out.cbData);
    LocalFree(out.pbData);
    return rc;
}

int state_exists(const wchar_t *dir)
{
    wchar_t *path = state_path(dir);
    DWORD attributes = path ? GetFileAttributesW(path) : INVALID_FILE_ATTRIBUTES;
    free(path);
    return attributes != INVALID_FILE_ATTRIBUTES;
}

int state_delete(const wchar_t *dir)
{
    wchar_t *path = state_path(dir);
    BOOL ok = path ? DeleteFileW(path) : FALSE;
    free(path);
    return ok ? 0 : -1;
}

wchar_t *state_default_dir(void)
{
    wchar_t base[MAX_PATH];
    DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", base, MAX_PATH);
    size_t total;
    wchar_t *dir;
    if (n == 0 || n >= MAX_PATH) wcscpy_s(base, MAX_PATH, L".");
    total = wcslen(base) + 32;
    dir = (wchar_t *)malloc(total * sizeof(wchar_t));
    if (dir) swprintf(dir, total, L"%s\\LetheShardBroker", base);
    return dir;
}
