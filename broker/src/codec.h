/* Wire formats the broker speaks, all mirroring the Python specification:
 *   shard_server/protocol.py   transcripts the device signs
 *   shard_server/client.py     VSH4 hello, VSG4 / VSG3 frames
 *   packer/key_release_protocol.py  KR2 request encoding
 *   shard_server/envelope.py   the fields the broker reads from an envelope
 *   shard_server/hwid.py       vector canonical form and hash
 *   packer/orchestrator.py     _pe_content_id (build ID)
 * Everything here is pure (no I/O besides hashing) so CTest covers it. */
#ifndef LETHE_BROKER_CODEC_H
#define LETHE_BROKER_CODEC_H

#include <stddef.h>
#include <stdint.h>
#include <wchar.h>

/* ---- growable byte/string buffer ---------------------------------------- */
typedef struct {
    char *data;
    size_t len;
    size_t cap;
    int failed;            /* sticky allocation failure */
} sbuf;

void sb_init(sbuf *b);
void sb_free(sbuf *b);         /* wipes before freeing */
void sb_put(sbuf *b, const void *data, size_t length);
void sb_puts(sbuf *b, const char *text);
void sb_putc(sbuf *b, char c);
void sb_i64(sbuf *b, int64_t value);
void sb_hex(sbuf *b, const uint8_t *data, size_t length);
void sb_b64(sbuf *b, const uint8_t *data, size_t length);
void sb_json_string(sbuf *b, const char *text);    /* quoted, ensure_ascii escaping */
const char *sb_cstr(sbuf *b);                      /* NUL-terminated view */

/* ---- hex / base64 -------------------------------------------------------- */
int hex_decode(uint8_t *out, size_t out_cap, size_t *out_len, const char *text, size_t length);
size_t b64_decoded_max(size_t length);
int b64_decode(uint8_t *out, size_t out_cap, size_t *out_len, const char *text, size_t length);

/* ---- minimal JSON reader (one flat-ish object) --------------------------- */
enum json_type { JSON_MISSING, JSON_NULL, JSON_BOOL, JSON_NUMBER, JSON_STRING, JSON_OBJECT,
                 JSON_ARRAY };
typedef struct {
    enum json_type type;
    const char *start;     /* raw token */
    size_t length;
} json_value;

/* Finds a top-level member. Returns -1 if the document is not one valid object. */
int json_member(const char *json, size_t length, const char *key, json_value *out);
/* Decodes a JSON string value into a NUL-terminated UTF-8 buffer. */
int json_string(const json_value *value, char *out, size_t out_cap);
int json_int(const json_value *value, int64_t *out);
int json_bool(const json_value *value, int *out);
/* Convenience: member as string / base64 bytes / hex bytes. */
int json_get_string(const char *json, size_t length, const char *key, char *out, size_t cap);
int json_get_b64(const char *json, size_t length, const char *key, uint8_t *out, size_t cap,
                 size_t *out_len);

/* ---- launch-bound stdio frames ------------------------------------------- */
#define HELLO_SIZE 105
#define EPHEMERAL_KEY_SIZE 65
#define CHALLENGE_SIZE 32

/* Per-pack launch config, emitted by the packer as <exe>.vsg.json whenever a
 * server-shard flag is set. The frame magics and KR2 HKDF domains are drawn
 * fresh per pack into the stub's marker block; this file is how the broker
 * learns them, and its mode is how the broker picks /grant or /release. The
 * broker refuses to run a build without one (there is no image scan to fall
 * back on: a varied KR2 pack carries no fixed marker). */
typedef struct {
    int mode;                      /* LAUNCH_CFG_* */
    uint8_t vsg3_magic[4];
    uint8_t hello_magic[4];
    uint8_t grant_magic[4];
    uint8_t kr2_salt_domain[20];   /* incl trailing NUL */
    uint8_t kr2_info_domain[34];   /* incl trailing NUL */
} launch_config;
#define LAUNCH_CFG_STATIC 1
#define LAUNCH_CFG_KR2    2

#define LAUNCH_CONFIG_MAX (64 * 1024)   /* packer/launch_config.py MAX_SIZE */

/* Loads an explicit ``path`` or probes ``<exe>.vsg.json``. Returns 1 when a
 * valid config was loaded, 0 when the probed ``<exe>.vsg.json`` does not exist,
 * and -1 (err_get() says why) when it is malformed, larger than
 * LAUNCH_CONFIG_MAX, unreadable, or an explicit ``path`` does not exist. */
int launch_config_load(const wchar_t *path, const wchar_t *exe, launch_config *out);
/* 0 when ``json`` is one object whose top-level member names are pairwise
 * distinct and written without escapes; -1 otherwise. */
int json_keys_unique(const char *json, size_t length);

/* magic[4] is the per-pack hello magic (legacy builds send "VSH4"). */
int parse_hello(const uint8_t *hello, size_t length, const uint8_t magic[4],
                const uint8_t **client_key, const uint8_t **challenge);
/* VSG4: magic | u16 4 | u16 len(req) | u16 len(resp) | req | resp (little-endian). */
int grant_frame(sbuf *out, const uint8_t *request, size_t request_len,
                const uint8_t *response, size_t response_len,
                const uint8_t magic[4]);
/* VSG3: magic | u16 3 | u16 32 | shard. */
void vsg3_frame(uint8_t out[40], const uint8_t shard[32], const uint8_t magic[4]);

/* ---- KR2 request (packer/key_release_protocol.py encode_request) --------- */
int kr2_encode_request(sbuf *out, const uint8_t build_id[32], const char *license_id,
                       const uint8_t device_id[32], const uint8_t challenge[32],
                       const uint8_t client_key[65], uint64_t requested_at);
int kr2_device_id(uint8_t out[32], const uint8_t device_pubkey[32]);

/* ---- signed transcripts (shard_server/protocol.py) ----------------------- */
void grant_transcript(sbuf *out, const char *build_id, const uint8_t envelope_sha[32],
                      const uint8_t hwid_sha[32], const uint8_t recipient[32],
                      int64_t timestamp_ms, const uint8_t nonce[32]);
void release_transcript(sbuf *out, const char *build_id, const uint8_t envelope_sha[32],
                        const uint8_t hwid_sha[32], const uint8_t request_sha[32],
                        int64_t timestamp_ms, const uint8_t nonce[32]);
void tls_binding_transcript(sbuf *out, const char *operation, const uint8_t client_pubkey[32],
                            const uint8_t tls_pubkey[65], const uint8_t nonce[32]);
int grant_seal_info(uint8_t *out, size_t *out_len, const sbuf *transcript);   /* 26 + 32 bytes */

/* Telemetry metrics: a fixed set, sent in sorted-name order. */
typedef struct {
    int64_t launch_latency_ms;      /* < 0: absent */
    int64_t hwid_score;             /* < 0: absent */
    const char *rechallenge_reason; /* NULL: absent */
    const char *launch_outcome;     /* NULL: absent */
} telemetry_metrics;
void telemetry_metrics_json(sbuf *out, const telemetry_metrics *metrics);
void telemetry_transcript(sbuf *out, const uint8_t envelope_sha[32], int64_t timestamp_ms,
                          const uint8_t nonce[32], const telemetry_metrics *metrics);

/* ---- envelope (fields the broker needs) ---------------------------------- */
int envelope_license_id(const uint8_t *envelope, size_t length, char out[37]);
void format_uuid(char out[37], const uint8_t bytes[16]);
int parse_uuid(uint8_t out[16], const char *text);      /* Python uuid.UUID() forms */

/* ---- build identity ------------------------------------------------------ */
int pe_content_id(char out_hex[65], const uint8_t *data, size_t length);

/* ---- HWID vector (shard_server/hwid.py) ---------------------------------- */
#define HWID_VECTOR_BYTES 144
typedef struct {
    uint8_t cpu_id[32];
    uint8_t mb_uuid[16];
    uint8_t os_sid[32];
    uint8_t drive_serial[32];
    uint8_t mac_primary[32];
} hwid_vector;
/* Raw strings (UTF-8) as tools/shard_broker.py read_hwid sees them before hashing:
 * cpu = "Name|Manufacturer|Description", mb = the SMBIOS UUID text, os =
 * MachineGuid, drive = trimmed serial, mac = MAC text. */
int hwid_from_strings(hwid_vector *out, const char *cpu, const char *mb, const char *os,
                      const char *drive, const char *mac);
void hwid_packed(const hwid_vector *v, uint8_t out[HWID_VECTOR_BYTES]);
int hwid_hash(uint8_t out[32], const hwid_vector *v);
void hwid_json(sbuf *out, const hwid_vector *v);

#endif
