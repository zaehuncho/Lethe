/* lethe_broker: native Windows broker for the Lethe shard server.
 *
 * Feature parity with tools/shard_broker.py (register, run, migrate, hwid,
 * opt-in telemetry), protocol parity with shard_server/client.py, and keys
 * held by the TPM (see keystore.h). */
#include "api.h"
#include "codec.h"
#include "hash.h"
#include "hwid.h"
#include "launch.h"
#include "state.h"
#include "util.h"

#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char USAGE[] =
    "usage: lethe_broker [--state DIR] COMMAND ...\n"
    "\n"
    "  register --server URL --pin-pem CA.pem --license ID [--telemetry] [--software-keys]\n"
    "           create TPM-held device keys, bind this machine to the license\n"
    "  run EXE [--] [ARGS...]  (needs the build's launch config: EXE.vsg.json, or --vsg PATH)\n"
    "           refresh the credential if needed and start a packed EXE\n"
    "  migrate --server URL --pin-pem CA.pem --token TOKEN [--telemetry] [--software-keys]\n"
    "           redeem a support-issued migration token on new hardware\n"
    "  hwid     print this machine's hashed HWID vector (JSON)\n"
    "  status   print the registration (no secrets)\n"
    "  forget   delete this registration's device keys and state\n"
    "\n"
    "State defaults to %LOCALAPPDATA%\\LetheShardBroker (DPAPI-protected).\n";

typedef struct {
    const wchar_t *state_dir;
    const wchar_t *server, *pin_pem, *license, *token;
    const wchar_t *vsg_config;
    int telemetry, software_keys;
    const wchar_t *exe;
    wchar_t **args;
    int argc;
} options;

static int fail(const char *what)
{
    eprintf("broker: %s%s%s\n", what, what[0] ? ": " : "", err_get());
    return 2;
}

static char *u8(const wchar_t *w)
{
    return w ? wide_to_utf8(w) : NULL;
}

/* ------------------------------------------------------------------------ */
static int read_pin(const wchar_t *path, char **pem)
{
    uint8_t *data;
    size_t length;
    if (read_file(path, &data, &length)) return -1;
    *pem = (char *)data;
    if (!strstr(*pem, "-----BEGIN CERTIFICATE-----")) {
        free(data);
        err_set("the pin PEM holds no certificate");
        return -1;
    }
    return 0;
}

/* GetFullPathNameW into full[MAX_PATH]. When the buffer is too small the call
 * returns the size it needs, which is non-zero and leaves full[] unwritten, so
 * that case must be refused like a failure. */
static int resolve_path(const wchar_t *path, wchar_t full[MAX_PATH])
{
    DWORD n = GetFullPathNameW(path, MAX_PATH, full, NULL);
    if (n == 0 || n >= MAX_PATH) {
        if (n == 0) err_set_win("resolving a path", GetLastError());
        else err_set("the path %ls is longer than %d characters", path, MAX_PATH - 1);
        return -1;
    }
    return 0;
}

static int full_path(const wchar_t *path, char *out, size_t cap)
{
    wchar_t full[MAX_PATH];
    char *utf8;
    if (resolve_path(path, full)) return -1;
    utf8 = wide_to_utf8(full);
    if (!utf8) return -1;
    if (strlen(utf8) >= cap) {
        free(utf8);
        err_set("the path %ls is too long", path);
        return -1;
    }
    strcpy_s(out, cap, utf8);
    free(utf8);
    return 0;
}

/* The shard and its VSG3 frame live on one locked page (kept out of the
 * pagefile, crash dumps aside) for the few milliseconds they exist. */
typedef struct {
    uint8_t shard[32];
    uint8_t frame[40];
} shard_secret;

static shard_secret *secret_alloc(void)
{
    shard_secret *s = (shard_secret *)VirtualAlloc(NULL, sizeof(*s), MEM_COMMIT | MEM_RESERVE,
                                                   PAGE_READWRITE);
    if (s) VirtualLock(s, sizeof(*s));        /* best effort: the working-set quota may say no */
    return s;
}

static void secret_free(shard_secret *s)
{
    if (!s) return;
    secure_zero(s, sizeof(*s));
    VirtualUnlock(s, sizeof(*s));
    VirtualFree(s, 0, MEM_RELEASE);
}

static void report_api(const char *what, const api_error *err)
{
    char text[512];
    api_error_text(err, text, sizeof(text));
    eprintf("broker: %s: %s\n", what, text);
}

/* register and migrate share everything but the call that binds the key. */
static int enroll(const options *o, int migrating)
{
    broker_state state, old;
    broker b;
    api_error err;
    char *server = u8(o->server), *license = u8(o->license), *token = u8(o->token);
    int had_old = 0, rc = 2;

    state_init(&state);
    state_init(&old);
    memset(&b, 0, sizeof(b));
    memset(&err, 0, sizeof(err));    /* read below even when no API call was made */
    b.state = &state;
    if (!server || !o->pin_pem || (migrating ? !token : !license)) {
        err_text(USAGE);
        goto out;
    }
    if (strlen(server) >= sizeof(state.server)) {
        err_set("server URL is too long");
        rc = fail("");
        goto out;
    }
    strcpy_s(state.server, sizeof(state.server), server);
    state.telemetry = o->telemetry;
    if (full_path(o->pin_pem, state.pin_pem, sizeof(state.pin_pem))
        || read_pin(o->pin_pem, &state.pin_pem_data)) {
        rc = fail("reading the pin PEM");
        goto out;
    }
    if (state_exists(o->state_dir) && state_load(o->state_dir, &old) == 0) had_old = 1;

    if (http_open(&b.http, state.server, state.pin_pem_data)) {
        rc = fail("");
        goto out;
    }
    if (hwid_read(&b.vector)) {
        rc = fail("reading the HWID");
        goto out;
    }
    if (ks_create(&b.ks, o->software_keys)) {
        rc = fail("creating the device keys");
        goto out;
    }
    if (broker_new_device_key(&b)
        || (migrating ? api_migrate(&b, token, &err) : api_issue(&b, license, &err))) {
        if (err.code[0]) report_api(migrating ? "migrate" : "register", &err);
        else fail(migrating ? "migrate" : "register");
        ks_delete(&b.ks);
        goto out;
    }
    if (state_save(o->state_dir, &state)) {
        fail("saving the state");
        ks_delete(&b.ks);
        goto out;
    }
    if (had_old) {
        /* The previous registration's keys are no longer referenced. */
        broker previous;
        memset(&previous, 0, sizeof(previous));
        previous.state = &old;
        broker_keys_from_state(&previous);
        if (wcscmp(previous.ks.seal_name, b.ks.seal_name) != 0) ks_delete(&previous.ks);
    }
    out_text(migrating ? "migrated" : "registered");
    out_text(b.ks.tpm ? " (device keys in the TPM)\n"
                      : " (device keys in the software KSP: no TPM)\n");
    rc = 0;
out:
    http_close(&b.http);
    secure_zero(&b.vector, sizeof(b.vector));
    state_free(&state);
    state_free(&old);
    free(server);
    free(license);
    free(token);
    return rc;
}

/* ------------------------------------------------------------------------ */
typedef struct {
    broker *b;
    const wchar_t *state_dir;
    char build_id[65];
    const char *reason;          /* telemetry rechallenge_reason */
    int score;
    int64_t started;
    const launch_config *launch; /* the build's per-pack magics and KR2 domains */
} run_ctx;

/* Expired time shard: rechallenge, or re-issue with the same device key. */
static int refresh(run_ctx *ctx)
{
    api_error err;
    ctx->reason = "expired";
    if (api_rechallenge(ctx->b, &err)) {
        if (err.transport) {
            report_api("rechallenge", &err);
            return -1;
        }
        if (api_issue(ctx->b, ctx->b->state->license_id, &err)) {
            report_api("re-issue", &err);
            return -1;
        }
    }
    if (state_save(ctx->state_dir, ctx->b->state)) {
        fail("saving the state");
        return -1;
    }
    return 0;
}

static void send_telemetry(run_ctx *ctx)
{
    telemetry_metrics metrics;
    api_error err;
    int64_t elapsed;
    if (!ctx->b->state->telemetry) return;
    elapsed = now_ms() - ctx->started;
    metrics.launch_latency_ms = elapsed < 0 ? 0 : (elapsed > 600000 ? 600000 : elapsed);
    metrics.hwid_score = ctx->score;
    metrics.rechallenge_reason = ctx->reason;
    metrics.launch_outcome = "ok";
    if (api_telemetry(ctx->b, &metrics, &err)) {
        char text[512];
        api_error_text(&err, text, sizeof(text));
        eprintf("broker: telemetry not sent: %s\n", text);
    }
}

static int fetch_release(void *context, const uint8_t *hello, size_t hello_len, sbuf *frame)
{
    run_ctx *ctx = (run_ctx *)context;
    api_error err;
    int score = -1, attempt;
    for (attempt = 0; attempt < 2; attempt++) {
        sb_free(frame);
        sb_init(frame);
        if (api_release(ctx->b, ctx->build_id, hello, hello_len, frame, &score, &err,
                        ctx->launch) == 0) {
            if (score >= 0) ctx->score = score;
            send_telemetry(ctx);
            return 0;
        }
        if (attempt == 0 && strcmp(err.code, "envelope_expired") == 0) {
            if (refresh(ctx)) return -1;
            continue;
        }
        break;
    }
    report_api("release", &err);
    return -1;
}

static int cmd_run(const options *o)
{
    broker_state state;
    broker b;
    run_ctx ctx;
    api_error err;
    uint8_t *image = NULL;
    size_t image_len = 0;
    wchar_t exe[MAX_PATH];
    launch_config cfg;
    launch_image program;
    shard_secret *secret = NULL;
    int cfg_loaded, advised = 0, rc = 2, attempt;
    unsigned long code = 0;

    state_init(&state);
    memset(&b, 0, sizeof(b));
    memset(&ctx, 0, sizeof(ctx));
    memset(&program, 0, sizeof(program));
    b.state = &state;
    ctx.b = &b;
    ctx.state_dir = o->state_dir;
    ctx.reason = "none";
    ctx.score = -1;
    ctx.started = now_ms();
    if (!o->exe) {
        err_text(USAGE);
        return 2;
    }
    if (resolve_path(o->exe, exe)) return fail("the program path");
    /* The packer's <exe>.vsg.json sidecar carries this pack's mode, frame
     * magics and KR2 HKDF domains. Without it the broker cannot tell a
     * launch-bound build from a static one (a varied pack has no fixed marker
     * to scan for), and guessing "static" would fetch a launch-bound build's
     * shard with /grant, so it refuses. A malformed sidecar fails closed too. */
    cfg_loaded = launch_config_load(o->vsg_config, exe, &cfg);
    if (cfg_loaded == 0)
        err_set("%ls.vsg.json is missing: a server-shard build runs only with the launch "
                "config the packer wrote next to it (or name it with --vsg PATH)", exe);
    if (cfg_loaded <= 0) {
        rc = fail("");
        goto out;
    }
    ctx.launch = &cfg;
    if (state_load(o->state_dir, &state)) {
        rc = fail("");
        goto out;
    }
    broker_keys_from_state(&b);
    if (http_open(&b.http, state.server, state.pin_pem_data)) {
        rc = fail("");
        goto out;
    }
    if (hwid_read(&b.vector)) {
        rc = fail("reading the HWID");
        goto out;
    }
    /* Measured through a handle that keeps the file from changing until the
     * child has been created from it (launch.h, launch_image). */
    if (launch_image_open(&program, exe, &image, &image_len)
        || pe_content_id(ctx.build_id, image, image_len)) {
        if (image) err_set("%ls is not an x64 PE image", exe);
        rc = fail("");
        goto out;
    }
    free(image);
    image = NULL;

    if (cfg.mode == LAUNCH_CFG_KR2) {
        /* The shard is sealed to the stub's own per-launch key: this broker
         * relays the hello and the sealed release and never holds the shard. */
        if (launch_bound(&program, exe, o->args, o->argc, fetch_release, &ctx,
                         LAUNCH_HELLO_TIMEOUT_MS, &code)) {
            eprintf("broker: launch failed: %s\n", err_get());
            goto out;
        }
        rc = (int)code;
        goto out;
    }

    secret = secret_alloc();
    if (!secret) {
        err_set_win("allocating the shard buffer", GetLastError());
        rc = fail("");
        goto out;
    }
    for (attempt = 0; attempt < 2; attempt++) {
        if (api_grant(&b, ctx.build_id, secret->shard, &ctx.score, &advised, &err) == 0) break;
        if (attempt == 0 && strcmp(err.code, "envelope_expired") == 0) {
            if (refresh(&ctx)) goto out;
            continue;
        }
        report_api("grant", &err);
        goto out;
    }
    if (advised) {
        if (strcmp(ctx.reason, "none") == 0) ctx.reason = "server_advised";
        if (api_rechallenge(&b, &err) == 0) {
            if (state_save(o->state_dir, &state)) fail("saving the state");
        } else {
            char text[512];
            api_error_text(&err, text, sizeof(text));
            eprintf("broker: background refresh failed: %s\n", text);
        }
    }
    send_telemetry(&ctx);
    vsg3_frame(secret->frame, secret->shard, cfg.vsg3_magic);
    secure_zero(secret->shard, sizeof(secret->shard));
    /* launch_static wipes the frame as soon as it is written, before it
     * waits for the program to exit. */
    if (launch_static(&program, exe, o->args, o->argc, secret->frame, sizeof(secret->frame),
                      &code)) {
        rc = fail("launch");
        goto out;
    }
    rc = (int)code;
out:
    secret_free(secret);
    launch_image_close(&program);
    free(image);
    http_close(&b.http);
    state_free(&state);
    return rc;
}

/* ------------------------------------------------------------------------ */
static int cmd_hwid(void)
{
    hwid_vector v;
    sbuf b;
    if (hwid_read(&v)) return fail("reading the HWID");
    sb_init(&b);
    hwid_json(&b, &v);
    sb_putc(&b, '\n');
    out_text(sb_cstr(&b));
    sb_free(&b);
    return 0;
}

static int cmd_status(const options *o)
{
    broker_state state;
    sbuf b;
    char *seal, *tls;
    state_init(&state);
    if (state_load(o->state_dir, &state)) return fail("");
    seal = wide_to_utf8(state.seal_key_name);
    tls = wide_to_utf8(state.tls_key_name);
    sb_init(&b);
    sb_puts(&b, "{\"server\":");
    sb_json_string(&b, state.server);
    sb_puts(&b, ",\"license_id\":");
    sb_json_string(&b, state.license_id);
    sb_puts(&b, ",\"key_storage\":");
    sb_json_string(&b, state.key_storage);
    sb_puts(&b, ",\"seal_key_name\":");
    sb_json_string(&b, seal ? seal : "");
    sb_puts(&b, ",\"tls_key_name\":");
    sb_json_string(&b, tls ? tls : "");
    sb_puts(&b, ",\"seal_padding\":");
    sb_json_string(&b, state.seal_padding);
    sb_puts(&b, ",\"device_pubkey\":\"");
    sb_hex(&b, state.device_pubkey, 32);
    sb_puts(&b, "\",\"tls_pubkey\":\"");
    sb_hex(&b, state.tls_pubkey, 65);
    sb_puts(&b, state.telemetry ? "\",\"telemetry\":true" : "\",\"telemetry\":false");
    sb_puts(&b, ",\"issued_at\":");
    sb_i64(&b, state.issued_at);
    sb_puts(&b, ",\"has_client_certificate\":");
    sb_puts(&b, state.client_certificate_len ? "true" : "false");
    sb_puts(&b, "}\n");
    out_text(sb_cstr(&b));
    sb_free(&b);
    free(seal);
    free(tls);
    state_free(&state);
    return 0;
}

static int cmd_forget(const options *o)
{
    broker_state state;
    broker b;
    state_init(&state);
    memset(&b, 0, sizeof(b));
    if (state_load(o->state_dir, &state)) return fail("");
    b.state = &state;
    broker_keys_from_state(&b);
    if (ks_delete(&b.ks)) {
        /* Keep the state: it names the keys, so forget can be retried. */
        state_free(&state);
        return fail("");
    }
    state_delete(o->state_dir);
    state_free(&state);
    out_text("forgotten\n");
    return 0;
}

/* ------------------------------------------------------------------------ */
int wmain(int argc, wchar_t **argv)
{
    options o;
    const wchar_t *command = NULL;
    wchar_t *default_dir = state_default_dir();
    int i, rc;

    memset(&o, 0, sizeof(o));
    o.state_dir = default_dir;
    for (i = 1; i < argc; i++) {
        const wchar_t *a = argv[i];
        if (command && wcscmp(command, L"run") == 0 && o.exe) {
            /* Everything after the EXE belongs to the program ("--" optional). */
            if (o.argc == 0 && wcscmp(a, L"--") == 0 && !o.args) {
                o.args = argv + i + 1;
                o.argc = argc - i - 1;
                break;
            }
            o.args = argv + i;
            o.argc = argc - i;
            break;
        }
        if (wcscmp(a, L"--state") == 0 && i + 1 < argc) o.state_dir = argv[++i];
        else if (wcscmp(a, L"--vsg") == 0 && i + 1 < argc) o.vsg_config = argv[++i];
        else if (wcscmp(a, L"--server") == 0 && i + 1 < argc) o.server = argv[++i];
        else if (wcscmp(a, L"--pin-pem") == 0 && i + 1 < argc) o.pin_pem = argv[++i];
        else if (wcscmp(a, L"--license") == 0 && i + 1 < argc) o.license = argv[++i];
        else if (wcscmp(a, L"--token") == 0 && i + 1 < argc) o.token = argv[++i];
        else if (wcscmp(a, L"--telemetry") == 0) o.telemetry = 1;
        else if (wcscmp(a, L"--software-keys") == 0) o.software_keys = 1;
        else if (wcscmp(a, L"-h") == 0 || wcscmp(a, L"--help") == 0) {
            out_text(USAGE);
            free(default_dir);
            return 0;
        } else if (!command) command = a;
        else if (wcscmp(command, L"run") == 0 && !o.exe) o.exe = a;
        else {
            err_text(USAGE);
            free(default_dir);
            return 2;
        }
    }
    if (!command || !o.state_dir) {
        err_text(USAGE);
        free(default_dir);
        return 2;
    }
    if (wcscmp(command, L"register") == 0) rc = enroll(&o, 0);
    else if (wcscmp(command, L"migrate") == 0) rc = enroll(&o, 1);
    else if (wcscmp(command, L"run") == 0) rc = cmd_run(&o);
    else if (wcscmp(command, L"hwid") == 0) rc = cmd_hwid();
    else if (wcscmp(command, L"status") == 0) rc = cmd_status(&o);
    else if (wcscmp(command, L"forget") == 0) rc = cmd_forget(&o);
    else {
        err_text(USAGE);
        rc = 2;
    }
    free(default_dir);
    return rc;
}
