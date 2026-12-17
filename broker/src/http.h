/* HTTPS to the shard server over WinHTTP.
 *
 * - TLS 1.3 only (WINHTTP_OPTION_SECURE_PROTOCOLS), and the negotiated
 *   protocol is checked again after the handshake.
 * - The server certificate must chain, through a CryptoAPI chain engine whose
 *   *exclusive* roots are the deployment's private CA PEM, to one of those
 *   roots, and pass the SSL policy for the URL's host name. Nothing in the
 *   system root store counts. WinHTTP's own check is told to accept the
 *   unknown CA so that ours can run: it runs from the status callback for
 *   WINHTTP_CALLBACK_STATUS_SENDING_REQUEST, after the handshake and before
 *   the request line is written, and a peer that fails it is disconnected
 *   there, unsent (no request line, headers or body). It runs again after the
 *   send, before the JSON body. Under TLS 1.3 the client certificate (below)
 *   travels in the handshake, before any check can run: a peer outside the
 *   pin that asks for one sees that public certificate (subject: the license
 *   ID; extension: the Ed25519 device key), nothing secret.
 * - The client certificate (mutual TLS) is a CERT_CONTEXT whose key is the
 *   device's non-exportable P-256 key in the KSP/TPM; Schannel signs with it.
 * - No keep-alive: every request is its own TLS connection and its own check.
 * - No redirects: a 3xx is returned as an error status, never followed. */
#ifndef LETHE_BROKER_HTTP_H
#define LETHE_BROKER_HTTP_H

#include <stddef.h>
#include <stdint.h>
#include <wchar.h>

typedef struct {
    void *session;
    void *connect;
    void *pin_store;
    void *engine;
    wchar_t host[256];
    unsigned short port;
    char base_path[512];
} http_client;

typedef struct {
    unsigned long status;
    char *body;
    size_t body_len;
    long retry_after;            /* -1 if absent */
} http_response;

#define HTTP_MAX_RESPONSE (64 * 1024)

int http_open(http_client *c, const char *url, const char *pin_pem);
/* body may be NULL for GET. client_cert: PCCERT_CONTEXT or NULL. */
int http_request(http_client *c, const wchar_t *method, const char *path, const char *body,
                 size_t body_len, const void *client_cert, http_response *out);
void http_response_free(http_response *r);
void http_close(http_client *c);

#endif
