#define SECURITY_WIN32
#include "http.h"

#include "util.h"

#include <windows.h>
#include <sspi.h>
#include <schannel.h>
#include <wincrypt.h>
#include <winhttp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char PROTOCOL_HEADER[] = "3.0.0";

static int load_pins(HCERTSTORE store, const char *pem)
{
    static const char begin[] = "-----BEGIN CERTIFICATE-----";
    static const char end[] = "-----END CERTIFICATE-----";
    const char *p = pem;
    int count = 0;
    for (;;) {
        const char *start = strstr(p, begin), *stop;
        BYTE der[16384];
        DWORD der_len = sizeof(der);
        if (!start) break;
        stop = strstr(start, end);
        if (!stop) break;
        stop += sizeof(end) - 1;
        if (!CryptStringToBinaryA(start, (DWORD)(stop - start), CRYPT_STRING_BASE64HEADER, der,
                                  &der_len, NULL, NULL)
            || !CertAddEncodedCertificateToStore(store, X509_ASN_ENCODING, der, der_len,
                                                 CERT_STORE_ADD_ALWAYS, NULL)) {
            err_set_win("parsing the pinned CA PEM", GetLastError());
            return -1;
        }
        count++;
        p = stop;
    }
    if (!count) {
        err_set("the pinned CA PEM holds no certificate");
        return -1;
    }
    return 0;
}

int http_open(http_client *c, const char *url, const char *pin_pem)
{
    URL_COMPONENTS parts;
    wchar_t *wide = utf8_to_wide(url);
    wchar_t host[256] = {0}, path[512] = {0};
    char *path8;
    DWORD protocols = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
    CERT_CHAIN_ENGINE_CONFIG config;
    HCERTCHAINENGINE engine = NULL;

    memset(c, 0, sizeof(*c));
    if (!wide) {
        err_set("bad server URL");
        return -1;
    }
    memset(&parts, 0, sizeof(parts));
    parts.dwStructSize = sizeof(parts);
    parts.lpszHostName = host;
    parts.dwHostNameLength = sizeof(host) / sizeof(host[0]);
    parts.lpszUrlPath = path;
    parts.dwUrlPathLength = sizeof(path) / sizeof(path[0]);
    if (!WinHttpCrackUrl(wide, 0, 0, &parts) || parts.nScheme != INTERNET_SCHEME_HTTPS) {
        free(wide);
        err_set("the shard server URL must be https://host[:port][/path]");
        return -1;
    }
    free(wide);
    wcscpy_s(c->host, 256, host);
    c->port = parts.nPort;
    path8 = wide_to_utf8(path);
    if (!path8) return -1;
    strcpy_s(c->base_path, sizeof(c->base_path), path8);
    free(path8);
    while (c->base_path[0] && c->base_path[strlen(c->base_path) - 1] == '/')
        c->base_path[strlen(c->base_path) - 1] = 0;

    c->pin_store = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, CERT_STORE_CREATE_NEW_FLAG, NULL);
    if (!c->pin_store || load_pins((HCERTSTORE)c->pin_store, pin_pem)) {
        http_close(c);
        return -1;
    }
    memset(&config, 0, sizeof(config));
    config.cbSize = sizeof(config);
    config.hExclusiveRoot = (HCERTSTORE)c->pin_store;
    config.dwExclusiveFlags = CERT_CHAIN_EXCLUSIVE_ENABLE_CA_FLAG;
    if (!CertCreateCertificateChainEngine(&config, &engine)) {
        err_set_win("creating the pinned chain engine", GetLastError());
        http_close(c);
        return -1;
    }
    c->engine = engine;

    c->session = WinHttpOpen(L"LetheShardBroker/1.0", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                             WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!c->session) {
        err_set_win("WinHttpOpen", GetLastError());
        http_close(c);
        return -1;
    }
    if (!WinHttpSetOption(c->session, WINHTTP_OPTION_SECURE_PROTOCOLS, &protocols,
                          sizeof(protocols))) {
        err_set_win("restricting WinHTTP to TLS 1.3 (needs Windows 11 / Server 2022)",
                    GetLastError());
        http_close(c);
        return -1;
    }
    {
        DWORD never = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
        if (!WinHttpSetOption(c->session, WINHTTP_OPTION_REDIRECT_POLICY, &never,
                              sizeof(never))) {
            err_set_win("disabling redirects", GetLastError());
            http_close(c);
            return -1;
        }
    }
    WinHttpSetTimeouts(c->session, 15000, 15000, 15000, 15000);
    c->connect = WinHttpConnect(c->session, c->host, c->port, 0);
    if (!c->connect) {
        err_set_win("WinHttpConnect", GetLastError());
        http_close(c);
        return -1;
    }
    return 0;
}

/* The pin check: run with the request's headers sent and its body not. */
static int verify_peer(http_client *c, HINTERNET request)
{
    PCCERT_CONTEXT server = NULL;
    PCCERT_CHAIN_CONTEXT chain = NULL;
    DWORD size = sizeof(server);
    CERT_CHAIN_PARA para;
    LPSTR usages[1] = {szOID_PKIX_KP_SERVER_AUTH};
    SSL_EXTRA_CERT_CHAIN_POLICY_PARA ssl;
    CERT_CHAIN_POLICY_PARA policy;
    CERT_CHAIN_POLICY_STATUS status;
    WINHTTP_SECURITY_INFO info;
    PCCERT_CONTEXT root, found;
    int rc = -1;

    size = sizeof(info);
    memset(&info, 0, sizeof(info));
    if (!WinHttpQueryOption(request, WINHTTP_OPTION_SECURITY_INFO, &info, &size)) {
        err_set_win("reading the negotiated TLS parameters", GetLastError());
        return -1;
    }
    if (!(info.ConnectionInfo.dwProtocol & SP_PROT_TLS1_3_CLIENT)) {
        err_set("the server negotiated something other than TLS 1.3 (0x%lx); refused",
                (unsigned long)info.ConnectionInfo.dwProtocol);
        return -1;
    }

    size = sizeof(server);
    if (!WinHttpQueryOption(request, WINHTTP_OPTION_SERVER_CERT_CONTEXT, &server, &size)
        || !server) {
        err_set_win("reading the server certificate", GetLastError());
        return -1;
    }
    memset(&para, 0, sizeof(para));
    para.cbSize = sizeof(para);
    para.RequestedUsage.dwType = USAGE_MATCH_TYPE_AND;
    para.RequestedUsage.Usage.cUsageIdentifier = 1;
    para.RequestedUsage.Usage.rgpszUsageIdentifier = usages;
    if (!CertGetCertificateChain((HCERTCHAINENGINE)c->engine, server, NULL, server->hCertStore,
                                 &para, 0, NULL, &chain)) {
        err_set_win("building the server certificate chain", GetLastError());
        goto done;
    }
    if (chain->TrustStatus.dwErrorStatus != CERT_TRUST_NO_ERROR) {
        err_set("the server certificate does not chain to the pinned CA (trust status 0x%lx); "
                "refused", (unsigned long)chain->TrustStatus.dwErrorStatus);
        goto done;
    }
    memset(&ssl, 0, sizeof(ssl));
    ssl.cbSize = sizeof(ssl);
    ssl.dwAuthType = AUTHTYPE_SERVER;
    ssl.pwszServerName = c->host;
    memset(&policy, 0, sizeof(policy));
    policy.cbSize = sizeof(policy);
    policy.pvExtraPolicyPara = &ssl;
    memset(&status, 0, sizeof(status));
    status.cbSize = sizeof(status);
    if (!CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_SSL, chain, &policy, &status)
        || status.dwError != 0) {
        err_set_win("the pinned server certificate policy check", status.dwError
                    ? status.dwError : GetLastError());
        goto done;
    }
    /* Belt and braces: the anchor must be one of the pinned certificates. */
    root = chain->rgpChain[0]->rgpElement[chain->rgpChain[0]->cElement - 1]->pCertContext;
    found = CertFindCertificateInStore((HCERTSTORE)c->pin_store, X509_ASN_ENCODING, 0,
                                       CERT_FIND_EXISTING, root, NULL);
    if (!found) {
        err_set("the server certificate chain ends outside the pinned CA; refused");
        goto done;
    }
    CertFreeCertificateContext(found);
    rc = 0;
done:
    if (chain) CertFreeCertificateChain(chain);
    CertFreeCertificateContext(server);
    return rc;
}

typedef struct {
    http_client *c;
    int checked;            /* SENDING_REQUEST seen and the peer verified */
    int refused;            /* the peer failed: the request handle was closed unsent */
} peer_gate;

/* WinHTTP reports SENDING_REQUEST once the TLS handshake is done and before it
 * writes the request line and headers: the earliest point at which the server
 * certificate can be checked. A peer that fails the pin check is cut off here
 * by closing the request, so it never receives a byte of the request (it has
 * seen the TLS 1.3 handshake, including a client certificate if one is set). */
static void CALLBACK on_request_status(HINTERNET handle, DWORD_PTR context, DWORD status,
                                       LPVOID info, DWORD info_len)
{
    peer_gate *gate = (peer_gate *)context;
    (void)info;
    (void)info_len;
    if (status != WINHTTP_CALLBACK_STATUS_SENDING_REQUEST || !gate || gate->refused) return;
    if (verify_peer(gate->c, handle)) {
        gate->refused = 1;
        WinHttpCloseHandle(handle);
        return;
    }
    gate->checked = 1;
}

int http_request(http_client *c, const wchar_t *method, const char *path, const char *body,
                 size_t body_len, const void *client_cert, http_response *out)
{
    HINTERNET request = NULL;
    peer_gate gate;
    char full[1024];
    wchar_t *wpath = NULL, headers[256];
    char request_id[37];
    /* No keep-alive (each request is its own checked connection) and no
     * redirects (a followed redirect would open a connection this file never
     * checks, with WinHTTP's own CA check relaxed). */
    DWORD flags = SECURITY_FLAG_IGNORE_UNKNOWN_CA;
    DWORD feature = WINHTTP_DISABLE_KEEP_ALIVE | WINHTTP_DISABLE_REDIRECTS;
    DWORD status = 0, size, retry = 0;
    int rc = -1;

    memset(out, 0, sizeof(*out));
    memset(&gate, 0, sizeof(gate));
    gate.c = c;
    out->retry_after = -1;
    if (snprintf(full, sizeof(full), "%s%s", c->base_path, path) >= (int)sizeof(full)) return -1;
    wpath = utf8_to_wide(full);
    if (!wpath) return -1;
    request = WinHttpOpenRequest(c->connect, method, wpath, NULL, WINHTTP_NO_REFERER,
                                 WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
    free(wpath);
    if (!request) {
        err_set_win("WinHttpOpenRequest", GetLastError());
        return -1;
    }
    if (!WinHttpSetOption(request, WINHTTP_OPTION_SECURITY_FLAGS, &flags, sizeof(flags))
        || !WinHttpSetOption(request, WINHTTP_OPTION_DISABLE_FEATURE, &feature, sizeof(feature))
        || !WinHttpSetOption(request, WINHTTP_OPTION_CLIENT_CERT_CONTEXT,
                             client_cert ? (LPVOID)client_cert : WINHTTP_NO_CLIENT_CERT_CONTEXT,
                             client_cert ? sizeof(CERT_CONTEXT) : 0)) {
        err_set_win("configuring the request", GetLastError());
        goto done;
    }
    if (WinHttpSetStatusCallback(request, on_request_status, WINHTTP_CALLBACK_FLAG_SEND_REQUEST,
                                 0) == WINHTTP_INVALID_STATUS_CALLBACK) {
        err_set_win("installing the pin check", GetLastError());
        goto done;
    }
    random_uuid(request_id);
    swprintf(headers, sizeof(headers) / sizeof(headers[0]),
             L"Content-Type: application/json\r\nX-Shard-Protocol: %hs\r\nX-Request-Id: %hs\r\n",
             PROTOCOL_HEADER, request_id);
    if (!WinHttpSendRequest(request, headers, (DWORD)-1L, WINHTTP_NO_REQUEST_DATA, 0,
                            (DWORD)body_len, (DWORD_PTR)&gate)) {
        DWORD error = GetLastError();
        if (gate.refused) {
            /* verify_peer said why; the callback already closed the request. */
            request = NULL;
            goto done;
        }
        if (error == ERROR_WINHTTP_SECURE_FAILURE || error == ERROR_WINHTTP_SECURE_CHANNEL_ERROR)
            err_set_win("the TLS 1.3 handshake with the shard server", error);
        else if (error == ERROR_WINHTTP_CLIENT_AUTH_CERT_NEEDED)
            err_set_win("the server asked for a client certificate the broker could not give",
                        error);
        else
            err_set_win("connecting to the shard server", error);
        goto done;
    }
    if (gate.refused) {
        request = NULL;
        goto done;
    }
    /* Checked again on the request as sent (and the only check should WinHTTP
     * ever skip the callback): nothing of the body has left yet. */
    if (verify_peer(c, request)) goto done;
    if (body_len) {
        DWORD written = 0;
        if (!WinHttpWriteData(request, body, (DWORD)body_len, &written) || written != body_len) {
            err_set_win("sending the request body", GetLastError());
            goto done;
        }
    }
    if (!WinHttpReceiveResponse(request, NULL)) {
        err_set_win("receiving the response", GetLastError());
        goto done;
    }
    size = sizeof(status);
    if (!WinHttpQueryHeaders(request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                             WINHTTP_HEADER_NAME_BY_INDEX, &status, &size,
                             WINHTTP_NO_HEADER_INDEX)) {
        err_set_win("reading the status code", GetLastError());
        goto done;
    }
    out->status = status;
    size = sizeof(retry);
    if (WinHttpQueryHeaders(request, WINHTTP_QUERY_RETRY_AFTER | WINHTTP_QUERY_FLAG_NUMBER,
                            WINHTTP_HEADER_NAME_BY_INDEX, &retry, &size, WINHTTP_NO_HEADER_INDEX))
        out->retry_after = (long)retry;
    out->body = (char *)malloc(HTTP_MAX_RESPONSE + 2);
    if (!out->body) goto done;
    for (;;) {
        DWORD got = 0;
        if (!WinHttpReadData(request, out->body + out->body_len,
                             (DWORD)(HTTP_MAX_RESPONSE + 1 - out->body_len), &got)) {
            err_set_win("reading the response body", GetLastError());
            goto done;
        }
        if (got == 0) break;
        out->body_len += got;
        if (out->body_len > HTTP_MAX_RESPONSE) {
            err_set("the shard server response is too large");
            goto done;
        }
    }
    out->body[out->body_len] = 0;
    rc = 0;
done:
    if (request) WinHttpCloseHandle(request);
    if (rc) http_response_free(out);
    return rc;
}

void http_response_free(http_response *r)
{
    free(r->body);
    r->body = NULL;
    r->body_len = 0;
}

void http_close(http_client *c)
{
    if (c->connect) WinHttpCloseHandle(c->connect);
    if (c->session) WinHttpCloseHandle(c->session);
    if (c->engine) CertFreeCertificateChainEngine((HCERTCHAINENGINE)c->engine);
    if (c->pin_store) CertCloseStore((HCERTSTORE)c->pin_store, 0);
    memset(c, 0, sizeof(*c));
}
