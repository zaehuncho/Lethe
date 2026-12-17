#define COBJMACROS
#include "hwid.h"

#include "util.h"

#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <wbemidl.h>
#include <stdlib.h>
#include <string.h>

static char *dup_utf8(const wchar_t *text)
{
    char *out = wide_to_utf8(text ? text : L"");
    if (!out) {
        out = (char *)malloc(1);
        if (out) out[0] = 0;
    }
    return out;
}

/* VARIANT -> wide string as PowerShell's "$(...)" would render a string or
 * integer property; NULL/empty becomes "". Caller frees. */
static wchar_t *variant_text(VARIANT *v)
{
    VARIANT converted;
    wchar_t *out;
    size_t n;
    if (v->vt == VT_NULL || v->vt == VT_EMPTY) {
        out = (wchar_t *)calloc(1, sizeof(wchar_t));
        return out;
    }
    VariantInit(&converted);
    if (FAILED(VariantChangeTypeEx(&converted, v, MAKELCID(MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US), SORT_DEFAULT), 0, VT_BSTR))) {
        out = (wchar_t *)calloc(1, sizeof(wchar_t));
        return out;
    }
    n = SysStringLen(converted.bstrVal);
    out = (wchar_t *)malloc((n + 1) * sizeof(wchar_t));
    if (out) {
        memcpy(out, converted.bstrVal, n * sizeof(wchar_t));
        out[n] = 0;
    }
    VariantClear(&converted);
    return out;
}

static wchar_t *get_prop(IWbemClassObject *obj, const wchar_t *name)
{
    VARIANT v;
    wchar_t *out;
    VariantInit(&v);
    if (FAILED(IWbemClassObject_Get(obj, name, 0, &v, NULL, NULL)))
        return (wchar_t *)calloc(1, sizeof(wchar_t));
    out = variant_text(&v);
    VariantClear(&v);
    return out;
}

static int get_u32(IWbemClassObject *obj, const wchar_t *name, unsigned long *out)
{
    VARIANT v;
    int rc = -1;
    VariantInit(&v);
    if (SUCCEEDED(IWbemClassObject_Get(obj, name, 0, &v, NULL, NULL))) {
        VARIANT converted;
        VariantInit(&converted);
        if (v.vt != VT_NULL && SUCCEEDED(VariantChangeType(&converted, &v, 0, VT_UI4))) {
            *out = converted.ulVal;
            rc = 0;
        }
        VariantClear(&converted);
    }
    VariantClear(&v);
    return rc;
}

/* .NET String.Trim(): Char.IsWhiteSpace at both ends. */
static int is_dotnet_space(wchar_t c)
{
    return (c >= 0x09 && c <= 0x0D) || c == 0x20 || c == 0x85 || c == 0xA0 || c == 0x1680
           || (c >= 0x2000 && c <= 0x200A) || c == 0x2028 || c == 0x2029 || c == 0x202F
           || c == 0x205F || c == 0x3000;
}

static void trim_wide(wchar_t *text)
{
    size_t start = 0, end = wcslen(text);
    while (start < end && is_dotnet_space(text[start])) start++;
    while (end > start && is_dotnet_space(text[end - 1])) end--;
    memmove(text, text + start, (end - start) * sizeof(wchar_t));
    text[end - start] = 0;
}

static IEnumWbemClassObject *query(IWbemServices *svc, const wchar_t *wql)
{
    IEnumWbemClassObject *e = NULL;
    BSTR language = SysAllocString(L"WQL"), text = SysAllocString(wql);
    HRESULT hr = IWbemServices_ExecQuery(svc, language, text,
                                         WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
                                         NULL, &e);
    SysFreeString(language);
    SysFreeString(text);
    return SUCCEEDED(hr) ? e : NULL;
}

static IWbemClassObject *next(IEnumWbemClassObject *e)
{
    IWbemClassObject *obj = NULL;
    ULONG got = 0;
    if (!e || FAILED(IEnumWbemClassObject_Next(e, (LONG)WBEM_INFINITE, 1, &obj, &got)) || got == 0)
        return NULL;
    return obj;
}

static wchar_t *read_cpu(IWbemServices *svc)
{
    IEnumWbemClassObject *e = query(svc, L"SELECT Name, Manufacturer, Description FROM Win32_Processor");
    IWbemClassObject *obj = next(e);
    wchar_t *name = NULL, *maker = NULL, *description = NULL, *out;
    size_t n;
    if (obj) {
        name = get_prop(obj, L"Name");
        maker = get_prop(obj, L"Manufacturer");
        description = get_prop(obj, L"Description");
        IWbemClassObject_Release(obj);
    }
    if (e) IEnumWbemClassObject_Release(e);
    n = (name ? wcslen(name) : 0) + (maker ? wcslen(maker) : 0)
        + (description ? wcslen(description) : 0) + 3;
    out = (wchar_t *)malloc(n * sizeof(wchar_t));
    if (out) swprintf(out, n, L"%s|%s|%s", name ? name : L"", maker ? maker : L"",
                      description ? description : L"");
    free(name);
    free(maker);
    free(description);
    return out;
}

static wchar_t *read_first(IWbemServices *svc, const wchar_t *wql, const wchar_t *property)
{
    IEnumWbemClassObject *e = query(svc, wql);
    IWbemClassObject *obj = next(e);
    wchar_t *out = NULL;
    if (obj) {
        out = get_prop(obj, property);
        IWbemClassObject_Release(obj);
    }
    if (e) IEnumWbemClassObject_Release(e);
    return out ? out : (wchar_t *)calloc(1, sizeof(wchar_t));
}

static wchar_t *read_drive(IWbemServices *svc)
{
    /* Sort-Object Index | Select-Object -First 1 (stable: first of equal keys). */
    IEnumWbemClassObject *e = query(svc, L"SELECT Index, SerialNumber FROM Win32_DiskDrive");
    IWbemClassObject *obj;
    wchar_t *best = NULL;
    unsigned long best_index = 0;
    int have = 0, best_has_index = 0;
    while ((obj = next(e)) != NULL) {
        unsigned long index = 0;
        int has_index = get_u32(obj, L"Index", &index) == 0;
        /* PowerShell sorts a $null Index before any number; ties keep the first. */
        int better = !have || (!has_index && best_has_index)
                     || (has_index && best_has_index && index < best_index);
        if (better) {
            free(best);
            best = get_prop(obj, L"SerialNumber");
            best_index = index;
            best_has_index = has_index;
            have = 1;
        }
        IWbemClassObject_Release(obj);
    }
    if (e) IEnumWbemClassObject_Release(e);
    if (!best) best = (wchar_t *)calloc(1, sizeof(wchar_t));
    if (best) trim_wide(best);
    return best;
}

static wchar_t *read_mac(IWbemServices *svc)
{
    IEnumWbemClassObject *e = query(
        svc, L"SELECT DeviceID, MACAddress FROM Win32_NetworkAdapter "
             L"WHERE PhysicalAdapter=True AND MACAddress IS NOT NULL");
    IWbemClassObject *obj;
    wchar_t *best_id = NULL, *best_mac = NULL;
    while ((obj = next(e)) != NULL) {
        wchar_t *id = get_prop(obj, L"DeviceID");
        if (id && (!best_id || CompareStringEx(LOCALE_NAME_USER_DEFAULT, LINGUISTIC_IGNORECASE,
                                               id, -1, best_id, -1, NULL, NULL, 0)
                                   == CSTR_LESS_THAN)) {
            free(best_id);
            free(best_mac);
            best_id = id;
            best_mac = get_prop(obj, L"MACAddress");
        } else {
            free(id);
        }
        IWbemClassObject_Release(obj);
    }
    if (e) IEnumWbemClassObject_Release(e);
    free(best_id);
    return best_mac ? best_mac : (wchar_t *)calloc(1, sizeof(wchar_t));
}

static wchar_t *read_machine_guid(void)
{
    wchar_t value[256];
    DWORD size = sizeof(value);
    if (RegGetValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Cryptography", L"MachineGuid",
                     RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY, NULL, value, &size) != ERROR_SUCCESS)
        value[0] = 0;
    return _wcsdup(value);
}

int hwid_read_strings(hwid_strings *out)
{
    HRESULT hr;
    int uninit = 0, rc = -1;
    IWbemLocator *locator = NULL;
    IWbemServices *svc = NULL;
    BSTR ns = NULL;
    wchar_t *cpu = NULL, *mb = NULL, *os = NULL, *drive = NULL, *mac = NULL;

    memset(out, 0, sizeof(*out));
    hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (SUCCEEDED(hr)) uninit = 1;
    else if (hr != RPC_E_CHANGED_MODE) {
        err_set_win("CoInitializeEx", (unsigned long)hr);
        return -1;
    }
    hr = CoInitializeSecurity(NULL, -1, NULL, NULL, RPC_C_AUTHN_LEVEL_DEFAULT,
                              RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE, NULL);
    if (FAILED(hr) && hr != RPC_E_TOO_LATE) {
        err_set_win("CoInitializeSecurity", (unsigned long)hr);
        goto done;
    }
    hr = CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator,
                          (void **)&locator);
    if (FAILED(hr)) {
        err_set_win("connecting to WMI", (unsigned long)hr);
        goto done;
    }
    ns = SysAllocString(L"ROOT\\CIMV2");
    hr = IWbemLocator_ConnectServer(locator, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
    if (FAILED(hr)) {
        err_set_win("opening ROOT\\CIMV2", (unsigned long)hr);
        goto done;
    }
    hr = CoSetProxyBlanket((IUnknown *)svc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, NULL,
                           RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE);
    if (FAILED(hr)) {
        err_set_win("CoSetProxyBlanket", (unsigned long)hr);
        goto done;
    }
    cpu = read_cpu(svc);
    mb = read_first(svc, L"SELECT UUID FROM Win32_ComputerSystemProduct", L"UUID");
    os = read_machine_guid();
    drive = read_drive(svc);
    mac = read_mac(svc);
    if (!cpu || !mb || !os || !drive || !mac) {
        err_set("out of memory reading the HWID");
        goto done;
    }
    out->cpu = dup_utf8(cpu);
    out->mb = dup_utf8(mb);
    out->os = dup_utf8(os);
    out->drive = dup_utf8(drive);
    out->mac = dup_utf8(mac);
    rc = (out->cpu && out->mb && out->os && out->drive && out->mac) ? 0 : -1;
done:
    free(cpu);
    free(mb);
    free(os);
    free(drive);
    free(mac);
    if (ns) SysFreeString(ns);
    if (svc) IWbemServices_Release(svc);
    if (locator) IWbemLocator_Release(locator);
    if (uninit) CoUninitialize();
    if (rc) hwid_strings_free(out);
    return rc;
}

void hwid_strings_free(hwid_strings *s)
{
    free(s->cpu);
    free(s->mb);
    free(s->os);
    free(s->drive);
    free(s->mac);
    memset(s, 0, sizeof(*s));
}

int hwid_read(hwid_vector *out)
{
    hwid_strings s;
    int rc;
    if (hwid_read_strings(&s)) return -1;
    rc = hwid_from_strings(out, s.cpu, s.mb, s.os, s.drive, s.mac);
    hwid_strings_free(&s);
    return rc;
}
