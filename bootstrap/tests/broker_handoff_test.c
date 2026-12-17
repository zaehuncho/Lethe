#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <stdio.h>
#include <string.h>

#include "broker_binding.h"
#include "broker_handoff.h"

int main(void)
{
    /* SHA-256("abc") anchors the file-handle hashing regression vector. */
    char path[MAX_PATH] = {0};
    char digest[65] = {0};
    DWORD path_length = GetTempPathA((DWORD)sizeof(path), path);
    HANDLE file;
    DWORD written = 0;
    int elevated = 0;

    if (path_length == 0 || path_length >= sizeof(path)
        || snprintf(path + path_length, sizeof(path) - path_length,
                    "lethe-broker-handoff-test.bin") < 0) {
        return 1;
    }
    file = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                       FILE_ATTRIBUTE_TEMPORARY, NULL);
    if (file == INVALID_HANDLE_VALUE) return 1;
    if (!WriteFile(file, "abc", 3, &written, NULL) || written != 3
        || !lethe_sha256_file_handle(file, digest)
        || strcmp(digest, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") != 0
        || !lethe_current_process_elevated(&elevated)
        /* The marker is the configured prefix followed by exactly the digest. */
        || strlen(LETHE_BROKER_SHA256_HEX) != 64
        || strlen(LETHE_BROKER_SHA256_MARKER)
               != strlen(LETHE_BROKER_BINDING_MARKER_PREFIX) + 64
        || strncmp(LETHE_BROKER_SHA256_MARKER, LETHE_BROKER_BINDING_MARKER_PREFIX,
                   strlen(LETHE_BROKER_BINDING_MARKER_PREFIX)) != 0
        || strcmp(LETHE_BROKER_SHA256_MARKER + strlen(LETHE_BROKER_BINDING_MARKER_PREFIX),
                  LETHE_BROKER_SHA256_HEX) != 0
        /* Configured file names stay bare names that differ from each other. */
        || strpbrk(LETHE_BROKER_EXE_NAME, "\\/:") != NULL
        || strpbrk(LETHE_PACKED_EXE_NAME, "\\/:") != NULL
        || _stricmp(LETHE_BROKER_EXE_NAME, LETHE_PACKED_EXE_NAME) == 0
        || LETHE_PRODUCT_DISPLAY_NAME[0] == '\0') {
        CloseHandle(file);
        DeleteFileA(path);
        return 1;
    }
    CloseHandle(file);
    DeleteFileA(path);
    return 0;
}
