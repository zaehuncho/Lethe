/* String-encryption corpus: narrow, wide, embedded NUL, strings reached only
 * through a global table, a string in a lethe_skip function, and many threads
 * racing to the first use of one string. Output is deterministic. */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

/* Used by a global initializer: the pass must leave these untouched. */
static const char *const table[] = { "corpus-table-alpha", "corpus-table-beta" };
static volatile int g_index = 1;
static volatile LONG g_ok;

__attribute__((annotate("lethe_skip"), noinline))
static const char *skipped(void) { return "corpus-skip-literal"; }

__attribute__((noinline)) static const char *pick(int i)
{
    return i ? "corpus-secret-one" : "corpus-secret-zero";
}

__attribute__((noinline)) static size_t wide_len(void)
{
    return wcslen(L"corpus-secret-wide");
}

static DWORD WINAPI racer(LPVOID p)
{
    /* volatile: keeps -O2 from folding the checks and dropping the string */
    const char *volatile s = "corpus-secret-race-0123456789abcdefghijklmnopqrstuvwxyz";
    (void)p;
    if (strlen(s) == 55 && s[54] == 'z' && s[0] == 'c' && s[18] == '-')
        InterlockedIncrement(&g_ok);
    return 0;
}

int main(void)
{
    HANDLE threads[32];
    unsigned i;
    printf("%s %s\n", pick(0), pick(1));
    printf("wide=%u\n", (unsigned)wide_len());
    wprintf(L"%ls\n", L"corpus-secret-wprintf");
    printf("table=%s\n", table[g_index]);
    printf("skip=%s\n", skipped());
    printf("embedded=%u\n", (unsigned)sizeof("corpus\0secret"));
    for (i = 0; i < 32; ++i)
        threads[i] = CreateThread(NULL, 0, racer, NULL, 0, NULL);
    WaitForMultipleObjects(32, threads, TRUE, INFINITE);
    for (i = 0; i < 32; ++i)
        CloseHandle(threads[i]);
    printf("race=%ld\n", g_ok);
    return 0;
}
