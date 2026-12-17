/*
 * First-party, application-shaped corpus for selected-function virtualization.
 *
 * Used by tests/test_native_virtualization_app_corpus.py. Every exported
 * app_* function is a virtualization candidate: checksums and hashes, bit
 * manipulation, table lookups, a tokenizer and an expression evaluator, state
 * machines, a bytecode interpreter, string search and transformation,
 * struct-heavy bookkeeping, recursion, native callbacks, Windows API calls,
 * SEH, scalar floating point and licence-check style comparison logic.
 *
 * main() drives every function over many deterministic inputs and prints one
 * digest line per function, so a packed build must print exactly what the
 * original prints. main() and the corpus_* helpers are not candidates.
 *
 * Written for this repository; no third-party code.
 */
#include <windows.h>
#include <intrin.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define APP __declspec(dllexport) __declspec(noinline)

/* ------------------------------------------------------------------------ */
/* Shared bookkeeping (native, never selected)                               */

volatile uint64_t g_notes;
volatile LONG g_finally_count;

__declspec(noinline) void corpus_note(int value)
{
    g_notes = (g_notes ^ (uint64_t)(uint32_t)value) * 0x100000001B3ull;
}

/* ------------------------------------------------------------------------ */
/* Checksums and hashes                                                      */

APP uint32_t app_crc32_bitwise(const uint8_t *data, size_t size, uint32_t crc)
{
    crc = ~crc;
    for (size_t index = 0; index < size; ++index) {
        crc ^= data[index];
        for (int bit = 0; bit < 8; ++bit) {
            crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
        }
    }
    return ~crc;
}

APP void app_crc32_build_table(uint32_t *table)
{
    for (uint32_t value = 0; value < 256; ++value) {
        uint32_t crc = value;
        for (int bit = 0; bit < 8; ++bit) {
            crc = (crc & 1u) ? (crc >> 1) ^ 0xEDB88320u : crc >> 1;
        }
        table[value] = crc;
    }
}

APP uint32_t app_crc32_table(const uint32_t *table, const uint8_t *data,
                             size_t size, uint32_t crc)
{
    crc = ~crc;
    while (size--) {
        crc = table[(crc ^ *data++) & 0xFFu] ^ (crc >> 8);
    }
    return ~crc;
}

APP uint32_t app_adler32(const uint8_t *data, size_t size)
{
    uint32_t low = 1;
    uint32_t high = 0;
    for (size_t index = 0; index < size; ++index) {
        low = (low + data[index]) % 65521u;
        high = (high + low) % 65521u;
    }
    return (high << 16) | low;
}

APP uint64_t app_fnv1a64(const void *data, size_t size)
{
    const uint8_t *bytes = (const uint8_t *)data;
    uint64_t hash = 0xCBF29CE484222325ull;
    for (size_t index = 0; index < size; ++index) {
        hash ^= bytes[index];
        hash *= 0x100000001B3ull;
    }
    return hash;
}

/* A 64-bit avalanche step with this corpus's own odd multipliers. */
APP uint64_t app_mix64(uint64_t value)
{
    value ^= value >> 31;
    value *= 0x9E6C63D0676A9A99ull;
    value ^= value >> 29;
    value *= 0xC2B2AE3D27D4EB4Full;
    value ^= value >> 32;
    return value;
}

/* ------------------------------------------------------------------------ */
/* Bit manipulation                                                          */

APP uint32_t app_popcount64(uint64_t value)
{
    value = value - ((value >> 1) & 0x5555555555555555ull);
    value = (value & 0x3333333333333333ull)
        + ((value >> 2) & 0x3333333333333333ull);
    value = (value + (value >> 4)) & 0x0F0F0F0F0F0F0F0Full;
    return (uint32_t)((value * 0x0101010101010101ull) >> 56);
}

APP uint32_t app_reverse_bits32(uint32_t value)
{
    value = ((value >> 1) & 0x55555555u) | ((value & 0x55555555u) << 1);
    value = ((value >> 2) & 0x33333333u) | ((value & 0x33333333u) << 2);
    value = ((value >> 4) & 0x0F0F0F0Fu) | ((value & 0x0F0F0F0Fu) << 4);
    value = ((value >> 8) & 0x00FF00FFu) | ((value & 0x00FF00FFu) << 8);
    return (value >> 16) | (value << 16);
}

APP uint32_t app_rotate_mix(uint32_t left, uint32_t right, uint32_t count)
{
    for (int round = 0; round < 4; ++round) {
        left = _rotl(left, (int)(count & 31u)) ^ right;
        right = _rotr(right, (int)((left >> 27) & 31u)) + left;
        count = count * 5u + 3u;
    }
    return left ^ right;
}

APP int app_highest_bit(uint64_t value)
{
    unsigned long index;
    if (!_BitScanReverse64(&index, value)) {
        return -1;
    }
    return (int)index;
}

APP uint64_t app_gray_roundtrip(uint64_t value)
{
    uint64_t gray = value ^ (value >> 1);
    uint64_t back = gray;
    for (uint64_t shift = gray >> 1; shift != 0; shift >>= 1) {
        back ^= shift;
    }
    return (gray << 1) ^ back;
}

/* Packs an 8-bit RGBA colour into RGB565 plus a 1-bit alpha in bit 16. */
APP uint32_t app_pack_rgb565a1(uint32_t rgba)
{
    uint32_t red = (rgba >> 24) & 0xFFu;
    uint32_t green = (rgba >> 16) & 0xFFu;
    uint32_t blue = (rgba >> 8) & 0xFFu;
    uint32_t alpha = rgba & 0xFFu;
    uint32_t packed = ((red * 31u + 127u) / 255u) << 11;
    packed |= ((green * 63u + 127u) / 255u) << 5;
    packed |= (blue * 31u + 127u) / 255u;
    return packed | ((alpha >= 0x80u ? 1u : 0u) << 16);
}

/* ------------------------------------------------------------------------ */
/* Table lookups                                                             */

static const char k_base64[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

APP size_t app_base64_encode(const uint8_t *source, size_t size, char *out)
{
    size_t written = 0;
    size_t index = 0;
    while (index + 3 <= size) {
        uint32_t triple = ((uint32_t)source[index] << 16)
            | ((uint32_t)source[index + 1] << 8) | source[index + 2];
        out[written++] = k_base64[(triple >> 18) & 63u];
        out[written++] = k_base64[(triple >> 12) & 63u];
        out[written++] = k_base64[(triple >> 6) & 63u];
        out[written++] = k_base64[triple & 63u];
        index += 3;
    }
    if (size - index == 1) {
        uint32_t single = (uint32_t)source[index] << 16;
        out[written++] = k_base64[(single >> 18) & 63u];
        out[written++] = k_base64[(single >> 12) & 63u];
        out[written++] = '=';
        out[written++] = '=';
    } else if (size - index == 2) {
        uint32_t pair = ((uint32_t)source[index] << 16)
            | ((uint32_t)source[index + 1] << 8);
        out[written++] = k_base64[(pair >> 18) & 63u];
        out[written++] = k_base64[(pair >> 12) & 63u];
        out[written++] = k_base64[(pair >> 6) & 63u];
        out[written++] = '=';
    }
    out[written] = 0;
    return written;
}

static int hex_digit(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    c = (char)(c | 0x20);
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    return -1;
}

APP int app_hex_decode(const char *text, uint8_t *out, int capacity)
{
    int count = 0;
    while (text[0] != 0 && text[1] != 0) {
        int high = hex_digit(text[0]);
        int low = hex_digit(text[1]);
        if (high < 0 || low < 0) {
            return -1 - count;
        }
        if (count >= capacity) {
            return -1000;
        }
        out[count++] = (uint8_t)((high << 4) | low);
        text += 2;
    }
    return text[0] != 0 ? -2000 : count;
}

APP int app_binary_search(const int32_t *sorted, int count, int32_t key)
{
    int low = 0;
    int high = count - 1;
    while (low <= high) {
        int middle = low + ((high - low) >> 1);
        if (sorted[middle] < key) {
            low = middle + 1;
        } else if (sorted[middle] > key) {
            high = middle - 1;
        } else {
            return middle;
        }
    }
    return -(low + 1);
}

static const uint16_t k_days_before_month[13] = {
    0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334, 365,
};

/* Days since 1601-01-01 (the FILETIME epoch), or -1 for an invalid date. */
APP int64_t app_day_number(int year, int month, int day)
{
    int leap;
    int length;
    int64_t years;
    if (year < 1601 || year > 30827 || month < 1 || month > 12 || day < 1) {
        return -1;
    }
    leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    length = k_days_before_month[month] - k_days_before_month[month - 1];
    if (month == 2 && leap) {
        ++length;
    }
    if (day > length) {
        return -1;
    }
    years = year - 1601;
    return years * 365 + years / 4 - years / 100 + years / 400
        + k_days_before_month[month - 1] + (month > 2 && leap) + day - 1;
}

/* ------------------------------------------------------------------------ */
/* Tokenizer and expression evaluator                                        */

typedef struct AppToken {
    int kind;
    int start;
    int length;
    int64_t value;
} AppToken;

enum {
    TOKEN_END = 0,
    TOKEN_NUMBER = 1,
    TOKEN_NAME = 2,
    TOKEN_OPERATOR = 3,
    TOKEN_OPEN = 4,
    TOKEN_CLOSE = 5,
};

static int is_operator(char c)
{
    return c == '+' || c == '-' || c == '*' || c == '/' || c == '%'
        || c == '&' || c == '|' || c == '^';
}

/* Returns the token count including the END token, or a negative error. */
APP int app_tokenize(const char *text, AppToken *tokens, int capacity)
{
    int count = 0;
    int position = 0;
    for (;;) {
        AppToken *token;
        char c = text[position];
        while (c == ' ' || c == '\t') {
            c = text[++position];
        }
        if (count >= capacity) {
            return -1;
        }
        token = &tokens[count];
        token->start = position;
        token->value = 0;
        if (c == 0) {
            token->kind = TOKEN_END;
            token->length = 0;
            return count + 1;
        }
        if (c >= '0' && c <= '9') {
            int64_t value = 0;
            while (c >= '0' && c <= '9') {
                if (value < 100000000000LL) {
                    value = value * 10 + (c - '0');
                }
                c = text[++position];
            }
            token->kind = TOKEN_NUMBER;
            token->value = value;
        } else if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_') {
            uint32_t hash = 2166136261u;
            while ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
                   || (c >= '0' && c <= '9')) {
                hash = (hash ^ (uint8_t)c) * 16777619u;
                c = text[++position];
            }
            token->kind = TOKEN_NAME;
            token->value = (int64_t)(hash % 1000u);
        } else if (is_operator(c)) {
            token->kind = TOKEN_OPERATOR;
            token->value = c;
            ++position;
        } else if (c == '(' || c == ')') {
            token->kind = c == '(' ? TOKEN_OPEN : TOKEN_CLOSE;
            token->value = c;
            ++position;
        } else {
            return -2 - position;
        }
        token->length = position - token->start;
        ++count;
    }
}

static int precedence(int64_t op)
{
    if (op == '*' || op == '/' || op == '%') {
        return 4;
    }
    if (op == '+' || op == '-') {
        return 3;
    }
    if (op == '&') {
        return 2;
    }
    if (op == '^') {
        return 1;
    }
    return 0; /* '|' */
}

static int apply_operator(int64_t *values, int *top, int64_t op)
{
    int64_t right;
    int64_t left;
    if (*top < 2) {
        return -10;
    }
    right = values[--*top];
    left = values[*top - 1];
    if ((op == '/' || op == '%') && right == 0) {
        return -11;
    }
    if (op == '+') {
        left = (int64_t)((uint64_t)left + (uint64_t)right);
    } else if (op == '-') {
        left = (int64_t)((uint64_t)left - (uint64_t)right);
    } else if (op == '*') {
        left = (int64_t)((uint64_t)left * (uint64_t)right);
    } else if (op == '/') {
        left = (left == INT64_MIN && right == -1) ? left : left / right;
    } else if (op == '%') {
        left = (left == INT64_MIN && right == -1) ? 0 : left % right;
    } else if (op == '&') {
        left &= right;
    } else if (op == '^') {
        left ^= right;
    } else {
        left |= right;
    }
    values[*top - 1] = left;
    return 0;
}

/* Shunting-yard evaluation of app_tokenize output; 0 on success. */
APP int app_evaluate(const AppToken *tokens, int count, int64_t *result)
{
    int64_t values[32];
    int64_t operators[32];
    int value_top = 0;
    int operator_top = 0;
    int expect_operand = 1;
    for (int index = 0; index < count; ++index) {
        const AppToken *token = &tokens[index];
        int status;
        if (token->kind == TOKEN_NUMBER || token->kind == TOKEN_NAME) {
            if (!expect_operand || value_top >= 32) {
                return -20;
            }
            values[value_top++] = token->value;
            expect_operand = 0;
        } else if (token->kind == TOKEN_OPEN) {
            if (!expect_operand || operator_top >= 32) {
                return -21;
            }
            operators[operator_top++] = '(';
        } else if (token->kind == TOKEN_CLOSE) {
            if (expect_operand) {
                return -22;
            }
            while (operator_top > 0 && operators[operator_top - 1] != '(') {
                status = apply_operator(values, &value_top, operators[--operator_top]);
                if (status != 0) {
                    return status;
                }
            }
            if (operator_top == 0) {
                return -23;
            }
            --operator_top;
        } else if (token->kind == TOKEN_OPERATOR) {
            if (expect_operand) {
                return -24;
            }
            while (operator_top > 0 && operators[operator_top - 1] != '('
                   && precedence(operators[operator_top - 1]) >= precedence(token->value)) {
                status = apply_operator(values, &value_top, operators[--operator_top]);
                if (status != 0) {
                    return status;
                }
            }
            if (operator_top >= 32) {
                return -25;
            }
            operators[operator_top++] = token->value;
            expect_operand = 1;
        } else {
            break;
        }
    }
    if (expect_operand) {
        return -26;
    }
    while (operator_top > 0) {
        int status;
        if (operators[operator_top - 1] == '(') {
            return -27;
        }
        status = apply_operator(values, &value_top, operators[--operator_top]);
        if (status != 0) {
            return status;
        }
    }
    if (value_top != 1) {
        return -28;
    }
    *result = values[0];
    return 0;
}

/* ------------------------------------------------------------------------ */
/* State machines and an interpreter                                         */

/* Parses "HTTP/<major>.<minor> <3-digit status> <reason>"; returns the status
 * or a negative error naming the state that failed. */
APP int app_parse_status_line(const char *line, int *major, int *minor)
{
    static const char prefix[] = "HTTP/";
    int state = 0;
    int status = 0;
    int digits = 0;
    *major = 0;
    *minor = 0;
    for (int index = 0;; ++index) {
        char c = line[index];
        if (state == 0) {
            if (c != prefix[index]) {
                return -1;
            }
            if (index == 4) {
                state = 1;
            }
        } else if (state == 1) {
            if (c < '0' || c > '9') {
                return -2;
            }
            *major = c - '0';
            state = 2;
        } else if (state == 2) {
            if (c != '.') {
                return -3;
            }
            state = 3;
        } else if (state == 3) {
            if (c < '0' || c > '9') {
                return -4;
            }
            *minor = c - '0';
            state = 4;
        } else if (state == 4) {
            if (c != ' ') {
                return -5;
            }
            state = 5;
        } else if (state == 5) {
            if (c < '0' || c > '9') {
                return digits == 3 && (c == ' ' || c == 0) ? status : -6;
            }
            if (++digits > 3) {
                return -7;
            }
            status = status * 10 + (c - '0');
        }
        if (c == 0) {
            return -8;
        }
    }
}

/* Counts code points in UTF-8 text and the malformed sequences it skipped. */
APP uint32_t app_utf8_count(const uint8_t *text, size_t size, uint32_t *errors)
{
    uint32_t points = 0;
    uint32_t bad = 0;
    uint32_t pending = 0;
    uint32_t value = 0;
    uint32_t minimum = 0;
    for (size_t index = 0; index < size; ++index) {
        uint8_t byte = text[index];
        if (pending != 0) {
            if ((byte & 0xC0u) == 0x80u) {
                value = (value << 6) | (byte & 0x3Fu);
                if (--pending == 0) {
                    if (value < minimum || value > 0x10FFFFu
                        || (value >= 0xD800u && value <= 0xDFFFu)) {
                        ++bad;
                    } else {
                        ++points;
                    }
                }
                continue;
            }
            ++bad;
            pending = 0;
        }
        if (byte < 0x80u) {
            ++points;
        } else if ((byte & 0xE0u) == 0xC0u) {
            pending = 1;
            value = byte & 0x1Fu;
            minimum = 0x80u;
        } else if ((byte & 0xF0u) == 0xE0u) {
            pending = 2;
            value = byte & 0x0Fu;
            minimum = 0x800u;
        } else if ((byte & 0xF8u) == 0xF0u) {
            pending = 3;
            value = byte & 0x07u;
            minimum = 0x10000u;
        } else {
            ++bad;
        }
    }
    *errors = bad + (pending != 0);
    return points;
}

/* A small stack-machine interpreter. The opcodes, shared by both dispatch
 * forms below:
 *   0 push imm8   1 add   2 sub   3 mul   4 dup   5 swap   6 xor   7 shl 1
 *   8 jump back 3 bytes while the top is odd   9 drop
 */
#define VM_STACK 16

static void bytecode_binary(int64_t *stack, int *top, unsigned op)
{
    int64_t right;
    int64_t left;
    if (*top < 2) {
        return;
    }
    right = stack[*top - 1];
    left = stack[*top - 2];
    if (op == 1) {
        left = (int64_t)((uint64_t)left + (uint64_t)right);
    } else if (op == 2) {
        left = (int64_t)((uint64_t)left - (uint64_t)right);
    } else if (op == 3) {
        left = (int64_t)((uint64_t)left * (uint64_t)right);
    } else {
        left ^= right;
    }
    stack[*top - 2] = left;
    --*top;
}

#ifdef APP_CORPUS_SWITCH_TABLE
/* Dense switch: MSVC dispatches it through a jump table (see the
 * "switch-table" variant in tests/test_native_virtualization_app_corpus.py). */
APP int64_t app_bytecode_run(const uint8_t *code, int size, int64_t input)
{
    int64_t stack[VM_STACK];
    int top = 0;
    int pc = 0;
    int steps = 0;
    stack[top++] = input;
    while (pc < size && steps++ < 256) {
        unsigned op = code[pc++] % 10u;
        switch (op) {
        case 0:
            if (top < VM_STACK && pc < size) {
                stack[top++] = (int8_t)code[pc];
            }
            ++pc;
            break;
        case 1:
        case 2:
        case 3:
        case 6:
            bytecode_binary(stack, &top, op);
            break;
        case 4:
            if (top >= 1 && top < VM_STACK) {
                stack[top] = stack[top - 1];
                ++top;
            }
            break;
        case 5:
            if (top >= 2) {
                int64_t held = stack[top - 1];
                stack[top - 1] = stack[top - 2];
                stack[top - 2] = held;
            }
            break;
        case 7:
            stack[top - 1] = (int64_t)((uint64_t)stack[top - 1] << 1);
            break;
        case 8:
            if ((stack[top - 1] & 1) && pc >= 3) {
                pc -= 3;
            }
            break;
        default:
            if (top > 1) {
                --top;
            }
            break;
        }
    }
    return stack[top - 1] ^ ((int64_t)top << 56);
}
#else
/* The same interpreter dispatched by range tests, as hand-tuned
 * interpreters often are. */
APP int64_t app_bytecode_run(const uint8_t *code, int size, int64_t input)
{
    int64_t stack[VM_STACK];
    int top = 0;
    int pc = 0;
    int steps = 0;
    stack[top++] = input;
    while (pc < size && steps++ < 256) {
        unsigned op = code[pc++] % 10u;
        if (op < 4u) {
            if (op != 0u) {
                bytecode_binary(stack, &top, op);
            } else {
                if (top < VM_STACK && pc < size) {
                    stack[top++] = (int8_t)code[pc];
                }
                ++pc;
            }
        } else if (op < 6u) {
            if (op == 4u) {
                if (top < VM_STACK) {
                    stack[top] = stack[top - 1];
                    ++top;
                }
            } else if (top >= 2) {
                int64_t held = stack[top - 1];
                stack[top - 1] = stack[top - 2];
                stack[top - 2] = held;
            }
        } else if (op < 8u) {
            if (op == 6u) {
                bytecode_binary(stack, &top, op);
            } else {
                stack[top - 1] = (int64_t)((uint64_t)stack[top - 1] << 1);
            }
        } else if (op == 8u) {
            if ((stack[top - 1] & 1) && pc >= 3) {
                pc -= 3;
            }
        } else if (top > 1) {
            --top;
        }
    }
    return stack[top - 1] ^ ((int64_t)top << 56);
}
#endif

/* ------------------------------------------------------------------------ */
/* String search and transformation                                          */

APP int app_find(const char *haystack, int haystack_size, const char *needle,
                 int needle_size)
{
    if (needle_size == 0) {
        return 0;
    }
    for (int start = 0; start + needle_size <= haystack_size; ++start) {
        int matched = 0;
        while (matched < needle_size
               && haystack[start + matched] == needle[matched]) {
            ++matched;
        }
        if (matched == needle_size) {
            return start;
        }
    }
    return -1;
}

/* '*' and '?' glob matching with single-star backtracking. */
APP int app_wildcard_match(const char *pattern, const char *text)
{
    const char *star = NULL;
    const char *resume = NULL;
    while (*text != 0) {
        if (*pattern == '?' || *pattern == *text) {
            ++pattern;
            ++text;
        } else if (*pattern == '*') {
            star = pattern++;
            resume = text;
        } else if (star != NULL) {
            pattern = star + 1;
            text = ++resume;
        } else {
            return 0;
        }
    }
    while (*pattern == '*') {
        ++pattern;
    }
    return *pattern == 0;
}

/* Trims, collapses inner whitespace runs to one '_' and lower-cases. */
APP int app_normalize_name(char *out, const char *text, int capacity)
{
    int written = 0;
    int pending_space = 0;
    while (*text == ' ' || *text == '\t') {
        ++text;
    }
    for (; *text != 0; ++text) {
        char c = *text;
        if (c == ' ' || c == '\t') {
            pending_space = 1;
            continue;
        }
        if (pending_space) {
            if (written + 1 >= capacity) {
                return -1;
            }
            out[written++] = '_';
            pending_space = 0;
        }
        if (written + 1 >= capacity) {
            return -1;
        }
        out[written++] = (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
    }
    out[written] = 0;
    return written;
}

/* Run-length encoding as (count, byte) pairs; -1 when out is too small. */
APP int app_rle_encode(const uint8_t *source, int size, uint8_t *out, int capacity)
{
    int written = 0;
    int index = 0;
    while (index < size) {
        uint8_t byte = source[index];
        int run = 1;
        while (index + run < size && source[index + run] == byte && run < 255) {
            ++run;
        }
        if (written + 2 > capacity) {
            return -1;
        }
        out[written++] = (uint8_t)run;
        out[written++] = byte;
        index += run;
    }
    return written;
}

APP int app_rle_decode(const uint8_t *source, int size, uint8_t *out, int capacity)
{
    int written = 0;
    if (size & 1) {
        return -2;
    }
    for (int index = 0; index < size; index += 2) {
        int run = source[index];
        if (run == 0 || written + run > capacity) {
            return -1;
        }
        for (int repeat = 0; repeat < run; ++repeat) {
            out[written++] = source[index + 1];
        }
    }
    return written;
}

/* ------------------------------------------------------------------------ */
/* Struct-heavy code                                                         */

typedef struct AppAccount {
    uint32_t id;
    uint32_t flags;
    int64_t balance;
    int64_t limit;
} AppAccount;

typedef struct AppTransfer {
    uint32_t from;
    uint32_t to;
    int64_t amount;
} AppTransfer;

#define ACCOUNT_FROZEN 0x1u
#define ACCOUNT_AUDIT 0x2u

/* Applies transfers between accounts found by id; returns a bitmask summary
 * in the high half and the applied count in the low half. */
APP uint64_t app_apply_transfers(AppAccount *accounts, int count,
                                 const AppTransfer *transfers, int transfer_count)
{
    uint32_t applied = 0;
    uint32_t reasons = 0;
    for (int index = 0; index < transfer_count; ++index) {
        const AppTransfer *transfer = &transfers[index];
        AppAccount *from = NULL;
        AppAccount *to = NULL;
        for (int scan = 0; scan < count; ++scan) {
            if (accounts[scan].id == transfer->from) {
                from = &accounts[scan];
            }
            if (accounts[scan].id == transfer->to) {
                to = &accounts[scan];
            }
        }
        if (from == NULL || to == NULL || from == to) {
            reasons |= 1u;
            continue;
        }
        if ((from->flags | to->flags) & ACCOUNT_FROZEN) {
            reasons |= 2u;
            continue;
        }
        if (transfer->amount <= 0 || from->balance - transfer->amount < -from->limit) {
            reasons |= 4u;
            continue;
        }
        from->balance -= transfer->amount;
        to->balance += transfer->amount;
        if (transfer->amount >= 10000) {
            from->flags |= ACCOUNT_AUDIT;
            to->flags |= ACCOUNT_AUDIT;
        }
        ++applied;
    }
    return ((uint64_t)reasons << 32) | applied;
}

/* Insertion sort by balance (descending), then id; whole-struct copies. */
APP void app_sort_accounts(AppAccount *accounts, int count)
{
    for (int index = 1; index < count; ++index) {
        AppAccount held = accounts[index];
        int slot = index - 1;
        while (slot >= 0
               && (accounts[slot].balance < held.balance
                   || (accounts[slot].balance == held.balance
                       && accounts[slot].id > held.id))) {
            accounts[slot + 1] = accounts[slot];
            --slot;
        }
        accounts[slot + 1] = held;
    }
}

typedef struct AppMatrix3 {
    int32_t cell[3][3];
} AppMatrix3;

APP void app_matrix3_multiply(AppMatrix3 *out, const AppMatrix3 *left,
                              const AppMatrix3 *right)
{
    AppMatrix3 result;
    for (int row = 0; row < 3; ++row) {
        for (int column = 0; column < 3; ++column) {
            int64_t sum = 0;
            for (int k = 0; k < 3; ++k) {
                sum += (int64_t)left->cell[row][k] * right->cell[k][column];
            }
            result.cell[row][column] = (int32_t)(sum ^ (sum >> 32));
        }
    }
    *out = result;
}

/* ------------------------------------------------------------------------ */
/* Recursion over a binary tree, and its iterative counterpart               */

typedef struct AppNode {
    struct AppNode *left;
    struct AppNode *right;
    int32_t key;
    int32_t weight;
} AppNode;

APP int app_tree_height(const AppNode *node)
{
    int left;
    int right;
    if (node == NULL) {
        return 0;
    }
    left = app_tree_height(node->left);
    right = app_tree_height(node->right);
    return 1 + (left > right ? left : right);
}

/* Iterative BST insert from a caller-owned node pool. */
APP AppNode *app_tree_insert(AppNode *root, AppNode *pool, int *used, int key)
{
    AppNode *node = &pool[(*used)++];
    AppNode **link = &root;
    node->left = NULL;
    node->right = NULL;
    node->key = key;
    node->weight = (key * 7) & 0xFF;
    while (*link != NULL) {
        link = key < (*link)->key ? &(*link)->left : &(*link)->right;
    }
    *link = node;
    return root;
}

/* In-order weighted checksum with an explicit stack. */
APP uint64_t app_tree_checksum(const AppNode *root)
{
    const AppNode *stack[64];
    int top = 0;
    uint64_t sum = 0;
    uint64_t position = 1;
    const AppNode *node = root;
    while (node != NULL || top > 0) {
        while (node != NULL && top < 64) {
            stack[top++] = node;
            node = node->left;
        }
        node = stack[--top];
        sum += position++ * (uint64_t)(uint32_t)(node->key ^ node->weight);
        node = node->right;
    }
    return sum;
}

/* ------------------------------------------------------------------------ */
/* Native callbacks and Windows APIs                                         */

typedef int64_t (*AppVisit)(void *context, int64_t value);

/* Calls a caller-supplied native callback for every element. */
APP int64_t app_fold(const int64_t *values, int count, AppVisit visit, void *context)
{
    int64_t total = 0;
    for (int index = 0; index < count; ++index) {
        total = total * 31 + visit(context, values[index]);
    }
    return total;
}

/* qsort comparator: called back by the CRT's native qsort. */
APP int app_compare_accounts(const void *left, const void *right)
{
    const AppAccount *a = (const AppAccount *)left;
    const AppAccount *b = (const AppAccount *)right;
    if (a->balance != b->balance) {
        return a->balance < b->balance ? 1 : -1;
    }
    return a->id < b->id ? -1 : (a->id > b->id);
}

/* Sorts with the CRT (which calls app_compare_accounts) and returns how many
 * accounts changed position. */
APP int app_qsort_accounts(AppAccount *accounts, int count)
{
    uint32_t before[32];
    int moved = 0;
    if (count > 32) {
        count = 32;
    }
    for (int index = 0; index < count; ++index) {
        before[index] = accounts[index].id;
    }
    qsort(accounts, (size_t)count, sizeof(*accounts), app_compare_accounts);
    for (int index = 0; index < count; ++index) {
        moved += before[index] != accounts[index].id;
    }
    return moved;
}

/* UTF-8 -> UTF-16 -> upper case -> UTF-8 through kernel32/user32. */
APP uint32_t app_wide_roundtrip(const char *text)
{
    WCHAR wide[96];
    char narrow[192];
    int wide_count;
    int narrow_count;
    uint32_t sum = 0;
    wide_count = MultiByteToWideChar(CP_UTF8, 0, text, -1, wide, 96);
    if (wide_count <= 0) {
        return 0xFFFFFFFFu;
    }
    CharUpperBuffW(wide, (DWORD)(wide_count - 1));
    narrow_count = WideCharToMultiByte(CP_UTF8, 0, wide, wide_count, narrow,
                                       (int)sizeof(narrow), NULL, NULL);
    for (int index = 0; index < narrow_count; ++index) {
        sum = sum * 131u + (uint8_t)narrow[index];
    }
    return sum ^ ((uint32_t)wide_count << 24);
}

/* Process-heap allocation, fill, size query and free. */
APP uint64_t app_heap_roundtrip(uint32_t size, uint32_t seed)
{
    HANDLE heap = GetProcessHeap();
    uint8_t *block = (uint8_t *)HeapAlloc(heap, HEAP_ZERO_MEMORY, size + 1u);
    uint64_t sum = 0;
    SIZE_T actual;
    if (block == NULL) {
        return 0;
    }
    for (uint32_t index = 0; index < size; index += 3u) {
        block[index] = (uint8_t)(seed + index * 7u);
    }
    for (uint32_t index = 0; index <= size; ++index) {
        sum = sum * 33u + block[index];
    }
    actual = HeapSize(heap, 0, block);
    HeapFree(heap, 0, block);
    return sum ^ ((uint64_t)(actual >= size + 1u) << 63);
}

APP int app_compare_names(const char *left, const char *right)
{
    int insensitive = lstrcmpiA(left, right);
    int sensitive = lstrcmpA(left, right);
    int sign_i = (insensitive > 0) - (insensitive < 0);
    int sign_s = (sensitive > 0) - (sensitive < 0);
    return (sign_i + 1) * 16 + (sign_s + 1) * 4 + (lstrlenA(left) & 3);
}

/* ------------------------------------------------------------------------ */
/* Licence-check style logic                                                 */

static const char k_key_alphabet[] = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";

/* "XXXXX-XXXXX-XXXXX-XXXXX" over k_key_alphabet; 1 when well formed. */
APP int app_license_format_ok(const char *key)
{
    for (int index = 0; index < 23; ++index) {
        char c = key[index];
        if (index % 6 == 5) {
            if (c != '-') {
                return 0;
            }
            continue;
        }
        if (!((c >= '2' && c <= '9') || (c >= 'A' && c <= 'Z'))
            || c == 'I' || c == 'O') {
            return 0;
        }
    }
    return key[23] == 0;
}

/* Derives the expected key for a user name and product id. */
APP void app_license_derive(const char *user, uint32_t product, char *out)
{
    uint64_t state = 0x6C657468655F6B79ull ^ product;
    for (const char *cursor = user; *cursor != 0; ++cursor) {
        char c = *cursor;
        if (c >= 'a' && c <= 'z') {
            c = (char)(c - 32);
        }
        state = (state ^ (uint8_t)c) * 0x100000001B3ull;
        state ^= state >> 29;
    }
    for (int index = 0, written = 0; index < 20; ++index) {
        state = state * 6364136223846793005ull + 1442695040888963407ull;
        out[written++] = k_key_alphabet[(state >> 59) & 31u];
        if (index % 5 == 4 && index != 19) {
            out[written++] = '-';
        }
    }
    out[23] = 0;
}

/* 0 when the key matches; otherwise a reason bitmask. The comparison does
 * not stop at the first difference. */
APP uint32_t app_license_verify(const char *user, uint32_t product, const char *key)
{
    char expected[24];
    uint32_t difference = 0;
    if (user[0] == 0) {
        return 0x10u;
    }
    if (!app_license_format_ok(key)) {
        return 0x20u;
    }
    app_license_derive(user, product, expected);
    for (int index = 0; index < 23; ++index) {
        difference |= (uint32_t)(uint8_t)(expected[index] ^ key[index]);
    }
    return difference == 0 ? 0u : 0x40u | (difference & 0x0Fu);
}

/* ------------------------------------------------------------------------ */
/* Arithmetic: 64-bit division, scalar double and scalar float               */

APP uint64_t app_gcd(uint64_t left, uint64_t right)
{
    while (right != 0) {
        uint64_t rest = left % right;
        left = right;
        right = rest;
    }
    return left;
}

APP uint64_t app_isqrt(uint64_t value)
{
    uint64_t guess;
    uint64_t next;
    if (value < 2) {
        return value;
    }
    guess = (uint64_t)1 << ((app_highest_bit(value) >> 1) + 1);
    for (;;) {
        next = (guess + value / guess) >> 1;
        if (next >= guess) {
            return guess;
        }
        guess = next;
    }
}

APP double app_rms(const int32_t *values, int count)
{
    double sum = 0.0;
    if (count <= 0) {
        return 0.0;
    }
    for (int index = 0; index < count; ++index) {
        double value = (double)values[index];
        sum += value * value;
    }
    return sqrt(sum / (double)count);
}

APP float app_lerp_clamped(float from, float to, float amount)
{
    if (amount < 0.0f) {
        amount = 0.0f;
    } else if (amount > 1.0f) {
        amount = 1.0f;
    }
    return from + (to - from) * amount;
}

/* ------------------------------------------------------------------------ */
/* Structured exception handling                                             */

/* __finally only (Tier 1: the handler never resumes inside the function). */
APP int app_guarded_sum(const int *values, int count)
{
    int sum = 0;
    __try {
        for (int index = 0; index < count; ++index) {
            sum += values[index];
        }
    } __finally {
        InterlockedIncrement(&g_finally_count);
        corpus_note(AbnormalTermination() ? 2 : 1);
    }
    return sum;
}

/* __except resumes inside the function: stays native. */
APP int app_safe_read(const volatile int *pointer, int fallback)
{
    __try {
        return *pointer;
    } __except (GetExceptionCode() == EXCEPTION_ACCESS_VIOLATION
                    ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        return fallback;
    }
}

/* ------------------------------------------------------------------------ */
/* Driver (native)                                                           */

int drive_cpp_scoped(int value);
int drive_cpp_catching(int value);
int64_t drive_cpp_shapes(int seed);

static uint64_t g_rng = 0x243F6A8885A308D3ull; /* never zero */

static uint64_t next_random(void)
{
    g_rng ^= g_rng << 13;
    g_rng ^= g_rng >> 7;
    g_rng ^= g_rng << 17;
    return g_rng;
}

static uint64_t fold(uint64_t digest, uint64_t value)
{
    return (digest ^ value) * 0x100000001B3ull + (digest >> 41);
}

static void fill_random(uint8_t *buffer, int size)
{
    for (int index = 0; index < size; ++index) {
        buffer[index] = (uint8_t)next_random();
    }
}

static void report(const char *name, uint64_t digest)
{
    printf("%s=%016llx\n", name, (unsigned long long)digest);
}

static int64_t visit_scale(void *context, int64_t value)
{
    return value * *(const int64_t *)context + 1;
}

static uint64_t double_bits(double value)
{
    uint64_t bits;
    memcpy(&bits, &value, sizeof(bits));
    return bits;
}

static uint32_t float_bits(float value)
{
    uint32_t bits;
    memcpy(&bits, &value, sizeof(bits));
    return bits;
}

static int read_guarded(const int *values, int count, int *sum)
{
    __try {
        *sum = app_guarded_sum(values, count);
        return 0;
    } __except (GetExceptionCode() == EXCEPTION_ACCESS_VIOLATION
                    ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        return 1;
    }
}

static const char *const k_expressions[] = {
    "1 + 2 * 3", "(1 + 2) * 3", "100 / 7 % 5", "alpha * 3 - beta",
    "((4))", "6 & 3 | 8 ^ 1", "9 / (3 - 3)", "1 +", "2 * (3 + 4",
    "x_1 + y_2 * (z - 40) / 2", "12345678901234 * 99", "7 $ 2", "",
    "((((1+2)*(3+4))-(5*6))%7)", "-3", "3 - - 2",
};

static const char *const k_status_lines[] = {
    "HTTP/1.1 200 OK", "HTTP/1.0 404 Not Found", "HTTP/2.0 101", "HTTP/1.1 20 OK",
    "HTTP/1.1 2000 OK", "HTTX/1.1 200 OK", "HTTP/a.1 200 OK", "HTTP/1x1 200 OK",
    "HTTP/1.1  200", "HTTP/1.", "", "HTTP/3.9 599 Custom",
};

static const char *const k_patterns[] = {
    "*.txt", "lethe-??.bin", "*", "a*b*c", "?", "data*", "*log*", "exact",
};

static const char *const k_names[] = {
    "report.txt", "lethe-01.bin", "lethe-1.bin", "abc", "aXbYc", "a", "database",
    "catalog.db", "exact", "Exact", "", "notes.TXT",
};

static const char *const k_users[] = {
    "marlow", "Marlow", "ada lovelace", "x", "publisher-42", "",
};

/* Usage: vm_app [seed-hex]. Without a seed the output is pinned by the test;
 * any other seed changes every random input (but not the fixed tables). */
int main(int argc, char **argv)
{
    uint8_t buffer[256];
    uint8_t second[600];
    char text[400];
    uint64_t digest;
    uint32_t table[256];

    if (argc > 1) {
        g_rng = _strtoui64(argv[1], NULL, 16) | 1u;
    }
    printf("seed=%016llx\n", (unsigned long long)g_rng);

    /* The packed build runs the stub before main: no stale stack bytes. */
    memset(buffer, 0, sizeof(buffer));
    memset(second, 0, sizeof(second));
    memset(text, 0, sizeof(text));

    /* checksums and hashes */
    digest = 0;
    for (int round = 0; round < 200; ++round) {
        int size = (int)(next_random() % 97u);
        fill_random(buffer, size);
        digest = fold(digest, app_crc32_bitwise(buffer, (size_t)size, (uint32_t)round));
    }
    report("crc32_bitwise", digest);

    app_crc32_build_table(table);
    digest = 0;
    for (int index = 0; index < 256; ++index) {
        digest = fold(digest, table[index]);
    }
    report("crc32_build_table", digest);

    digest = 0;
    for (int round = 0; round < 300; ++round) {
        int size = (int)(next_random() % 200u);
        uint32_t seed = (uint32_t)next_random();
        fill_random(buffer, size);
        uint32_t fast = app_crc32_table(table, buffer, (size_t)size, seed);
        digest = fold(digest, fast);
        if (round % 10 == 0 && fast != app_crc32_bitwise(buffer, (size_t)size, seed)) {
            digest = fold(digest, 0xBAD);
        }
    }
    report("crc32_table", digest);

    digest = 0;
    for (int round = 0; round < 300; ++round) {
        int size = (int)(next_random() % 256u);
        fill_random(buffer, size);
        if (round % 7 == 0) {
            memset(buffer, 0xFF, (size_t)size);
        }
        digest = fold(digest, app_adler32(buffer, (size_t)size));
    }
    report("adler32", digest);

    digest = 0;
    for (int round = 0; round < 300; ++round) {
        int size = (int)(next_random() % 128u);
        fill_random(buffer, size);
        digest = fold(digest, app_fnv1a64(buffer, (size_t)size));
    }
    report("fnv1a64", digest);

    digest = 0;
    for (int round = 0; round < 2000; ++round) {
        digest = fold(digest, app_mix64(round < 64 ? (uint64_t)1 << round : next_random()));
    }
    report("mix64", digest);

    /* bit manipulation */
    digest = 0;
    for (int round = 0; round < 2000; ++round) {
        uint64_t value = round < 3 ? (uint64_t)0 - (uint64_t)round : next_random();
        if (round % 5 == 0) {
            value &= next_random();
        }
        digest = fold(digest, app_popcount64(value));
        digest = fold(digest, app_reverse_bits32((uint32_t)value));
        digest = fold(digest, app_highest_bit(round % 50 == 0 ? 0 : value >> (round % 64)));
        digest = fold(digest, app_gray_roundtrip(value));
    }
    report("bits", digest);

    digest = 0;
    for (int round = 0; round < 2000; ++round) {
        uint64_t value = next_random();
        digest = fold(digest, app_rotate_mix((uint32_t)value, (uint32_t)(value >> 32),
                                             (uint32_t)round));
        digest = fold(digest, app_pack_rgb565a1((uint32_t)(value >> 16)));
    }
    report("rotate_pack", digest);

    /* table lookups */
    digest = 0;
    for (int round = 0; round < 300; ++round) {
        int size = (int)(next_random() % 100u);
        size_t written;
        int decoded;
        fill_random(buffer, size);
        written = app_base64_encode(buffer, (size_t)size, text);
        digest = fold(digest, written);
        digest = fold(digest, app_fnv1a64(text, written));
        for (int index = 0; index < size && index < 120; ++index) {
            static const char hex[] = "0123456789abcdefABCDEF";
            text[index * 2] = hex[buffer[index] >> 4];
            text[index * 2 + 1] = hex[(buffer[index] & 15u) + (round & 1 ? 6u * ((buffer[index] & 15u) >= 10u) : 0u)];
        }
        text[size * 2] = 0;
        if (round % 9 == 1 && size > 2) {
            text[size] = 'g';
        } else if (round % 9 == 2) {
            text[size * 2] = '7';
            text[size * 2 + 1] = 0;
        }
        decoded = app_hex_decode(text, second, round % 11 == 3 ? size / 2 : 256);
        digest = fold(digest, (uint64_t)(int64_t)decoded);
        if (decoded > 0) {
            digest = fold(digest, app_fnv1a64(second, (size_t)decoded));
        }
    }
    report("base64_hex", digest);

    {
        int32_t sorted[128];
        int32_t value = -500;
        for (int index = 0; index < 128; ++index) {
            value += 1 + (int32_t)(next_random() % 9u);
            sorted[index] = value;
        }
        digest = 0;
        for (int round = 0; round < 1500; ++round) {
            int count = round % 129;
            int32_t key = (int32_t)(next_random() % 1600u) - 520;
            digest = fold(digest, (uint64_t)(int64_t)app_binary_search(sorted, count, key));
        }
        report("binary_search", digest);
    }

    digest = 0;
    for (int round = 0; round < 1500; ++round) {
        int year = 1590 + (int)(next_random() % 900u);
        int month = (int)(next_random() % 14u);
        int day = (int)(next_random() % 33u);
        if (round % 4 == 0) {
            year = 2000 + round % 5 * 100;
            month = 2;
            day = 29;
        }
        digest = fold(digest, (uint64_t)app_day_number(year, month, day));
    }
    digest = fold(digest, (uint64_t)app_day_number(30827, 12, 31));
    report("day_number", digest);

    /* tokenizer and evaluator */
    digest = 0;
    for (int round = 0; round < 400; ++round) {
        AppToken tokens[40];
        int64_t result = 0;
        int count;
        int status;
        const char *expression;
        if (round < (int)(sizeof(k_expressions) / sizeof(k_expressions[0]))) {
            expression = k_expressions[round];
        } else {
            static const char pieces[] = "0123456789+-*/%&|^() abcxyz";
            int length = (int)(next_random() % 40u);
            for (int index = 0; index < length; ++index) {
                text[index] = pieces[next_random() % (sizeof(pieces) - 1)];
            }
            text[length] = 0;
            expression = text;
        }
        count = app_tokenize(expression, tokens, round % 13 == 5 ? 3 : 40);
        digest = fold(digest, (uint64_t)(int64_t)count);
        if (count > 0) {
            for (int index = 0; index < count; ++index) {
                digest = fold(digest, ((uint64_t)tokens[index].kind << 48)
                              ^ ((uint64_t)tokens[index].start << 32)
                              ^ ((uint64_t)tokens[index].length << 16));
                digest = fold(digest, (uint64_t)tokens[index].value);
            }
            status = app_evaluate(tokens, count, &result);
            digest = fold(digest, (uint64_t)(int64_t)status);
            digest = fold(digest, status == 0 ? (uint64_t)result : 0);
        }
    }
    report("tokenize_evaluate", digest);

    /* state machines and interpreter */
    digest = 0;
    for (int round = 0; round < 600; ++round) {
        int major = -1;
        int minor = -1;
        const char *line;
        if (round < (int)(sizeof(k_status_lines) / sizeof(k_status_lines[0]))) {
            line = k_status_lines[round];
        } else {
            /* One draw per statement: argument evaluation order is
             * unspecified, and the pinned output must not depend on it. */
            int major_digit = (int)(next_random() % 4u);
            int minor_digit = (int)(next_random() % 10u);
            int code = (int)(next_random() % 1200u);
            int with_reason = (int)(next_random() & 1u);
            snprintf(text, sizeof(text), "HTTP/%d.%d %d%s", major_digit,
                     minor_digit, code, with_reason ? " Reason" : "");
            if (round % 6 == 0) {
                text[next_random() % 12u] = (char)('0' + round % 40);
            }
            line = text;
        }
        digest = fold(digest, (uint64_t)(int64_t)app_parse_status_line(line, &major, &minor));
        digest = fold(digest, (uint64_t)(major * 16 + minor));
    }
    report("status_line", digest);

    digest = 0;
    for (int round = 0; round < 400; ++round) {
        uint32_t errors = 0;
        int size = (int)(next_random() % 160u);
        for (int index = 0; index < size; ++index) {
            uint64_t pick = next_random();
            static const uint8_t samples[] = {
                0x41, 0x7A, 0xC3, 0xA9, 0xE2, 0x82, 0xAC, 0xF0, 0x9F, 0x98,
                0x80, 0xED, 0xA0, 0x80, 0xC0, 0x80, 0xF4, 0x90, 0xFF, 0x20,
            };
            buffer[index] = (pick & 3) == 0 ? (uint8_t)(pick >> 8)
                                            : samples[(pick >> 8) % sizeof(samples)];
        }
        digest = fold(digest, app_utf8_count(buffer, (size_t)size, &errors));
        digest = fold(digest, errors);
    }
    report("utf8_count", digest);

    digest = 0;
    for (int round = 0; round < 500; ++round) {
        int size = 1 + (int)(next_random() % 48u);
        fill_random(buffer, size);
        digest = fold(digest, (uint64_t)app_bytecode_run(buffer, size, (int64_t)next_random()));
    }
    report("bytecode_run", digest);

    /* strings */
    digest = 0;
    for (int round = 0; round < 500; ++round) {
        int haystack_size = (int)(next_random() % 120u);
        int needle_size = (int)(next_random() % 6u);
        for (int index = 0; index < haystack_size; ++index) {
            text[index] = (char)('a' + next_random() % 3u);
        }
        for (int index = 0; index < needle_size; ++index) {
            text[200 + index] = (char)('a' + next_random() % 3u);
        }
        digest = fold(digest, (uint64_t)(int64_t)app_find(text, haystack_size, text + 200,
                                                          needle_size));
    }
    report("find", digest);

    digest = 0;
    for (size_t p = 0; p < sizeof(k_patterns) / sizeof(k_patterns[0]); ++p) {
        for (size_t n = 0; n < sizeof(k_names) / sizeof(k_names[0]); ++n) {
            digest = fold(digest, (uint64_t)app_wildcard_match(k_patterns[p], k_names[n]));
        }
    }
    for (int round = 0; round < 300; ++round) {
        char pattern[16];
        char name[24];
        int pattern_size = (int)(next_random() % 8u);
        int name_size = (int)(next_random() % 16u);
        for (int index = 0; index < pattern_size; ++index) {
            static const char choices[] = "ab*?";
            pattern[index] = choices[next_random() % 4u];
        }
        pattern[pattern_size] = 0;
        for (int index = 0; index < name_size; ++index) {
            name[index] = (char)('a' + next_random() % 2u);
        }
        name[name_size] = 0;
        digest = fold(digest, (uint64_t)app_wildcard_match(pattern, name));
    }
    report("wildcard_match", digest);

    digest = 0;
    for (int round = 0; round < 300; ++round) {
        char out[32];
        int size = (int)(next_random() % 40u);
        int written;
        for (int index = 0; index < size; ++index) {
            static const char choices[] = "  \tAbCdEfxyZ09-";
            text[index] = choices[next_random() % (sizeof(choices) - 1)];
        }
        text[size] = 0;
        written = app_normalize_name(out, text, round % 5 == 0 ? 8 : 32);
        digest = fold(digest, (uint64_t)(int64_t)written);
        if (written >= 0) {
            digest = fold(digest, app_fnv1a64(out, (size_t)written + 1));
        }
    }
    report("normalize_name", digest);

    digest = 0;
    for (int round = 0; round < 300; ++round) {
        uint8_t decoded[256];
        int size = (int)(next_random() % 200u);
        int encoded;
        int restored;
        for (int index = 0; index < size; ++index) {
            buffer[index] = (uint8_t)(next_random() % 4u == 0 ? next_random() : 0x55u);
        }
        if (round % 17 == 0) {
            memset(buffer, 0x11, (size_t)size);
        }
        encoded = app_rle_encode(buffer, size, second, round % 8 == 3 ? 6 : (int)sizeof(second));
        digest = fold(digest, (uint64_t)(int64_t)encoded);
        if (encoded >= 0) {
            restored = app_rle_decode(second, encoded, decoded, (int)sizeof(decoded));
            digest = fold(digest, (uint64_t)(int64_t)restored);
            digest = fold(digest, (uint64_t)(restored == size
                                             && memcmp(decoded, buffer, (size_t)size) == 0));
        }
    }
    digest = fold(digest, (uint64_t)(int64_t)app_rle_decode(buffer, 3, second, 10));
    report("rle", digest);

    /* struct-heavy */
    digest = 0;
    for (int round = 0; round < 200; ++round) {
        AppAccount accounts[12];
        AppAccount copy[12];
        AppTransfer transfers[24];
        int count = 1 + (int)(next_random() % 12u);
        int transfer_count = (int)(next_random() % 24u);
        for (int index = 0; index < count; ++index) {
            accounts[index].id = (uint32_t)(index * 3 + 1);
            accounts[index].flags = next_random() % 9u == 0 ? ACCOUNT_FROZEN : 0;
            accounts[index].balance = (int64_t)(next_random() % 20000u) - 2000;
            accounts[index].limit = (int64_t)(next_random() % 3u) * 500;
        }
        for (int index = 0; index < transfer_count; ++index) {
            transfers[index].from = (uint32_t)(next_random() % (uint64_t)(count * 3 + 2));
            transfers[index].to = (uint32_t)(next_random() % (uint64_t)(count * 3 + 2));
            transfers[index].amount = (int64_t)(next_random() % 15000u) - 100;
        }
        digest = fold(digest, app_apply_transfers(accounts, count, transfers, transfer_count));
        memcpy(copy, accounts, sizeof(accounts[0]) * (size_t)count);
        app_sort_accounts(accounts, count);
        digest = fold(digest, (uint64_t)(int64_t)app_qsort_accounts(copy, count));
        for (int index = 0; index < count; ++index) {
            digest = fold(digest, accounts[index].id);
            digest = fold(digest, (uint64_t)accounts[index].balance);
            digest = fold(digest, accounts[index].flags);
            digest = fold(digest, (uint64_t)(copy[index].id == accounts[index].id));
        }
    }
    report("accounts", digest);

    digest = 0;
    {
        AppMatrix3 left;
        AppMatrix3 right;
        AppMatrix3 product;
        for (int round = 0; round < 400; ++round) {
            for (int cell = 0; cell < 9; ++cell) {
                left.cell[cell / 3][cell % 3] = (int32_t)next_random();
                right.cell[cell / 3][cell % 3] = (int32_t)(next_random() % 2001u) - 1000;
            }
            app_matrix3_multiply(&product, &left, &right);
            for (int cell = 0; cell < 9; ++cell) {
                digest = fold(digest, (uint32_t)product.cell[cell / 3][cell % 3]);
            }
        }
    }
    report("matrix3", digest);

    /* trees */
    digest = 0;
    for (int round = 0; round < 60; ++round) {
        AppNode pool[48];
        AppNode *root = NULL;
        int used = 0;
        int count = (int)(next_random() % 48u);
        for (int index = 0; index < count; ++index) {
            int key = round % 10 == 0 ? index : (int)(next_random() % 1000u);
            root = app_tree_insert(root, pool, &used, key);
        }
        digest = fold(digest, (uint64_t)app_tree_height(root));
        digest = fold(digest, app_tree_checksum(root));
    }
    report("tree", digest);

    /* callbacks and Windows APIs */
    digest = 0;
    for (int round = 0; round < 300; ++round) {
        int64_t values[16];
        int64_t scale = (int64_t)(next_random() % 7u) - 3;
        int count = (int)(next_random() % 16u);
        for (int index = 0; index < count; ++index) {
            values[index] = (int64_t)(next_random() % 100000u) - 50000;
        }
        digest = fold(digest, (uint64_t)app_fold(values, count, visit_scale, &scale));
    }
    report("fold", digest);

    digest = 0;
    for (int round = 0; round < 200; ++round) {
        static const char *const samples[] = {
            "hello, world", "Gr\xC3\xBC\xC3\x9F" "e", "\xCE\xB1\xCE\xB2\xCE\xB3",
            "lethe \xE2\x82\xAC 42", "",
        };
        if (round < 5) {
            digest = fold(digest, app_wide_roundtrip(samples[round]));
            continue;
        }
        int size = (int)(next_random() % 60u);
        for (int index = 0; index < size; ++index) {
            text[index] = (char)(' ' + next_random() % 95u);
        }
        text[size] = 0;
        digest = fold(digest, app_wide_roundtrip(text));
    }
    for (int round = 0; round < 100; ++round) {
        digest = fold(digest, app_heap_roundtrip((uint32_t)(next_random() % 5000u),
                                                 (uint32_t)round));
    }
    for (size_t left = 0; left < sizeof(k_names) / sizeof(k_names[0]); ++left) {
        for (size_t right = 0; right < sizeof(k_names) / sizeof(k_names[0]); ++right) {
            digest = fold(digest, (uint64_t)app_compare_names(k_names[left], k_names[right]));
        }
    }
    report("windows_api", digest);

    /* licence checks */
    digest = 0;
    for (size_t user = 0; user < sizeof(k_users) / sizeof(k_users[0]); ++user) {
        for (uint32_t product = 0; product < 40; ++product) {
            char key[24];
            app_license_derive(k_users[user], product, key);
            digest = fold(digest, app_fnv1a64(key, sizeof(key)));
            digest = fold(digest, app_license_format_ok(key));
            digest = fold(digest, app_license_verify(k_users[user], product, key));
            digest = fold(digest, app_license_verify(k_users[user], product + 1, key));
            key[(product * 7) % 23] ^= (char)(product % 3 == 0 ? 0x01 : 0x20);
            digest = fold(digest, app_license_format_ok(key));
            digest = fold(digest, app_license_verify(k_users[user], product, key));
            if (user == 0 && product == 0) {
                key[5] = 'X';
                digest = fold(digest, app_license_verify("marlow", 0, key));
                key[23] = 'A';
                digest = fold(digest, app_license_format_ok(key));
            }
        }
    }
    report("license", digest);

    /* arithmetic */
    digest = 0;
    for (int round = 0; round < 1000; ++round) {
        uint64_t left = next_random() >> (round % 60);
        uint64_t right = next_random() >> (round % 50);
        if (round % 9 == 0) {
            right = 0;
        }
        if (round % 13 == 0) {
            left = right * (next_random() % 1000u);
        }
        digest = fold(digest, app_gcd(left, right));
        digest = fold(digest, app_isqrt(left));
    }
    digest = fold(digest, app_isqrt(0xFFFFFFFFFFFFFFFFull));
    report("gcd_isqrt", digest);

    digest = 0;
    for (int round = 0; round < 300; ++round) {
        int32_t values[32];
        int count = (int)(next_random() % 33u);
        for (int index = 0; index < count; ++index) {
            values[index] = (int32_t)next_random() >> (round % 31);
        }
        digest = fold(digest, double_bits(app_rms(values, count)));
    }
    report("rms", digest);

    digest = 0;
    for (int round = 0; round < 1000; ++round) {
        float from = (float)((int32_t)next_random() % 100000) / 64.0f;
        float to = (float)((int32_t)next_random() % 100000) / 32.0f;
        float amount = (float)((int32_t)(next_random() % 3000u) - 1000) / 1000.0f;
        digest = fold(digest, float_bits(app_lerp_clamped(from, to, amount)));
    }
    report("lerp_clamped", digest);

    /* SEH */
    digest = 0;
    for (int round = 0; round < 200; ++round) {
        int values[32];
        int sum = 0;
        int count = (int)(next_random() % 33u);
        int faulted;
        values[0] = round;
        for (int index = 0; index < count; ++index) {
            values[index] = (int)(next_random() % 2000u) - 1000;
        }
        faulted = read_guarded(round % 25 == 7 ? NULL : values, round % 25 == 7 ? 4 : count,
                               &sum);
        digest = fold(digest, (uint64_t)faulted);
        digest = fold(digest, (uint64_t)(int64_t)sum);
        digest = fold(digest, (uint64_t)app_safe_read(round % 3 == 0 ? NULL : &values[0], -7));
    }
    digest = fold(digest, (uint64_t)g_finally_count);
    report("seh", digest);

    /* C++ */
    digest = 0;
    for (int round = 0; round < 200; ++round) {
        digest = fold(digest, (uint64_t)(int64_t)drive_cpp_scoped(round % 23));
        digest = fold(digest, (uint64_t)(int64_t)drive_cpp_catching(round % 11));
        digest = fold(digest, (uint64_t)drive_cpp_shapes(round));
    }
    report("cpp", digest);

    report("notes", g_notes);
    printf("end\n");
    return 0;
}
