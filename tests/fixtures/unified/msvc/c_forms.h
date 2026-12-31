/* C forms of the live check with cl.exe (tools/live_msvc_check.py): __try, switch and calls.
   Hand-written for this repository (MIT). It is compiled and analysed, never executed.

   c_old.c and c_new.c include this file. PICK(old, new), NEW_CASE and OLD_CASE mark every difference between the two builds.
   Each form has a function that is the same in both and one in which exactly one thing changed; expected.json lists
   them all. The numbers in the bodies only keep the two apart. */
#define API __declspec(dllexport)
#define HELPER __declspec(noinline) static
#define ACCESS_VIOLATION 0xC0000005UL
#define DIVIDE_BY_ZERO 0xC0000094UL

__declspec(dllimport) unsigned long __stdcall GetTickCount(void);
__declspec(dllimport) unsigned long __stdcall GetCurrentThreadId(void);
__declspec(dllimport) unsigned long __stdcall GetCurrentProcessId(void);
__declspec(dllimport) void __stdcall OutputDebugStringA(const char *text);
unsigned long _exception_code(void);
int _abnormal_termination(void);

volatile int g_state = 3;
volatile int g_log[16];
volatile int g_red = 1, g_green = 2, g_blue = 3, g_gray = 4;

/* The helpers have more than five instructions: a shorter function is never paired by its content alone. */
HELPER int touch(int value) { g_state += value; g_log[14] ^= value << 2; return (g_state ^ 0x2a) - value; }
HELPER int stir(int value) { g_state = (g_state << 3) - value; return g_state + 7; }
HELPER void release(int value) { g_log[value & 15] = g_state; g_state--; }
HELPER void discard(int value) { g_log[(value + 1) & 15] = value; g_state -= 2; }

/* The code that grows. Everything behind it moves. */
API int c_grow_changed(int value) {
    int sum = touch(value);
    sum += stir(value + 1);
#if NEW_BUILD
    if (sum > 1000) {
        sum += touch(sum ^ 0x55) * 3;
        g_log[sum & 15] = value;
        sum -= stir(sum + 0x1234);
    }
    g_log[5] = touch(sum) + stir(sum) * 5;
#endif
    return sum;
}

/* ---- __try, __except, __finally ---- */

/* __except (1): only the code behind the handler changes. A scope record alone leads there. */
#define SEH_HANDLER(name, number, answer) \
    API int name(int *out, int value) { \
        __try { *out = touch(value + number); } __except (1) { release(answer); return answer; } \
        return number; \
    }
SEH_HANDLER(seh_handler_same, 0x101, 21)
SEH_HANDLER(seh_handler_changed, 0x102, PICK(22, 23))

/* The same calls in the same order. The block begins at the first call or behind it. */
#define SEH_RANGE(name, number, before, inside) \
    API int name(int *out, int value) { \
        int seen = value; \
        before; \
        __try { inside; *out = stir(seen); } __except (1) { return 31; } \
        return number; \
    }
SEH_RANGE(seh_range_same, 0x111, seen = touch(value), (void)0)
SEH_RANGE(seh_range_changed, 0x112, PICK(seen = touch(value), (void)0), PICK((void)0, seen = touch(value)))

/* The filter is a function of its own. The code of the function that has the __try is the same. */
#define SEH_FILTER(name, number, filter) \
    API int name(int *out, int value) { \
        __try { *out = touch(value - number); } __except (filter) { return 41; } \
        return number; \
    }
SEH_FILTER(seh_filter_same, 0x121, _exception_code() == ACCESS_VIOLATION && g_state > 5)
SEH_FILTER(seh_filter_changed, 0x122, _exception_code() == PICK(ACCESS_VIOLATION, DIVIDE_BY_ZERO) && g_state > 6)
SEH_FILTER(seh_filter_kind_changed, 0x123, PICK(1, _exception_code() == ACCESS_VIOLATION))

#define SEH_FINALLY(name, number, cleanup) \
    API int name(int *out, int value) { \
        __try { *out = touch(value * number); } __finally { cleanup; } \
        return number; \
    }
SEH_FINALLY(seh_finally_same, 0x131, release(51))
SEH_FINALLY(seh_finally_changed, 0x132, PICK(release(52), discard(52)))
/* Only the termination handler, which runs when the block is left by an exception, has another number. */
SEH_FINALLY(seh_abnormal_same, 0x133, if (_abnormal_termination()) g_log[3] = 53)
SEH_FINALLY(seh_abnormal_changed, 0x134, if (_abnormal_termination()) g_log[4] = PICK(54, 55))

/* One __try in the other. The second call moves from the outer block into the inner one. */
#define SEH_NESTED(name, number, inside, outside) \
    API int name(int *out, int value) { \
        int seen = 0; \
        __try { \
            __try { seen = touch(value + number); inside; } \
            __except (_exception_code() == DIVIDE_BY_ZERO) { release(61); } \
            outside; \
            *out = seen; \
        } __except (1) { return 62; } \
        return number; \
    }
SEH_NESTED(seh_nested_same, 0x141, stir(63), touch(64))
SEH_NESTED(seh_nested_changed, 0x142, PICK((void)0, stir(65)), PICK(stir(65), (void)0))

/* A buffer brings the stack cookie: __GSHandlerCheck_SEH with /GS. */
#define SEH_COOKIE(name, number, filter) \
    API int name(int *out, const char *text, int count) { \
        char buffer[40]; \
        int at; \
        for (at = 0; at < count; at++) buffer[at] = (char)(text[at] ^ number); \
        __try { *out = touch(buffer[g_state & 31]); } __except (filter) { return 71; } \
        return buffer[count & 31]; \
    }
SEH_COOKIE(seh_cookie_same, 0x51, _exception_code() == ACCESS_VIOLATION)
SEH_COOKIE(seh_cookie_changed, 0x52, _exception_code() == PICK(ACCESS_VIOLATION, DIVIDE_BY_ZERO))

/* ---- switch ---- */

#if NEW_BUILD
#define NEW_CASE(number) case number:
#define OLD_CASE(number)
#else
#define NEW_CASE(number)
#define OLD_CASE(number) case number:
#endif

/* One table, every case with code of its own. Two cases trade their numbers. */
#define SW_DENSE(name, number, third, fourth) \
    API int name(int key, int value) { \
        switch (key) { \
        case 0: g_state = value + number; break; \
        case 1: touch(value); g_log[1] = 3; break; \
        case third: g_state = value * 7; break; \
        case fourth: stir(value ^ 0x77); break; \
        case 4: g_log[2] = value << 3; break; \
        case 5: touch(9); stir(8); break; \
        case 6: g_state ^= value; break; \
        case 7: g_log[value & 7] = number; break; \
        } \
        return g_state; \
    }
SW_DENSE(sw_dense_same, 0x201, 2, 3)
SW_DENSE(sw_dense_changed, 0x202, PICK(2, 3), PICK(3, 2))

/* 5 and 11 go to the default in one build and to a case that is there already in the other. */
#define SW_MORE(name, number, extra, behind) \
    API int name(int key, int value) { \
        switch (key) { \
        case 0: g_state = value - number; break; \
        case 1: touch(value + 1); break; \
        case 2: g_log[6] = value * 5; break; \
        case 3: extra stir(value); break; \
        case 4: g_state = value * 11; break; \
        case 6: g_log[7] = value + 12; break; \
        case 7: touch(13); stir(14); break; \
        case 8: g_state &= value; break; \
        case 9: g_log[value & 3] = 15; break; \
        case 10: behind g_state |= number; break; \
        default: return number; \
        } \
        return g_state; \
    }
#define NOTHING
SW_MORE(sw_more_same, 0x211, NOTHING, NOTHING)
SW_MORE(sw_more_inside_changed, 0x212, NEW_CASE(5), NOTHING)
SW_MORE(sw_more_behind_changed, 0x213, NOTHING, NEW_CASE(11))
/* The number that is there no longer also keeps the places of the tables behind it, when they lie in .rdata. */
SW_MORE(sw_more_away_changed, 0x214, NOTHING, OLD_CASE(11))

/* Some 60 values and five places: cl puts a table of bytes in front of the table of places. */
#define SW_BYTES(name, number, moved_a, moved_b) \
    API int name(int key, int value) { \
        switch (key) { \
        case 'a': case 'e': case 'i': case 'o': case 'u': moved_a g_state = value + number; break; \
        case 'b': case 'c': case 'd': case 'f': case 'g': case 'h': moved_b touch(value * 3); break; \
        case '0': case '1': case '2': case '3': case '4': case '5': case '6': g_log[8] = value; break; \
        case '+': case '-': case '*': case '/': case '%': stir(value - 1); g_log[9] = 4; break; \
        case 'x': case 'y': case 'z': case 'A': case 'Z': touch(21); touch(value); break; \
        } \
        return g_state; \
    }
SW_BYTES(sw_bytes_same, 0x221, case 'k':, NOTHING)
#if NEW_BUILD
SW_BYTES(sw_bytes_changed, 0x222, NOTHING, case 'k':)
#else
SW_BYTES(sw_bytes_changed, 0x222, case 'k':, NOTHING)
#endif

/* Several numbers lead to one place. One of them leads to another one. */
#define SW_EQUAL(name, number, first, second) \
    API int name(int key, int value) { \
        switch (key) { \
        case 20: case 22: first g_state = value ^ number; break; \
        case 21: case 25: second touch(value + 2); break; \
        case 24: case 27: stir(value + 3); g_log[1] = 2; break; \
        case 26: g_log[value & 15] = 31; break; \
        } \
        return g_state; \
    }
SW_EQUAL(sw_equal_same, 0x231, case 23:, NOTHING)
#if NEW_BUILD
SW_EQUAL(sw_equal_changed, 0x232, NOTHING, case 23:)
#else
SW_EQUAL(sw_equal_changed, 0x232, case 23:, NOTHING)
#endif

/* Numbers that lie far apart: comparisons and no table. */
#define SW_SPARSE(name, number, fourth) \
    API int name(int key, int value) { \
        switch (key) { \
        case 3: g_state = value + number; break; \
        case 190: touch(value); break; \
        case 2000: stir(value); break; \
        case fourth: g_log[2] = value; break; \
        case 90000: touch(7); touch(value); break; \
        } \
        return g_state; \
    }
SW_SPARSE(sw_sparse_same, 0x241, 31000)
SW_SPARSE(sw_sparse_changed, 0x242, PICK(31000, 31001))

/* A table and a scope record in one function. */
#define SW_TRY(name, number, second, third) \
    API int name(int key, int *out) { \
        __try { \
            switch (key) { \
            case 0: *out = number; break; \
            case second: *out = touch(41); break; \
            case third: *out ^= 0x3c; break; \
            case 3: *out = stir(42) + 1; break; \
            case 4: *out += g_state; break; \
            case 5: *out = touch(43) - stir(44); break; \
            case 6: *out = -*out; break; \
            } \
        } __except (_exception_code() == ACCESS_VIOLATION) { return 45; } \
        return g_state + number; \
    }
SW_TRY(sw_try_same, 0x251, 1, 2)
SW_TRY(sw_try_changed, 0x252, PICK(1, 2), PICK(2, 1))

/* The number comes from memory as an unsigned char. */
#define SW_UCHAR(name, number, fifth, sixth) \
    API int name(const unsigned char *text, int value) { \
        switch (*text) { \
        case 0: g_state = number; break; \
        case 1: touch(value - 4); break; \
        case 2: g_log[3] = value + 5; break; \
        case 3: stir(value - 6); break; \
        case 4: g_state = value >> 2; break; \
        case fifth: g_log[4] ^= value; break; \
        case sixth: touch(51); stir(52); break; \
        case 7: g_log[5] = value / 3; break; \
        } \
        return g_state; \
    }
SW_UCHAR(sw_uchar_same, 0x261, 5, 6)
SW_UCHAR(sw_uchar_changed, 0x262, PICK(5, 6), PICK(6, 5))

/* Every case ends in a jump to another function. */
HELPER int tail_a(int value) { g_log[1] = value; g_state += 3; return value * 5 + g_state; }
HELPER int tail_b(int value) { g_log[2] = value * 3; g_state ^= value; return value - g_state; }
HELPER int tail_c(int value) { g_log[3] = value ^ 9; g_state -= value; return value * g_state; }
HELPER int tail_d(int value) { g_log[4] = value >> 1; g_state |= 16; return (value + 1) | g_state; }
HELPER int tail_e(int value) { g_log[5] = ~value; g_state &= 0x7fff; return (value ^ 6) & g_state; }
HELPER int tail_f(int value) { g_log[6] = value + 77; g_state <<= 1; return value ^ g_state; }
#define SW_TAIL(name, number, second, third) \
    API int name(int key, int value) { \
        switch (key) { \
        case 0: return tail_a(value); \
        case second: return tail_b(value); \
        case third: return tail_c(value); \
        case 3: return tail_d(value); \
        case 4: return tail_e(value); \
        case 5: return tail_f(value); \
        } \
        return number; \
    }
SW_TAIL(sw_tail_same, 0x271, 1, 2)
SW_TAIL(sw_tail_changed, 0x272, PICK(1, 2), PICK(2, 1))

/* Two tables in one function. The second one changes. */
#define SW_TWO(name, number, third, fourth) \
    API int name(int key, int other, int value) { \
        switch (key) { \
        case 0: g_state = value + number; break; \
        case 1: touch(value); break; \
        case 2: g_log[1] = value * 13; break; \
        case 3: stir(value); break; \
        case 4: g_log[2] = 61; break; \
        case 5: g_state -= value; break; \
        } \
        g_log[0] = g_state; \
        switch (other) { \
        case 10: touch(62); break; \
        case 11: g_state = 63; break; \
        case third: g_log[3] = value + 64; break; \
        case fourth: stir(65); touch(66); break; \
        case 14: g_log[4] = -value; break; \
        case 15: g_state *= value; break; \
        } \
        return g_state; \
    }
SW_TWO(sw_two_same, 0x281, 12, 13)
SW_TWO(sw_two_changed, 0x282, PICK(12, 13), PICK(13, 12))

/* No comparison in front of the jump. The labels of cl have ten characters of the name, so in every pair with a table
   the first ten differ: with `sw_assume_same` and `sw_assume_changed` two tables had one label. */
#define SW_ASSUME(name, number, second, third) \
    API int name(int key, int value) { \
        switch (key) { \
        case 0: g_state = value + number; break; \
        case second: touch(value + 71); break; \
        case third: g_log[7] = value * 72; break; \
        case 3: stir(value - 73); break; \
        case 4: g_state = 74; break; \
        case 5: g_log[8] = value | 75; break; \
        default: __assume(0); \
        } \
        return g_state; \
    }
SW_ASSUME(sw_known_same, 0x291, 1, 2)
SW_ASSUME(sw_known_changed, 0x292, PICK(1, 2), PICK(2, 1))

/* The jump stands in a loop, and the cases choose the next number. */
#define SW_LOOP(name, number, third, fourth) \
    API int name(const int *next, int value) { \
        int state = 0, round = 0; \
        while (round++ < number) { \
            switch (state) { \
            case 0: value += 81; state = next[0]; break; \
            case 1: value = touch(value); state = next[1]; break; \
            case third: value ^= 0x5a; state = next[2] + 1; break; \
            case fourth: value = stir(value); state = next[3]; break; \
            case 4: g_log[9] = value; state = 1; break; \
            case 5: value -= 82; state = next[value & 7]; break; \
            case 6: return value; \
            default: return -number; \
            } \
        } \
        return value; \
    }
SW_LOOP(sw_loop_same, 0x2a1, 2, 3)
SW_LOOP(sw_loop_changed, 0x2a2, PICK(2, 3), PICK(3, 2))

/* ---- calls ---- */

#define CALL_IMPORT(name, number, imported) \
    API unsigned long name(int value) { touch(value + number); return imported() + number; }
CALL_IMPORT(call_import_same, 0x301, GetCurrentThreadId)
CALL_IMPORT(call_import_changed, 0x302, PICK(GetTickCount, GetCurrentProcessId))

/* A direct call: with /INCREMENTAL it goes through a jump of the ILT. */
#define CALL_DIRECT(name, number, callee) \
    API int name(int value) { g_state = callee(value * number) - 5; return g_state; }
CALL_DIRECT(call_direct_same, 0x311, tail_c)
CALL_DIRECT(call_direct_changed, 0x312, PICK(tail_e, tail_f))

/* Getters that differ only in the variable they read. */
HELPER int get_red(void) { return g_red; }
HELPER int get_green(void) { return g_green; }
HELPER int get_blue(void) { return g_blue; }
HELPER int get_gray(void) { return g_gray; }
#define CALL_GETTER(name, number, getter) \
    API int name(int value) { return (getter() ^ number) + value; }
CALL_GETTER(call_red_same, 0x321, get_red)
CALL_GETTER(call_green_same, 0x322, get_green)
CALL_GETTER(call_blue_same, 0x323, get_blue)
CALL_GETTER(call_gray_same, 0x324, get_gray)
CALL_GETTER(call_getter_changed, 0x325, PICK(get_green, get_blue))

/* Wrappers of imports become a jump through the slot. */
HELPER unsigned long wrap_tick(void) { return GetTickCount(); }
HELPER unsigned long wrap_thread(void) { return GetCurrentThreadId(); }
HELPER unsigned long wrap_process(void) { return GetCurrentProcessId(); }
#define CALL_WRAPPER(name, number, wrapper) \
    API unsigned long name(int value) { return wrapper() * number + value; }
CALL_WRAPPER(call_wrapper_same, 0x331, wrap_thread)
CALL_WRAPPER(call_wrapper_changed, 0x332, PICK(wrap_tick, wrap_process))

/* The same instructions with another text of the same length. */
#define CALL_TEXT(name, number, text) \
    API int name(int value) { OutputDebugStringA(text); return touch(value) + number; }
CALL_TEXT(call_text_same, 0x341, "the size is checked")
CALL_TEXT(call_text_changed, 0x342, PICK("length is not checked", "length is now checked"))

/* A call through a pointer: with /guard:cf it goes through the dispatch slot. */
typedef int (*handler_t)(int);
handler_t volatile g_handler = tail_a;
API int call_pointer_same(int value) { return g_handler(value + 0x351) - 1; }

/* Constants in front of the jump tables that lie in .rdata and behind them. A place in between counts as the same one
   only when several functions show that both ends moved equally far. */
#pragma section(".rdata$z", read)
static const int g_first[4] = {3, 5, 7, 11};
__declspec(allocate(".rdata$z")) static const int g_last[4] = {13, 17, 19, 23};
#define DATA_READ(name, number) \
    API int name(int key) { return g_first[key & 3] * number + g_last[key & 1]; }
DATA_READ(data_first_same, 0x361)
DATA_READ(data_second_same, 0x362)
DATA_READ(data_third_same, 0x363)

/* Every helper is there in both builds, whoever calls it. */
API unsigned long c_keep_same(int value) {
    release(value);
    discard(value + 1);
    return wrap_tick() + wrap_thread() * 3 + wrap_process() * 5 + get_red() + get_green() + get_blue() + get_gray()
        + tail_a(1) + tail_b(2) + tail_c(3) + tail_d(4) + tail_e(5) + tail_f(6);
}
