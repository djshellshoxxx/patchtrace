// C++ forms of the live check with cl.exe (tools/live_msvc_check.py): the tables of the Microsoft C++ handlers.
// Hand-written for this repository (MIT). It is compiled and analysed, never executed.
//
// cpp_old.cpp and cpp_new.cpp include this file. PICK(old, new) marks every difference between the two builds. Each
// form has a function that is the same in both and one in which exactly one thing changed; expected.json lists them.
#define API extern "C" __declspec(dllexport)
#define HELPER __declspec(noinline) static
#define NOTHING

volatile int g_state = 3;
volatile int g_log[16];

struct ErrSize { int code; };
struct ErrType { int code; };
struct ErrBase { int code; };
struct ErrMore : ErrBase { int more; };

// The helpers have more than five instructions: a shorter function is never paired by its content alone.
HELPER int touch(int value) { g_state += value; g_log[14] ^= value << 2; return (g_state ^ 0x2a) - value; }
HELPER int stir(int value) { g_state = (g_state << 3) - value; return g_state + 7; }
HELPER void release(int value) { g_log[value & 15] = g_state; g_state--; }
HELPER void discard(int value) { g_log[(value + 1) & 15] = value; g_state -= 2; }

// Can throw all the types that the handlers name.
HELPER int risky(int value) {
    if (value == 17) throw ErrSize{value};
    if (value == 18) throw ErrType{value + 1};
    if (value == 19) throw value;
    if (value == 20) { ErrMore more; more.code = value; more.more = 2; throw more; }
    return touch(value);
}

struct Guard {
    int number;
    explicit Guard(int value) : number(value) { g_log[1] = value; }
    ~Guard() { release(number); }
};
struct OtherGuard {
    int number;
    explicit OtherGuard(int value) : number(value) { g_log[1] = value; }
    ~OtherGuard() { discard(number); }
};

// The code that grows. Everything behind it moves.
API int cpp_grow_changed(int value) {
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

// Another type in the table, the same handler.
#define CATCH_TYPE(name, number, type) \
    API int name(int value) { \
        try { return risky(value + number); } catch (const type &) { release(number); return -11; } \
    }
CATCH_TYPE(cpp_type_same, 0x401, ErrSize)
CATCH_TYPE(cpp_type_changed, 0x402, PICK(ErrSize, ErrType))

// The same calls in the same order. The first one can throw into the handler or not.
#define TRY_RANGE(name, number, before, inside) \
    API int name(int value) { \
        int seen = value; \
        before; \
        try { inside; seen += risky(seen + number); } catch (const ErrSize &) { release(12); return -12; } \
        return seen; \
    }
TRY_RANGE(cpp_range_same, 0x411, seen = risky(value), (void)0)
TRY_RANGE(cpp_range_changed, 0x412, PICK(seen = risky(value), (void)0), PICK((void)0, seen = risky(value)))

// Two blocks, one in the other. ErrSize is caught by the inner or by the outer one.
#define TRY_STATE(name, number, inner, outer) \
    API int name(int value) { \
        int seen = 0; \
        try { \
            try { seen = risky(value + number); } catch (const inner &) { release(13); seen = 1; } \
            seen += risky(seen); \
        } catch (const outer &) { discard(14); return -14; } \
        return seen; \
    }
TRY_STATE(cpp_state_same, 0x421, ErrSize, ErrType)
TRY_STATE(cpp_state_changed, 0x422, PICK(ErrSize, ErrType), PICK(ErrType, ErrSize))

// The order of two handlers of one block: the first one that fits runs.
#define CATCH_ORDER(name, number, first, second) \
    API int name(int value) { \
        try { return risky(value * number); } first second \
        return number; \
    }
#define CATCH_BASE catch (const ErrBase &) { release(15); }
#define CATCH_MORE catch (const ErrMore &) { discard(16); }
#define CATCH_ALL catch (...) { stir(17); }
#define CATCH_INT catch (int) { touch(18); }
CATCH_ORDER(cpp_order_same, 0x431, CATCH_MORE, CATCH_BASE)
CATCH_ORDER(cpp_order_changed, 0x432, PICK(CATCH_INT, CATCH_MORE), PICK(CATCH_MORE, CATCH_INT))

// Everything or one type.
#define CATCH_WHAT(name, number, what) \
    API int name(int value) { \
        try { return risky(value - number); } catch (what) { release(19); return -19; } \
    }
CATCH_WHAT(cpp_all_same, 0x441, ...)
CATCH_WHAT(cpp_all_changed, 0x442, PICK(..., int))

// By value or by reference: only the adjectives of the handler and what it copies.
CATCH_WHAT(cpp_adjective_same, 0x443, ErrSize)
CATCH_WHAT(cpp_adjective_changed, 0x444, PICK(ErrSize, ErrSize &))

// The code of a handler, which is a function of its own.
#define CATCH_BODY(name, number, answer) \
    API int name(int value) { \
        try { return risky(value ^ number); } catch (const ErrType &error) { return error.code + answer; } \
    }
CATCH_BODY(cpp_body_same, 0x451, 21)
CATCH_BODY(cpp_body_changed, 0x452, PICK(22, 23))

// The destructor that runs when the exception passes.
#define CLEANUP(name, number, guard) \
    API int name(int value) { \
        guard first(value + number); \
        int seen = risky(value); \
        return seen + risky(seen + 1); \
    }
CLEANUP(cpp_cleanup_same, 0x461, Guard)
CLEANUP(cpp_cleanup_changed, 0x462, PICK(Guard, OtherGuard))

// The object is there during one call or during both.
#define CLEANUP_RANGE(name, number, before, behind) \
    API int name(int value) { \
        int seen = 0; \
        before; \
        { Guard first(value + number); behind; seen += risky(value + 2); } \
        return seen; \
    }
CLEANUP_RANGE(cpp_live_same, 0x471, seen = risky(value), (void)0)
CLEANUP_RANGE(cpp_live_changed, 0x472, PICK(seen = risky(value), (void)0), PICK((void)0, seen = risky(value)))

// An object, a buffer and a handler: with /GS the handler checks the stack cookie.
#define CATCH_COOKIE(name, number, type) \
    API int name(const char *text, int count) { \
        char buffer[40]; \
        for (int at = 0; at < count; at++) buffer[at] = static_cast<char>(text[at] ^ number); \
        Guard first(count); \
        try { g_state = risky(buffer[g_state & 31]); } catch (const type &) { return -24; } \
        return buffer[count & 31]; \
    }
CATCH_COOKIE(cpp_cookie_same, 0x61, ErrSize)
CATCH_COOKIE(cpp_cookie_changed, 0x62, PICK(ErrSize, ErrType))

// A jump table and exception tables in one function. The first ten characters of the names differ (see c_forms.h). It has
// many cases because a compiler that makes small code (/O1) makes comparisons of a few.
#define SWITCH_TRY(name, number, second, third) \
    API int name(int key, int value) { \
        try { \
            switch (key) { \
            case 0: g_state = number; break; \
            case second: g_log[1] = risky(value + 25); break; \
            case third: g_state ^= 0x3c; break; \
            case 3: g_log[2] = risky(value) + 26; break; \
            case 4: g_log[3] = g_state; break; \
            case 5: g_state = touch(27) - stir(28); break; \
            case 6: g_log[4] = -value; break; \
            case 7: g_state += 0x71; break; \
            case 8: g_log[5] = risky(value - 31); break; \
            case 9: g_state = value * 33; break; \
            case 10: g_log[6] ^= touch(34); break; \
            case 11: g_state = g_log[7]; break; \
            case 12: g_log[8] = stir(value + 35); break; \
            case 13: g_state >>= 3; break; \
            case 14: g_log[9] = value | 0x100; break; \
            case 15: g_state = risky(36) + touch(37); break; \
            case 16: g_log[10] = g_log[11] + 38; break; \
            } \
        } catch (const ErrSize &error) { return error.code; } \
        return g_state; \
    }
SWITCH_TRY(cpp_sw_same, 0x481, 1, 2)
SWITCH_TRY(cpp_sw_changed, 0x482, PICK(1, 2), PICK(2, 1))

// Another type is thrown. The tables of `throw` hold the only difference.
#define THROW_TYPE(name, number, type) \
    API int name(int value) { \
        if (value > number) throw type{value}; \
        return touch(value) + number; \
    }
THROW_TYPE(cpp_throw_same, 0x491, ErrSize)
THROW_TYPE(cpp_throw_changed, 0x492, PICK(ErrSize, ErrType))

// The exception goes on or stays.
#define RETHROW(name, number, more) \
    API int name(int value) { \
        try { return risky(value | number); } catch (const ErrSize &) { release(29); more; } \
        return -29; \
    }
RETHROW(cpp_rethrow_same, 0x4a1, throw)
RETHROW(cpp_rethrow_changed, 0x4a2, PICK(throw, (void)0))

// noexcept is a flag of the tables, or a function that ends the program.
#define NO_THROW(name, number, promise) \
    API int name(int value) promise { \
        Guard first(value); \
        return risky(value + number); \
    }
NO_THROW(cpp_noexcept_same, 0x4b1, noexcept)
NO_THROW(cpp_noexcept_changed, 0x4b2, PICK(NOTHING, noexcept))

// A call through a pointer that can throw into the handler: with /guard:cf it goes through the dispatch slot.
typedef int (*handler_t)(int);
handler_t volatile g_handler = risky;
#define POINTER_TRY(name, number, type) \
    API int name(int value) { \
        try { return g_handler(value + number) - 1; } catch (const type &) { release(26); return -26; } \
    }
POINTER_TRY(cpp_pointer_same, 0x4c1, ErrSize)
POINTER_TRY(cpp_pointer_changed, 0x4c2, PICK(ErrSize, ErrType))

// Both guards are there in both builds, whoever uses them.
API int cpp_keep_same(int value) {
    Guard first(value);
    OtherGuard second(value + 1);
    try { return risky(value); } catch (const ErrType &) { return 1; } catch (int) { return 2; }
}
