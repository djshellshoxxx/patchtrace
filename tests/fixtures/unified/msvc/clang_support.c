/* What the C runtime of Microsoft has and tools/unified/msvc_build.py needs when it builds the forms with clang and
   without that runtime. Hand-written for this repository (MIT); never executed. */
const void *const type_info_table[2] __asm__("??_7type_info@@6B@") = {0, 0};
unsigned long long __security_cookie = 0x2B992DDFA232ULL;

void __security_check_cookie(unsigned long long cookie) {
    if (cookie != __security_cookie) __debugbreak();
}

/* /guard:cf: the loader would put its own functions here. */
static void check(void) {}
void (*const __guard_check_icall_fptr)(void) = check;
void (*const __guard_dispatch_icall_fptr)(void) = check;
