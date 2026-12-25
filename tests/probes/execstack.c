// Runs code from its stack, as a program with GCC's nested functions does when it passes one on.
// Linked with `-z execstack`, which has the kernel map the stack executable.
#include <stdio.h>
#include <string.h>

int main(void) {
#if defined(__x86_64__) || defined(__i386__)
    static const unsigned char code[] = {0xb8, 42, 0, 0, 0, 0xc3}; // mov eax, 42; ret
#else
    static const unsigned char code[] = {0x40, 0x05, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6}; // mov w0, #42; ret
#endif
    unsigned char stack[sizeof code] __attribute__((aligned(16)));
    memcpy(stack, code, sizeof code);
    __builtin___clear_cache((char *)stack, (char *)stack + sizeof code);
    printf("ran on the stack: %d\n", ((int (*)(void))(void *)stack)());
    return 0;
}
