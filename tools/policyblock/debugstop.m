// debugstop.m — diagnostic: when injected into networkserviceproxy, SIGSTOP
// the process in the constructor (before any decode runs ~60ms later) so lldb
// can attach and inspect the decoder inputs.
// Build: clang -dynamiclib -O2 -arch arm64 -arch arm64e -o debugstop.dylib debugstop.m
// codesign --force --sign - debugstop.dylib
#include <signal.h>
#include <string.h>
#include <mach-o/dyld.h>

__attribute__((constructor))
static void debugstop_init(void) {
    char path[1024];
    uint32_t size = sizeof(path);
    if (_NSGetExecutablePath(path, &size) != 0) return;
    if (!strstr(path, "networkserviceproxy")) return;
    raise(SIGSTOP);
}
