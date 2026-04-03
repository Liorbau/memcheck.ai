/*
 * Memory tracker — LD_PRELOAD shared library.
 * Hooks malloc/free and logs events to stderr.
 * Compile: gcc -shared -fPIC -o libmemtracker.so mem_tracker.c -ldl
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dlfcn.h>
#include <execinfo.h>
#include <unistd.h>

static void* (*real_malloc)(size_t) = NULL;
static void (*real_free)(void*) = NULL;

static int initializing = 0;
static __thread int in_hook = 0;

static void init_funcs(void) {
    initializing = 1;
    real_malloc = dlsym(RTLD_NEXT, "malloc");
    real_free = dlsym(RTLD_NEXT, "free");
    initializing = 0;
}

void* malloc(size_t size) {
    if (!real_malloc) init_funcs();
    if (initializing || in_hook) {
        return real_malloc ? real_malloc(size) : NULL;
    }

    in_hook = 1;
    void* ptr = real_malloc(size);

    void* callstack[2];
    backtrace(callstack, 2);

    /* Use dladdr to resolve caller info */
    Dl_info info;
    const char *fname = "?";
    void *offset = callstack[1];
    if (dladdr(callstack[1], &info) && info.dli_fname) {
        fname = info.dli_fname;
        /* Compute offset relative to the shared object base */
        offset = (void*)((char*)callstack[1] - (char*)info.dli_fbase);
    }

    dprintf(2, "MEM_EVENT: ALLOC %p %zu %p %s\n", ptr, size, offset, fname);

    in_hook = 0;
    return ptr;
}

void free(void* ptr) {
    if (!real_free) init_funcs();

    if (ptr && !in_hook) {
        in_hook = 1;
        dprintf(2, "MEM_EVENT: FREE %p\n", ptr);
        in_hook = 0;
    }

    real_free(ptr);
}