/*
 * Compile with: gcc -g -o leaky_app leaky_app.c
 */
#include <stdlib.h>
#include <stdio.h>

void forgetful_function() {
    void* p = malloc(1024);
    printf("Allocated 1024 bytes at %p and leaked them!\n", p);
}

int main() {
    forgetful_function();
    void* p2 = malloc(50); 
    return 0;
}