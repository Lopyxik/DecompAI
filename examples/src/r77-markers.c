#include <windows.h>

// Published detection markers in inert read-only data for the classifier demo.
static const volatile char markers[] = "$77stager\0$77dll32\0$77dll64";
void entry(void) {
    ExitProcess(markers[0] == 0);
}
