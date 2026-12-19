/* One selector for all six pairings and three modes; no per-pair or per-mode copies. */
#include "hybrid_runner.h"
#include <stdio.h>
#include <string.h>
int main(int argc, char **argv) {
    if (argc != 4 || strlen(argv[1]) != 1 || (argv[1][0] < 'A' || argv[1][0] > 'F')) {
        fprintf(stderr, "Usage: %s A|B|C|D|E|F concat|nested|fused|weak(A only) OUTPUT_PREFIX\n", argv[0]); return 2;
    }
    unsigned mode;
    if (!strcmp(argv[2], "concat")) mode = 0;
    else if (!strcmp(argv[2], "nested")) mode = 1;
    else if (!strcmp(argv[2], "fused")) mode = 2;
    else if (!strcmp(argv[2], "weak") && argv[1][0] == 'A') mode = 3;
    else { fputs("Unknown mode\n", stderr); return 2; }
    char *run_argv[] = {argv[0], argv[3]};
    return hybrid_run_case((unsigned)(argv[1][0] - 'A'), mode, 2, run_argv);
}
