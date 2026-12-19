#ifndef STAGE_PROFILE_H
#define STAGE_PROFILE_H
/* Test-only scoped timing. The original cryptographic source is unchanged. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

enum { SP_TRADITIONAL, SP_POST_QUANTUM, SP_OTHER, SP_STAGES };
typedef struct sp_guard SP_GUARD;
typedef struct {
    double wall[SP_STAGES], cpu[SP_STAGES], total_wall, total_cpu;
    SP_GUARD *top;
} SP_STATE;
struct sp_guard {
    SP_STATE *state;
    SP_GUARD *parent;
    double wall, cpu, child_wall, child_cpu;
    unsigned stage;
};
extern _Thread_local SP_STATE *sp_active;
static inline double sp_now(clockid_t clock) {
    struct timespec t;
    if (clock_gettime(clock, &t)) { perror("clock_gettime"); abort(); }
    return (double)t.tv_sec * 1e6 + (double)t.tv_nsec / 1e3;
}
static inline void sp_enter(SP_GUARD *g, unsigned stage) {
    memset(g, 0, sizeof(*g));
    if (!sp_active) return;
    g->state = sp_active; g->parent = sp_active->top; g->stage = stage;
    g->wall = sp_now(CLOCK_MONOTONIC); g->cpu = sp_now(CLOCK_THREAD_CPUTIME_ID);
    sp_active->top = g;
}
static inline void sp_leave(SP_GUARD *g) {
    if (!g->state) return;
    double cpu = sp_now(CLOCK_THREAD_CPUTIME_ID) - g->cpu;
    double wall = sp_now(CLOCK_MONOTONIC) - g->wall;
    g->state->wall[g->stage] += wall - g->child_wall;
    g->state->cpu[g->stage] += cpu - g->child_cpu;
    if (g->parent) { g->parent->child_wall += wall; g->parent->child_cpu += cpu; }
    else { g->state->total_wall = wall; g->state->total_cpu = cpu; }
    g->state->top = g->parent; g->state = NULL;
}
#define SP_SCOPE(stage) SP_GUARD sp_guard_ __attribute__((cleanup(sp_leave))); sp_enter(&sp_guard_, (stage))
#define SP_CALL(stage, expression) __extension__ ({ SP_SCOPE(stage); (expression); })
#endif
