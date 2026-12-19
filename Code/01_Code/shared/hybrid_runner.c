#include "hybrid_runner.h"
#include "experiment_matrix.h"
#include <errno.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <time.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>

static size_t checks;
static volatile size_t sink;
static const size_t sizes[] = {0, 64, 1024, 16384, 65536, 1048576};
static void require(int ok, const char *what) {
    if (!ok) { fprintf(stderr, "FAIL: %s (%s)\n", what, mx_error()); exit(1); }
}
static void check(int ok, const char *what) { require(ok, what); ++checks; }
static double now(clockid_t clock) {
    struct timespec t; require(clock_gettime(clock, &t) == 0, "clock_gettime");
    return (double)t.tv_sec * 1e6 + (double)t.tv_nsec / 1e3;
}
static size_t setting(const char *name, size_t def, size_t lo, size_t hi) {
    const char *s = getenv(name); char *end; unsigned long n;
    if (!s) return def;
    require(*s != 0, "empty benchmark setting");
    for (const char *p = s; *p; ++p) require(*p >= '0' && *p <= '9', "benchmark setting must be numeric");
    errno = 0; n = strtoul(s, &end, 10);
    require(!errno && !*end && n >= lo && n <= hi, "benchmark setting out of range");
    return (size_t)n;
}
static void timestamp(char out[32]) {
    time_t t = time(NULL); struct tm utc;
    require(gmtime_r(&t, &utc) != NULL, "UTC time");
    require(strftime(out, 32, "%Y-%m-%dT%H:%M:%SZ", &utc) != 0, "format time");
}
static void string(FILE *f, const char *s) {
    fputc('"', f);
    for (const unsigned char *p = (const unsigned char *)s; *p; ++p) {
        if (*p == '"' || *p == '\\') fputc('\\', f);
        if (*p < 32) fprintf(f, "\\u%04x", *p); else fputc(*p, f);
    }
    fputc('"', f);
}
static FILE *output(const char *dir, const char *name) {
    char path[4096]; int n = snprintf(path, sizeof(path), "%s.%s", dir, name);
    require(n > 0 && (size_t)n < sizeof(path), "output path");
    FILE *f = fopen(path, "wb"); require(f != NULL, "open output"); return f;
}
static void save(const char *dir, const char *name, HS_VIEW data) {
    FILE *f = output(dir, name);
    require(fwrite(data.data, 1, data.len, f) == data.len, "write public vector");
    require(fclose(f) == 0, "close public vector");
}
static int compare(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b; return (x > y) - (x < y);
}
static void series(FILE *f, const double *wall, const double *cpu, size_t keys, size_t rounds) {
    size_t count = keys * rounds; double sum = 0, csum = 0;
    double *sorted = malloc(count * sizeof(*sorted)); require(sorted != NULL, "statistics memory");
    for (size_t i = 0; i < count; ++i) { sorted[i] = wall[i]; sum += wall[i]; csum += cpu[i]; }
    qsort(sorted, count, sizeof(*sorted), compare);
    fprintf(f, "{\"mean_us\":%.6f,\"median_batch_mean_us\":%.6f,\"p95_batch_mean_us\":%.6f,\"cpu_mean_us\":%.6f,\"samples\":[",
            sum / count, sorted[(count + 1) / 2 - 1], sorted[(size_t)ceil(.95 * count) - 1], csum / count);
    for (size_t k = 0; k < keys; ++k) for (size_t r = 0; r < rounds; ++r) {
        size_t i = k * rounds + r;
        fprintf(f, "%s{\"key_index\":%zu,\"round\":%zu,\"mean_us\":%.6f,\"cpu_us\":%.6f}", i ? "," : "", k, r, wall[i], cpu[i]);
    }
    fputs("]}", f); free(sorted);
}
static void source_hashes(FILE *f) {
    static const char *paths[] = {
        "01_实现代码/apps/benchmark_compare.c",
        "01_实现代码/apps/benchmark_components.c",
        "01_实现代码/apps/benchmark_matrix.c",
        "01_实现代码/apps/benchmark_three.c",
        "01_实现代码/apps/demo_fused.c",
        "01_实现代码/apps/demo_hybrid.c",
        "01_实现代码/apps/hybrid_pair.c",
        "01_实现代码/hybrid/common.c",
        "01_实现代码/hybrid/concat.c",
        "01_实现代码/hybrid/ec_internal.h",
        "01_实现代码/hybrid/ec_schnorr.c",
        "01_实现代码/hybrid/experiment_matrix.c",
        "01_实现代码/hybrid/experiment_matrix.h",
        "01_实现代码/hybrid/fused.c",
        "01_实现代码/hybrid/hybrid.h",
        "01_实现代码/hybrid/internal.h",
        "01_实现代码/hybrid/nested.c",
        "01_实现代码/shared/hybrid_bench.c",
        "01_实现代码/shared/hybrid_bench.h",
        "01_实现代码/shared/hybrid_runner.c",
        "01_实现代码/shared/hybrid_runner.h",
        "01_实现代码/shared/hybrid_support.h",
        "01_实现代码/vendor/falcon/codec.c",
        "01_实现代码/vendor/falcon/common.c",
        "01_实现代码/vendor/falcon/config.h",
        "01_实现代码/vendor/falcon/falcon.c",
        "01_实现代码/vendor/falcon/falcon.h",
        "01_实现代码/vendor/falcon/fft.c",
        "01_实现代码/vendor/falcon/fpr.c",
        "01_实现代码/vendor/falcon/fpr.h",
        "01_实现代码/vendor/falcon/inner.h",
        "01_实现代码/vendor/falcon/keygen.c",
        "01_实现代码/vendor/falcon/rng.c",
        "01_实现代码/vendor/falcon/shake.c",
        "01_实现代码/vendor/falcon/sign.c",
        "01_实现代码/vendor/falcon/vrfy.c",
        "Makefile"
    };
    fputs("\"source_sha256\":{", f);
    for (size_t i = 0; i < sizeof(paths) / sizeof(*paths); ++i) {
        FILE *in = fopen(paths[i], "rb"); EVP_MD_CTX *ctx = EVP_MD_CTX_new();
        unsigned char buffer[8192], hash[32]; unsigned int len; size_t n;
        require(in && ctx, "open source for fingerprint");
        require(EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) > 0, "hash init");
        while ((n = fread(buffer, 1, sizeof(buffer), in))) require(EVP_DigestUpdate(ctx, buffer, n) > 0, "hash source");
        require(!ferror(in) && fclose(in) == 0, "read source");
        require(EVP_DigestFinal_ex(ctx, hash, &len) > 0 && len == 32, "source hash"); EVP_MD_CTX_free(ctx);
        if (i) fputc(',', f); string(f, paths[i]); fputs(":\"", f);
        for (size_t j = 0; j < 32; ++j) fprintf(f, "%02x", hash[j]); fputc('"', f);
    }
    fputs("}", f);
}
static void functional(const MX_CASE *s, const MX_KEY *key, const MX_KEY *receiver,
                       HS_VIEW m, HS_VIEW ctx, HS_VIEW app, const HS_BUFFER *sig,
                       HS_BUFFER *bad_t, HS_BUFFER *bad_q) {
    HS_SIGNATURE_PARTS parts; HS_BUFFER second = {0}, mixed = {0};
    check(mx_decode_signature(s, hs_buffer_view(sig), &parts), "signature framing");
    check(mx_verify(receiver, m, ctx, app, hs_buffer_view(sig)), "public-only verification");
    check(!mx_verify(receiver, hs_view("changed", 7), ctx, app, hs_buffer_view(sig)), "changed message rejected");
    check(!mx_verify(receiver, m, hs_view("changed", 7), app, hs_buffer_view(sig)), "changed context rejected");
    check(!mx_verify(receiver, m, ctx, hs_view("changed", 7), hs_buffer_view(sig)), "changed appID rejected");
    check(!mx_verify(receiver, m, ctx, app, hs_view(sig->data, sig->len - 1)), "truncation rejected");
    bad_t->data = OPENSSL_memdup(sig->data, sig->len); bad_t->len = sig->len;
    bad_q->data = OPENSSL_memdup(sig->data, sig->len); bad_q->len = sig->len;
    require(bad_t->data && bad_q->data, "negative samples");
    bad_t->data[8] ^= 1; bad_q->data[12 + parts.traditional.len] ^= 1;
    check(!mx_verify(receiver, m, ctx, app, hs_buffer_view(bad_t)), "changed traditional component rejected");
    check(!mx_verify(receiver, m, ctx, app, hs_buffer_view(bad_q)), "changed PQ component rejected");
    require(mx_sign(key, m, ctx, app, &second), "second authentic signature");
    mixed.data = OPENSSL_memdup(sig->data, sig->len); mixed.len = sig->len; require(mixed.data != NULL, "mixed sample");
    memcpy(mixed.data + 8, second.data + 8, parts.traditional.len);
    check(mx_verify(receiver, m, ctx, app, hs_buffer_view(&mixed)) == (s->mode == 0), "authentic component recombination property");
    hs_buffer_free(&second); hs_buffer_free(&mixed);
}

int hybrid_run_case(unsigned pair, unsigned mode, int argc, char **argv) {
    if (argc != 2 || pair > 5 || mode > 3 || (mode == 3 && pair != 0)) {
        fprintf(stderr, "Usage: %s OUTPUT_PREFIX\n", argv[0]); return 2;
    }
    const MX_CASE *s = mx_case(pair, mode); const char *dir = argv[1];
    size_t keys = setting("HYBRID_BENCH_KEYS", 3, 1, 100);
    size_t rounds = setting("HYBRID_BENCH_SAMPLES", 25, 5, 10000);
    size_t batch = setting("HYBRID_BENCH_BATCH", 10, 1, 10000), count = keys * rounds;
    MX_KEY **key = calloc(keys, sizeof(*key)), **receiver = calloc(keys, sizeof(*receiver));
    HS_BUFFER *public = calloc(keys, sizeof(*public));
    double *kw = calloc(keys, sizeof(*kw)), *kc = calloc(keys, sizeof(*kc));
    require(key && receiver && public && kw && kc && s && s->available, "case initialization");
    char start[32], finish[32]; struct utsname system;
    timestamp(start); require(uname(&system) == 0, "system information");
    FILE *out = output(dir, "result.json");
    fprintf(out, "{\"pair\":\"%c\",\"mode\":", 'A' + (int)pair); string(out, s->mode_name);
    fputs(",\"algorithms\":", out); string(out, s->pair_name);
    fputs(",\"construction\":", out); string(out, s->construction);
    fputs(",\"source\":", out); string(out, s->source);
    fputs(",\"source_locator\":", out); string(out, mode == 2 ? (pair < 2 ? "Section 6.1, Figure 7; Table 1, Section 7.2" : pair == 2 ? "Section 5.2, Theorem 7, Figure 10" : pair == 3 ? "Section IV-B" : pair == 4 ? "Section 5.2, Corollary 2, Figure 10" : "Section 5.1, Figure 6") : mode == 3 ? "Appendix B (weak nesting)" : mode == 1 ? "Section 4.2 (strong nesting), Section 4.4 (labels)" : "Section 4.1 (concatenation), Section 4.4 (labels)");
    fputs(",\"started_utc\":", out); string(out, start);
    fputs(",\"openssl\":", out); string(out, OpenSSL_version(OPENSSL_VERSION));
    fputs(",\"compiler\":", out); string(out, __VERSION__);
    fputs(",\"platform\":", out); string(out, system.sysname);
    fputs(",\"arch\":", out); string(out, system.machine);
    fprintf(out, ",\"methodology\":{\"keys_per_case\":%zu,\"samples_per_key\":%zu,\"batch_size\":%zu,\"warmup_rounds\":5,\"process\":\"fresh executable per case; all cases launched sequentially\",\"timing\":\"wall CLOCK_MONOTONIC and process CPU; output allocation/free included\",\"keygen\":\"one sample per independent key; outside warmup/signing\",\"order\":\"key and size order fixed; operations rotate per key/round\",\"rss\":\"whole-process lifetime peak across all sizes, setup and warmup; not algorithm workspace\"},", keys, rounds, batch);
    source_hashes(out); fputs(",\"key_generation\":", out);
    for (size_t k = 0; k < keys; ++k) {
        double w = now(CLOCK_MONOTONIC), c = now(CLOCK_PROCESS_CPUTIME_ID);
        require(mx_keygen(s, &key[k]), "key generation");
        kc[k] = now(CLOCK_PROCESS_CPUTIME_ID) - c; kw[k] = now(CLOCK_MONOTONIC) - w;
        require(mx_public_encode(key[k], &public[k]), "encode public key");
        require(mx_public_decode(s, hs_buffer_view(&public[k]), &receiver[k]), "public-only receiver");
    }
    series(out, kw, kc, keys, 1); fputs(",\"results\":[", out);
    for (size_t z = 0; z < sizeof(sizes) / sizeof(*sizes); ++z) {
        unsigned char *message = OPENSSL_malloc(sizes[z] ? sizes[z] : 1);
        double *wall = calloc(4 * count, sizeof(*wall)), *cpu = calloc(4 * count, sizeof(*cpu));
        size_t signature_bytes = 0; require(message && wall && cpu, "measurement memory");
        memset(message, 0x5a, sizes[z]); HS_VIEW m = hs_view(message, sizes[z]);
        HS_VIEW ctx = hs_view("benchmark", 9), app = hs_view("hybrid-review", 13);
        for (size_t k = 0; k < keys; ++k) {
            HS_BUFFER sig = {0}, bad_t = {0}, bad_q = {0};
            require(mx_sign(key[k], m, ctx, app, &sig), "initial signature"); signature_bytes = sig.len;
            functional(s, key[k], receiver[k], m, ctx, app, &sig, &bad_t, &bad_q);
            if (z == 2 && k == 0) {
                HS_BUFFER t = {0}; require(mx_input(receiver[k], m, ctx, app, &t), "public transcript");
                save(dir, "public_key.bin", hs_buffer_view(&public[k])); save(dir, "signature.bin", hs_buffer_view(&sig));
                save(dir, "message.bin", m); save(dir, "transcript.bin", hs_buffer_view(&t)); hs_buffer_free(&t);
            }
            for (size_t r = 0; r < rounds + 5; ++r) for (size_t j = 0; j < 4; ++j) {
                size_t op = (j + r + k) % 4; double w = now(CLOCK_MONOTONIC), c = now(CLOCK_PROCESS_CPUTIME_ID);
                for (size_t b = 0; b < (r < 5 ? 1 : batch); ++b) {
                    if (op == 0) {
                        HS_BUFFER tmp = {0}; require(mx_sign(key[k], m, ctx, app, &tmp), "timed signing");
                        sink = tmp.len; hs_buffer_free(&tmp);
                    } else {
                        const HS_BUFFER *v = op == 1 ? &sig : op == 2 ? &bad_t : &bad_q;
                        int ok = mx_verify(receiver[k], m, ctx, app, hs_buffer_view(v));
                        require(ok == (op == 1), "timed verification result"); sink = (size_t)ok;
                    }
                }
                double cu = now(CLOCK_PROCESS_CPUTIME_ID) - c, wu = now(CLOCK_MONOTONIC) - w;
                if (r >= 5) { size_t i = op * count + k * rounds + r - 5; wall[i] = wu / batch; cpu[i] = cu / batch; }
            }
            hs_buffer_free(&sig); hs_buffer_free(&bad_t); hs_buffer_free(&bad_q);
        }
        fprintf(out, "%s{\"message_bytes\":%zu,\"public_key_bytes\":%zu,\"signature_bytes\":%zu,\"timings\":{", z ? "," : "", sizes[z], public[0].len, signature_bytes);
        static const char *names[] = {"sign", "verify", "reject_changed_traditional", "reject_changed_pq"};
        for (size_t op = 0; op < 4; ++op) { if (op) fputc(',', out); string(out, names[op]); fputc(':', out); series(out, wall + op * count, cpu + op * count, keys, rounds); }
        fputs("}}", out); require(fflush(out) == 0, "flush measurement");
        printf("PASS: %c/%s message=%zu signature=%zu public-key=%zu\n", 'A' + (int)pair, s->mode_name, sizes[z], signature_bytes, public[0].len);
        free(wall); free(cpu); OPENSSL_free(message);
    }
    struct rusage usage; require(getrusage(RUSAGE_SELF, &usage) == 0, "peak RSS");
#ifdef __APPLE__
    uint64_t rss = (uint64_t)usage.ru_maxrss;
#else
    uint64_t rss = (uint64_t)usage.ru_maxrss * 1024;
#endif
    timestamp(finish); fprintf(out, "],\"checks_passed\":%zu,\"process_peak_rss_bytes\":%llu,\"completed_utc\":", checks, (unsigned long long)rss);
    string(out, finish); fputs("}\n", out); require(fclose(out) == 0, "close JSON");
    for (size_t k = 0; k < keys; ++k) { mx_key_free(key[k]); mx_key_free(receiver[k]); hs_buffer_free(&public[k]); }
    free(key); free(receiver); free(public); free(kw); free(kc);
    printf("PASS: %c/%s; %zu functional checks; six message sizes; source=%s\n", 'A' + (int)pair, s->mode_name, checks, s->source);
    return 0;
}
