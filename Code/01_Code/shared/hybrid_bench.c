#include "hybrid_bench.h"
#include "hybrid_support.h"
#include <errno.h>
#include <limits.h>
#include <math.h>
#include <stdint.h>
#include <time.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <unistd.h>
#ifdef __APPLE__
#include <sys/sysctl.h>
#endif
#include <openssl/evp.h>
#include <openssl/opensslv.h>

enum { SIGN, VERIFY, BAD_INNER, BAD_OUTER, ENCODE_INPUT, ENCODE_PQ,
       T_SIGN_M, Q_SIGN_M, T_VERIFY_M, Q_VERIFY_M, T_SIGN_T, Q_SIGN_T,
       T_VERIFY_T, Q_VERIFY_T, DECODE_SIG, OP_COUNT };
static const char *names[OP_COUNT] = {
    "sign", "verify", "verify_invalid_inner", "verify_invalid_outer", "encode_input", "encode_pq_input",
    "ecdsa.sign.message", "mldsa.sign.message", "ecdsa.verify.message", "mldsa.verify.message",
    "ecdsa.sign.representative", "mldsa.sign.representative", "ecdsa.verify.representative",
    "mldsa.verify.representative", "signature.decode"
};
static const char *metric_name(int op, int three) {
    return three && op == BAD_INNER ? "verify_invalid_ec" :
           three && op == BAD_OUTER ? "verify_invalid_pq" : names[op];
}
typedef struct { size_t key, round; double us; } RECORD;
typedef struct { RECORD *records; size_t len, cap; } SERIES;
typedef struct {
    const HS_SUITE *suite; HS_PUBLIC_KEY *pub; HS_SECRET_KEY *sec;
    HS_VIEW message; HS_BUFFER input, signature, bad_inner, bad_outer, t_raw, q_raw;
    HS_SIGNATURE_PARTS parts; size_t pk_bytes, pq_bytes;
} CASE;
typedef struct { CASE *item; int operation; size_t mode, key; } JOB;
static HS_VIEW context, app_id;
static uint32_t shuffle_state = 20261127;
static volatile size_t sink;
static double now_us(void) {
    struct timespec t; REQUIRE(clock_gettime(CLOCK_MONOTONIC, &t) == 0);
    return (double)t.tv_sec * 1000000.0 + (double)t.tv_nsec / 1000.0;
}
static void timestamp(char out[32]) {
    time_t now = time(NULL); struct tm utc;
    REQUIRE(gmtime_r(&now, &utc) != NULL);
    REQUIRE(strftime(out, 32, "%Y-%m-%dT%H:%M:%SZ", &utc) > 0);
}
static size_t setting(const char *name, size_t def, size_t min, size_t max) {
    const char *s = getenv(name); char *end = NULL; unsigned long n;
    if (!s) return def;
    if (!*s) goto bad;
    for (const char *p = s; *p; ++p) if (*p < '0' || *p > '9') goto bad;
    errno = 0; n = strtoul(s, &end, 10);
    if (!errno && end && !*end && n >= min && n <= max) return (size_t)n;
bad:
    fprintf(stderr, "%s must be an integer in [%zu, %zu]\n", name, min, max); exit(1);
}
static void shuffle(JOB *jobs, size_t n) {
    for (size_t i = n; i > 1; --i) {
        size_t j; JOB t;
        shuffle_state = shuffle_state * UINT32_C(1664525) + UINT32_C(1013904223);
        j = shuffle_state % i; t = jobs[i - 1]; jobs[i - 1] = jobs[j]; jobs[j] = t;
    }
}
static void add(SERIES *s, size_t key, size_t round, double us) {
    if (s->len == s->cap) {
        size_t cap = s->cap ? s->cap * 2 : 32;
        RECORD *next = realloc(s->records, cap * sizeof(*next)); REQUIRE(next != NULL);
        s->records = next; s->cap = cap;
    }
    s->records[s->len++] = (RECORD){ key, round, us };
}
static int cmp_double(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}
static void stats(const SERIES *s, double *mean, double *median, double *p95) {
    double *sorted = malloc(s->len * sizeof(*sorted)); REQUIRE(sorted != NULL && s->len);
    *mean = 0;
    for (size_t i = 0; i < s->len; ++i) { sorted[i] = s->records[i].us; *mean += sorted[i]; }
    *mean /= (double)s->len; qsort(sorted, s->len, sizeof(*sorted), cmp_double);
    *median = sorted[(size_t)ceil((double)s->len * .5) - 1];
    *p95 = sorted[(size_t)ceil((double)s->len * .95) - 1]; free(sorted);
}
static double median(const SERIES *s) {
    double mean, med, p95; stats(s, &mean, &med, &p95); return med;
}
static void json_string(FILE *f, const char *s) {
    fputc('"', f);
    for (const unsigned char *p = (const unsigned char *)s; *p; ++p) {
        if (*p == '"' || *p == '\\') { fputc('\\', f); fputc(*p, f); }
        else if (*p < 32) fprintf(f, "\\u%04x", *p);
        else fputc(*p, f);
    }
    fputc('"', f);
}
static void json_series(FILE *f, const SERIES *s) {
    double mean, med, p95; stats(s, &mean, &med, &p95);
    fprintf(f, "{\"mean_us\":%.6f,\"median_batch_mean_us\":%.6f,\"p95_batch_mean_us\":%.6f,\"samples\":[", mean, med, p95);
    for (size_t i = 0; i < s->len; ++i)
        fprintf(f, "%s{\"key_index\":%zu,\"round\":%zu,\"mean_us\":%.6f}", i ? "," : "",
                s->records[i].key, s->records[i].round, s->records[i].us);
    fputs("]}", f);
}
static void source_hashes(FILE *out) {
    const char *paths[] = { "01_实现代码/hybrid/common.c", "01_实现代码/hybrid/concat.c", "01_实现代码/hybrid/nested.c", "01_实现代码/hybrid/fused.c", "01_实现代码/hybrid/ec_schnorr.c",
                           "01_实现代码/hybrid/ec_internal.h", "01_实现代码/hybrid/internal.h", "01_实现代码/hybrid/hybrid.h", "01_实现代码/shared/hybrid_bench.c", "01_实现代码/shared/hybrid_bench.h",
                           "01_实现代码/shared/hybrid_support.h", "01_实现代码/apps/benchmark_components.c", "01_实现代码/apps/benchmark_compare.c", "01_实现代码/apps/benchmark_three.c", "Makefile" };
    fputs("  \"source_sha256\":{", out);
    for (size_t i = 0; i < sizeof(paths) / sizeof(*paths); ++i) {
        FILE *f = fopen(paths[i], "rb"); EVP_MD_CTX *ctx = EVP_MD_CTX_new();
        unsigned char buffer[8192], digest[32]; size_t n; unsigned int len = 0;
        REQUIRE(f != NULL && ctx != NULL); REQUIRE(EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) > 0);
        while ((n = fread(buffer, 1, sizeof(buffer), f)) > 0) REQUIRE(EVP_DigestUpdate(ctx, buffer, n) > 0);
        REQUIRE(!ferror(f)); REQUIRE(fclose(f) == 0);
        REQUIRE(EVP_DigestFinal_ex(ctx, digest, &len) > 0 && len == 32); EVP_MD_CTX_free(ctx);
        if (i) fputc(',', out);
        json_string(out, paths[i]); fputs(":\"", out);
        for (size_t j = 0; j < 32; ++j) fprintf(out, "%02x", digest[j]);
        fputc('"', out);
    }
    fputs("},\n", out);
}
static void clone(HS_BUFFER *out, const HS_BUFFER *in) {
    out->data = OPENSSL_malloc(in->len); REQUIRE(out->data != NULL);
    out->len = in->len; memcpy(out->data, in->data, in->len);
}
static void setup(CASE *x, const HS_SUITE *s, HS_VIEW message, int components) {
    HS_BUFFER pk = {0};
    memset(x, 0, sizeof(*x)); x->suite = s; x->message = message;
    REQUIRE(hs_keygen(s, &x->pub, &x->sec));
    REQUIRE(hs_encode_public_key(x->pub, &pk)); x->pk_bytes = pk.len; hs_buffer_free(&pk);
    REQUIRE(hs_encode_signing_input(x->pub, message, context, app_id, &x->input));
    REQUIRE(hs_sign(x->sec, x->pub, message, context, app_id, &x->signature));
    REQUIRE(hs_verify(x->pub, message, context, app_id, hs_buffer_view(&x->signature)));
    REQUIRE(hs_decode_signature(s, hs_buffer_view(&x->signature), &x->parts));
    x->pq_bytes = s == &HS_FUSED ? 64 : x->input.len + (!strcmp(hs_suite_mode(s), "nested") ? 72 : 0);
    clone(&x->bad_inner, &x->signature); x->bad_inner.data[8] ^= 1;
    clone(&x->bad_outer, &x->signature); x->bad_outer.data[12 + x->parts.traditional.len] ^= 1;
    REQUIRE(!hs_verify(x->pub, message, context, app_id, hs_buffer_view(&x->bad_inner)));
    REQUIRE(!hs_verify(x->pub, message, context, app_id, hs_buffer_view(&x->bad_outer)));
    if (components) {
        REQUIRE(hs_ecdsa_sign(x->sec, message, &x->t_raw));
        REQUIRE(hs_mldsa_sign(x->sec, message, &x->q_raw));
    }
}
static void cleanup(CASE *x) {
    hs_public_key_free(x->pub); hs_secret_key_free(x->sec);
    hs_buffer_free(&x->input); hs_buffer_free(&x->signature);
    hs_buffer_free(&x->bad_inner); hs_buffer_free(&x->bad_outer);
    hs_buffer_free(&x->t_raw); hs_buffer_free(&x->q_raw);
}
/* Free returned buffers inside the timed interval: bounded memory and no GC. */
static void operation(CASE *x, int op) {
    HS_BUFFER b = {0}; HS_SIGNATURE_PARTS parts; int ok = 0;
    HS_VIEW input = hs_buffer_view(&x->input);
    switch (op) {
    case SIGN: ok = hs_sign(x->sec, x->pub, x->message, context, app_id, &b); break;
    case VERIFY: ok = hs_verify(x->pub, x->message, context, app_id, hs_buffer_view(&x->signature)); break;
    case BAD_INNER: ok = !hs_verify(x->pub, x->message, context, app_id, hs_buffer_view(&x->bad_inner)); break;
    case BAD_OUTER: ok = !hs_verify(x->pub, x->message, context, app_id, hs_buffer_view(&x->bad_outer)); break;
    case ENCODE_INPUT: ok = hs_encode_signing_input(x->pub, x->message, context, app_id, &b); break;
    case ENCODE_PQ: ok = hs_encode_pq_input(x->suite, input, x->parts.traditional, &b); break;
    case T_SIGN_M: ok = hs_ecdsa_sign(x->sec, x->message, &b); break;
    case Q_SIGN_M: ok = hs_mldsa_sign(x->sec, x->message, &b); break;
    case T_VERIFY_M: ok = hs_ecdsa_verify(x->pub, x->message, hs_buffer_view(&x->t_raw)); break;
    case Q_VERIFY_M: ok = hs_mldsa_verify(x->pub, x->message, hs_buffer_view(&x->q_raw)); break;
    case T_SIGN_T: ok = hs_ecdsa_sign(x->sec, input, &b); break;
    case Q_SIGN_T: ok = hs_mldsa_sign(x->sec, input, &b); break;
    case T_VERIFY_T: ok = hs_ecdsa_verify(x->pub, input, x->parts.traditional); break;
    case Q_VERIFY_T: ok = hs_mldsa_verify(x->pub, input, x->parts.post_quantum); break;
    case DECODE_SIG: ok = hs_decode_signature(x->suite, hs_buffer_view(&x->signature), &parts); break;
    default: break;
    }
    REQUIRE(ok); sink = b.len + (size_t)ok; hs_buffer_free(&b);
    /* Invalid signatures may leave provider errors; bound the error queue. */
    if (op == BAD_INNER || op == BAD_OUTER) ERR_clear_error();
}
static double batch(CASE *x, int op, size_t count) {
    double begin = now_us();
    for (size_t i = 0; i < count; ++i) operation(x, op);
    return (now_us() - begin) / (double)count;
}
static double keygen_batch(const HS_SUITE *s, size_t count) {
    double begin = now_us();
    for (size_t i = 0; i < count; ++i) {
        HS_PUBLIC_KEY *p = NULL; HS_SECRET_KEY *k = NULL;
        REQUIRE(hs_keygen(s, &p, &k)); hs_public_key_free(p); hs_secret_key_free(k);
    }
    return (now_us() - begin) / (double)count;
}
int hs_run_benchmark(int comparison) {
    int three = comparison == 2;
    const HS_SUITE *suites[] = { three ? &HS_SCHNORR_CONCAT : &HS_CONCAT,
                               three ? &HS_SCHNORR_NESTED : &HS_NESTED, &HS_FUSED };
    const size_t sizes[] = { 0, 64, 1024, 16384, 65536, 1048576 };
    const int compare_ops[] = { SIGN, VERIFY, BAD_INNER, BAD_OUTER, ENCODE_INPUT, ENCODE_PQ };
    const int three_ops[] = { SIGN, VERIFY, BAD_INNER, BAD_OUTER, ENCODE_INPUT };
    const int profile_ops[] = { T_SIGN_M, Q_SIGN_M, T_VERIFY_M, Q_VERIFY_M, T_SIGN_T, Q_SIGN_T,
                                T_VERIFY_T, Q_VERIFY_T, SIGN, VERIFY, ENCODE_INPUT, DECODE_SIG };
    size_t samples = setting("HYBRID_BENCH_SAMPLES", 25, 5, 10000);
    size_t batch_size = setting("HYBRID_BENCH_BATCH", 10, 1, 10000);
    size_t encode_batch_size = batch_size < 1000 ? 1000 : batch_size;
    size_t keys = setting("HYBRID_BENCH_KEYS", comparison ? 3 : 1, 1, 100);
    size_t modes = three ? 3 : comparison ? 2 : 1, op_count = three ? 5 : comparison ? 6 : 12;
    const int *ops = three ? three_ops : comparison ? compare_ops : profile_ops;
    size_t jobs_count = modes * keys * op_count;
    JOB *jobs = calloc(jobs_count, sizeof(*jobs)); CASE *cases = calloc(modes * keys, sizeof(*cases));
    SERIES keygen[3] = {{0}, {0}, {0}}; struct utsname system_info;
    FILE *json, *md; char start[32], finish[32], cpu[256] = "unknown";
    const char *json_path = three ? "03_实验结果/hybrid/three_mode_benchmark.json" : comparison ? "03_实验结果/hybrid/concat_nested_benchmark.json" : "03_实验结果/hybrid/concat_benchmark.json";
    const char *md_path = three ? "03_实验结果/hybrid/三模式基准结果.md" : comparison ? "03_实验结果/hybrid/拼接与嵌套基准结果.md" : "03_实验结果/hybrid/首次基准结果.md";
    context = TEXT("benchmark"); app_id = TEXT("hybrid-review");
    REQUIRE(jobs != NULL && cases != NULL); REQUIRE(uname(&system_info) == 0);
#ifdef __APPLE__
    { size_t len = sizeof(cpu); if (sysctlbyname("machdep.cpu.brand_string", cpu, &len, NULL, 0)) strcpy(cpu, "unknown"); }
#else
    { FILE *f = fopen("/proc/cpuinfo", "r"); char line[512];
      if (f) { while (fgets(line, sizeof(line), f)) if (!strncmp(line, "model name", 10)) {
          char *p = strchr(line, ':'); if (p) { snprintf(cpu, sizeof(cpu), "%.255s", p + 2); cpu[strcspn(cpu, "\n")] = 0; } break;
      } fclose(f); } }
#endif
    timestamp(start);
    REQUIRE(mkdir("03_实验结果/hybrid", 0755) == 0 || errno == EEXIST);
    json = fopen(json_path, "w"); md = fopen(md_path, "w"); REQUIRE(json != NULL && md != NULL);
    fputs("{\n  \"language\":\"C11\",\n  \"timestamp_utc\":", json); json_string(json, start);
    fputs(",\n  \"environment\":{\"openssl\":", json); json_string(json, OpenSSL_version(OPENSSL_VERSION));
    fputs(",\"compiler\":", json); json_string(json, __VERSION__);
    fputs(",\"openssl_build_cflags\":", json); json_string(json, OpenSSL_version(OPENSSL_CFLAGS));
    fputs(",\"platform\":", json); json_string(json, system_info.sysname);
    fputs(",\"arch\":", json); json_string(json, system_info.machine);
    fputs(",\"os_release\":", json); json_string(json, system_info.release);
    fputs(",\"cpu_model\":", json); json_string(json, cpu);
    fprintf(json, ",\"logical_cpus\":%ld},\n", sysconf(_SC_NPROCESSORS_ONLN));
    fprintf(json, "  \"methodology\":{\"samples_per_key\":%zu,\"batch_size\":%zu,\"input_encode_batch_size\":%zu,\"keys_per_mode_per_size\":%zu,"
                  "\"warmup_per_key_per_operation\":15,\"shuffle_seed\":20261127,"
                  "\"execution\":\"single process, synchronous serial execution\","
                  "\"ordering\":\"mode, key and operation shuffled and interleaved in every round\","
                  "\"quantiles\":\"nearest rank of per-batch means pooled across keys, not single-operation tail latency\","
                  "\"memory\":\"output allocations and frees included in timed intervals\","
                  "\"message\":\"0x5a repeated message_bytes times\","
                  "\"key_loading\":\"public validation, canonical SPKI caching and private-key loading outside sign/verify timing\","
                  "\"key_usage\":\"independent keys per mode/size; component profiles reuse temporary concat keys only in this isolated experiment\","
                  "\"excludes\":[\"key import\",\"certificates\",\"network\",\"disk I/O\",\"parallel workers\"]},\n", samples, batch_size, encode_batch_size, keys);
    source_hashes(json);
    if (three) fputs("  \"comparison_profile\":\"EC-Schnorr-P256-SHAKE256 and ML-DSA-44; fused Silithium-DGR external-mu local encoding profile\",\n"
                     "  \"preparation\":\"compressed EC public point cached for all Schnorr suites; fused combined-key hash tr cached at key preparation; complete message still hashed for every mu\",\n", json);
    for (size_t mode = 0; mode < modes; ++mode) (void)keygen_batch(suites[mode], 5);
    for (size_t round = 0; round < samples; ++round) {
        JOB order[3] = {{0}};
        for (size_t mode = 0; mode < modes; ++mode) order[mode].mode = mode;
        shuffle(order, modes);
        for (size_t i = 0; i < modes; ++i) {
            size_t mode = order[i].mode; add(&keygen[mode], 0, round, keygen_batch(suites[mode], 2));
        }
    }
    fputs("  \"key_generation\":{", json);
    for (size_t mode = 0; mode < modes; ++mode) {
        if (mode) fputc(',', json);
        json_string(json, hs_suite_mode(suites[mode])); fputc(':', json); json_series(json, &keygen[mode]);
    }
    fputs("},\n  \"keygen_batch_size\":2,\n  \"results\":[\n", json);
    fprintf(md, "# %s（C 版）\n\n开始：%s。环境：%s / %s，%s。\n\n"
                "每个尺寸、每种模式 %zu 组独立密钥，每组 %zu 批，每批 %zu 次，预热 15 次。"
                "表中单位为微秒，数值为批均单次耗时的中位数。原始 JSON 保存批样本、密钥序号、轮次、均值、P95 和源码 SHA-256。\n\n",
                three ? "同组件三模式基准结果" : comparison ? "拼接与嵌套基准结果" : "拼接及组件基准结果", start, cpu, system_info.machine,
                OpenSSL_version(OPENSSL_VERSION), keys, samples, batch_size);
    fprintf(md, "输入编码项目单独采用每批 %zu 次，以减少计时分辨率对短操作的影响；其余项目使用上面的批次数。\n\n", encode_batch_size);
    if (three) fputs("本轮主对照使用 EC-Schnorr-P256 / SHAKE256 与 ML-DSA-44，三种模式各自生成独立密钥。"
                     "融合采用 Silithium-DGR 论文版的外部 mu 构造及本项目的固定编码，详见《融合模式说明.md》。"
                     "不与旧 ECDSA 结果混合排名。\n\n"
                     "| M 字节 | 拼接签名 | 嵌套签名 | 融合签名 | 拼接验签 | 嵌套验签 | 融合验签 |\n"
                     "| --- | --- | --- | --- | --- | --- | --- |\n", md);
    else if (comparison) fputs("| M 字节 | 拼接签名 | 嵌套签名 | 拼接验签 | 嵌套验签 |\n| --- | --- | --- | --- | --- |\n", md);
    else fputs("| M 字节 | T 字节 | ECDSA 签 M | ML-DSA 签 M | 拼接签名 | 拼接验签 |\n| --- | --- | --- | --- | --- | --- |\n", md);
    double medians[6][3][OP_COUNT] = {{{0}}};
    size_t t_bytes[6] = {0};
    for (size_t size_index = 0; size_index < 6; ++size_index) {
        size_t bytes = sizes[size_index], job_index = 0;
        unsigned char *message = OPENSSL_malloc(bytes ? bytes : 1); SERIES timings[3][OP_COUNT] = {{{0}}};
        REQUIRE(message != NULL); memset(message, 0x5a, bytes);
        for (size_t mode = 0; mode < modes; ++mode) for (size_t key = 0; key < keys; ++key) {
            CASE *x = &cases[mode * keys + key]; setup(x, suites[mode], hs_view(message, bytes), !comparison);
            for (size_t j = 0; j < op_count; ++j) {
                (void)batch(x, ops[j], 15);
                jobs[job_index++] = (JOB){ x, ops[j], mode, key };
            }
        }
        for (size_t round = 0; round < samples; ++round) {
            shuffle(jobs, jobs_count);
            for (size_t j = 0; j < jobs_count; ++j) {
                JOB *job = &jobs[j];
                add(&timings[job->mode][job->operation], job->key, round,
                    batch(job->item, job->operation, job->operation == ENCODE_INPUT ? encode_batch_size : batch_size));
            }
        }
        fprintf(json, "%s    {\"message_bytes\":%zu,\"modes\":{", size_index ? ",\n" : "", bytes);
        for (size_t mode = 0; mode < modes; ++mode) {
            CASE *x = &cases[mode * keys];
            if (mode) fputc(',', json);
            json_string(json, hs_suite_mode(suites[mode]));
            fputs(":{\"suite\":", json); json_string(json, hs_suite_name(suites[mode]));
            fprintf(json, ",\"suite_id\":%u,\"byte_sizes\":{\"%s\":%zu,\"post_quantum_input\":%zu,"
                          "\"public_key_spki_bundle\":%zu,\"hybrid_signature\":%zu},\"timings\":{",
                          hs_suite_id(suites[mode]), three ? "representative" : "traditional_input",
                          x->input.len, x->pq_bytes, x->pk_bytes, x->signature.len);
            for (size_t j = 0; j < op_count; ++j) {
                int op = ops[j]; if (j) fputc(',', json);
                json_string(json, metric_name(op, three)); fputc(':', json); json_series(json, &timings[mode][op]);
                medians[size_index][mode][op] = median(&timings[mode][op]); free(timings[mode][op].records);
            }
            fputs("}}", json);
        }
        fputs("}}", json); t_bytes[size_index] = cases[0].input.len;
        if (three) fprintf(md, "| %zu | %.2f | %.2f | %.2f | %.2f | %.2f | %.2f |\n", bytes,
            medians[size_index][0][SIGN], medians[size_index][1][SIGN], medians[size_index][2][SIGN],
            medians[size_index][0][VERIFY], medians[size_index][1][VERIFY], medians[size_index][2][VERIFY]);
        else if (comparison) fprintf(md, "| %zu | %.2f | %.2f | %.2f | %.2f |\n", bytes,
            medians[size_index][0][SIGN], medians[size_index][1][SIGN], medians[size_index][0][VERIFY], medians[size_index][1][VERIFY]);
        else fprintf(md, "| %zu | %zu | %.2f | %.2f | %.2f | %.2f |\n", bytes, t_bytes[size_index],
            medians[size_index][0][T_SIGN_M], medians[size_index][0][Q_SIGN_M], medians[size_index][0][SIGN], medians[size_index][0][VERIFY]);
        for (size_t i = 0; i < modes * keys; ++i) cleanup(&cases[i]);
        OPENSSL_free(message); printf("Completed message_bytes=%zu\n", bytes); fflush(stdout);
    }
    timestamp(finish); fputs("\n  ],\n  \"completed_utc\":", json); json_string(json, finish); fputs("\n}\n", json);
    if (three) {
        fputs("\n| M 字节 | 拼接构造 T | 嵌套构造 T | 融合构造 T | 拼接拒绝坏 EC | 嵌套拒绝坏 EC | 融合拒绝坏 EC |\n"
              "| --- | --- | --- | --- | --- | --- | --- |\n", md);
        for (size_t i = 0; i < 6; ++i) fprintf(md, "| %zu | %.2f | %.2f | %.2f | %.2f | %.2f | %.2f |\n", sizes[i],
            medians[i][0][ENCODE_INPUT], medians[i][1][ENCODE_INPUT], medians[i][2][ENCODE_INPUT],
            medians[i][0][BAD_INNER], medians[i][1][BAD_INNER], medians[i][2][BAD_INNER]);
        fputs("\n| M 字节 | 拼接拒绝坏 PQ | 嵌套拒绝坏 PQ | 融合拒绝坏 PQ |\n| --- | --- | --- | --- |\n", md);
        for (size_t i = 0; i < 6; ++i) fprintf(md, "| %zu | %.2f | %.2f | %.2f |\n", sizes[i],
            medians[i][0][BAD_OUTER], medians[i][1][BAD_OUTER], medians[i][2][BAD_OUTER]);
    } else if (comparison) {
        fputs("\n| M 字节 | T 字节 | 嵌套 PQ 输入字节 | 拼接构造 T | 嵌套构造 T | 嵌套构造外层输入 |\n| --- | --- | --- | --- | --- | --- |\n", md);
        for (size_t i = 0; i < 6; ++i) fprintf(md, "| %zu | %zu | %zu | %.2f | %.2f | %.2f |\n", sizes[i], t_bytes[i], t_bytes[i] + 72,
            medians[i][0][ENCODE_INPUT], medians[i][1][ENCODE_INPUT], medians[i][1][ENCODE_PQ]);
        fputs("\n| M 字节 | 拼接拒绝坏内层 | 嵌套拒绝坏内层 | 拼接拒绝坏外层 | 嵌套拒绝坏外层 |\n| --- | --- | --- | --- | --- |\n", md);
        for (size_t i = 0; i < 6; ++i) fprintf(md, "| %zu | %.2f | %.2f | %.2f | %.2f |\n", sizes[i],
            medians[i][0][BAD_INNER], medians[i][1][BAD_INNER], medians[i][0][BAD_OUTER], medians[i][1][BAD_OUTER]);
    } else {
        fputs("\n| M 字节 | 构造 T | ECDSA 签 T | ML-DSA 签 T | ECDSA 验 T | ML-DSA 验 T | 签名解析 |\n| --- | --- | --- | --- | --- | --- | --- |\n", md);
        for (size_t i = 0; i < 6; ++i) fprintf(md, "| %zu | %.2f | %.2f | %.2f | %.2f | %.2f | %.2f |\n", sizes[i],
            medians[i][0][ENCODE_INPUT], medians[i][0][T_SIGN_T], medians[i][0][Q_SIGN_T],
            medians[i][0][T_VERIFY_T], medians[i][0][Q_VERIFY_T], medians[i][0][DECODE_SIG]);
    }
    if (three) fputs("\n原始签名载荷：拼接 / 嵌套 2484 字节，融合 2452 字节；本地封装后分别为 2496、2496、2464 字节。"
                     "三模式 SPKI 组合公钥均为 1437 字节。融合省去独立的 32 字节 Schnorr 挑战字段。"
                     "融合传给 ML-DSA 的外部 mu 为 64 字节，但计算 mu 仍完整读取 T；这不是只对 64 字节消息提供保护。\n\n"
                     "三模式均为串行实现。拼接的两次签名可以独立计算；嵌套签名有先后依赖；融合按指定构造执行。"
                     "未测并行。融合验签先恢复 R，再计算 mu 和验证 ML-DSA，没有独立 EC 验签成功后提前接受的分支。\n\n", md);
    else fputs("\n完整签名 2496 字节；SPKI 组合公钥 1437 字节。嵌套外层输入比 T 多 72 字节。"
               "签名与格式合法的验签始终顺序执行两个原生组件。\n\n", md);
    for (size_t mode = 0; mode < modes; ++mode) {
        fprintf(md, "%s KeyGen：%.2f 微秒（批均值中位数，每批 2 次，包含对象释放）。\n\n", hs_suite_mode(suites[mode]), median(&keygen[mode]));
        free(keygen[mode].records);
    }
    fprintf(md, "结束：%s。\n\n", finish);
    fputs("C 版计时包含输出内存分配与释放；无垃圾回收。完整接口包含输入编码、签名封装/解析和签名时的密钥关联检查。"
          "私钥、公钥导入与校验、证书、网络、磁盘不在签验计时内。失败路径保留合法封装并按各自构造验证。\n\n"
          "这是单机、单进程的初步测量；P95 针对批均值，不代表单次操作尾延迟。未测并行、能耗、算法峰值内存或进程间置信区间。"
          "组件剖析中仅在隔离实验内复用临时密钥；单签处理 M，代表输入剖析处理 T。不能通过中位数相减精确推算组合开销，"
          "也不能把与历史 JS 结果的差异全归因于组合模式。功能测试不替代安全证明。\n", md);
    { int json_error = ferror(json), md_error = ferror(md);
      int json_close = fclose(json), md_close = fclose(md);
      REQUIRE(!json_error && !md_error && json_close == 0 && md_close == 0); }
    free(jobs); free(cases); printf("Saved %s and %s\n", json_path, md_path); return 0;
}
