#include "internal.h"
const HS_SUITE HS_CONCAT = {
    0x00010001u, "HSC1-ECDSA-P256-SHA256-P1363-MLDSA44-DIRECT",
    "concat", "HybridConcat", 0, 0
};
const HS_SUITE HS_SCHNORR_CONCAT = {
    0x00020001u, "HSC1-SCHNORR-P256-SHAKE256-MLDSA44-DIRECT",
    "concat", "HybridConcat", 0, 1
};
