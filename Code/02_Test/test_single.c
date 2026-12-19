#include "single_support.h"
#include "internal.h"
#include "ec_internal.h"
#include <openssl/ecdsa.h>
#include <openssl/core_names.h>
#include <openssl/obj_mac.h>
#include <openssl/x509.h>
static size_t checks;
#define CHECK(x) do { REQUIRE(x); ++checks; } while(0)
/* Public NIST example values, independent of this provider's output:
 * SHA256.pdf ("abc" and the 56-byte two-block example),
 * SHAKE256_Msg0.pdf and SHAKE256_Msg1600.pdf (first 32/64 output bytes),
 * AES_CTR.pdf (AES-256, four blocks, SP 800-38A F.5.5/F.5.6).
 * https://csrc.nist.gov/projects/cryptographic-standards-and-guidelines/example-values
 * These are local primitive regression KATs, not CAVP validation. No test
 * randomness or deterministic signature setting enters the signing code.
 */
static void kat_hex(const char *hex, unsigned char *out, size_t n) {
    CHECK(strlen(hex)==2*n);
    for(size_t i=0;i<n;++i) {
        int a=OPENSSL_hexchar2int((unsigned char)hex[2*i]);
        int b=OPENSSL_hexchar2int((unsigned char)hex[2*i+1]);
        CHECK(a>=0&&b>=0); out[i]=(unsigned char)((a<<4)|b);
    }
}
static void test_nist_primitive_kats(void) {
    static const char *sha_msg[]={"abc","abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"};
    static const char *sha_expected[]={
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"};
    static const char *shake_expected[]={
        "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
        "d75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be",
        "cd8a920ed141aa0407a22d59288652e9d9f1a7ee0c1e7c1ca699424da84a904d"
        "2d700caae7396ece96604440577da4f3aa22aeb8857f961c4cd8e06f0ae6610b"};
    unsigned char got[80],expected[64],a3[200]; size_t n=0;
    for(size_t i=0;i<2;++i) {
        kat_hex(sha_expected[i],expected,32);
        CHECK(EVP_Q_digest(NULL,"SHA256",NULL,sha_msg[i],strlen(sha_msg[i]),got,&n)>0);
        CHECK(n==32&&!CRYPTO_memcmp(got,expected,32));
    }
    memset(a3,0xa3,sizeof(a3));
    for(size_t i=0;i<2;++i) {
        kat_hex(shake_expected[i],expected,64);
        for(size_t output=32;output<=64;output+=32) {
            EVP_MD_CTX *ctx=EVP_MD_CTX_new(); CHECK(ctx);
            CHECK(EVP_DigestInit_ex(ctx,EVP_shake256(),NULL)>0);
            /* The 200-byte case crosses SHAKE256's 136-byte absorption rate. */
            CHECK(EVP_DigestUpdate(ctx,a3,i?65:0)>0);
            CHECK(EVP_DigestUpdate(ctx,a3+65,i?135:0)>0);
            CHECK(EVP_DigestFinalXOF(ctx,got,output)>0);
            CHECK(!CRYPTO_memcmp(got,expected,output)); EVP_MD_CTX_free(ctx);
        }
    }
    unsigned char key[32],iv[16],plain[64],cipher[64];
    kat_hex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",key,32);
    kat_hex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",iv,16);
    kat_hex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
            "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",plain,64);
    kat_hex("601ec313775789a5b7a7f504bbf3d228f443e3ca4d62b59aca84e990cacaf5c5"
            "2b0930daa23de94ce87017ba2d84988ddfc9c58db67aada613c2dd08457941a6",cipher,64);
    for(int encrypt=0;encrypt<=1;++encrypt) {
        EVP_CIPHER_CTX *ctx=EVP_CIPHER_CTX_new(); int len=0,tail=0; CHECK(ctx);
        CHECK(EVP_CipherInit_ex(ctx,EVP_aes_256_ctr(),NULL,key,iv,encrypt)>0);
        CHECK(EVP_CipherUpdate(ctx,got,&len,encrypt?plain:cipher,64)>0);
        CHECK(len==64); CHECK(EVP_CipherFinal_ex(ctx,got+len,&tail)>0);
        CHECK(tail==0&&!CRYPTO_memcmp(got,encrypt?cipher:plain,64)); EVP_CIPHER_CTX_free(ctx);
    }
    /* The implementation's Kwon mapping processes 40 bytes. Check that
     * prefix in partial updates as well as the official four-block vector. */
    EVP_CIPHER_CTX *ctx=EVP_CIPHER_CTX_new(); const int chunks[]={1,15,17,7};
    int len=0,total=0,tail=0; CHECK(ctx);
    CHECK(EVP_EncryptInit_ex(ctx,EVP_aes_256_ctr(),NULL,key,iv)>0);
    for(size_t i=0;i<sizeof(chunks)/sizeof(chunks[0]);++i) {
        CHECK(EVP_EncryptUpdate(ctx,got+total,&len,plain+total,chunks[i])>0);
        CHECK(len==chunks[i]); total+=len;
    }
    CHECK(total==40); CHECK(EVP_EncryptFinal_ex(ctx,got+total,&tail)>0);
    CHECK(tail==0&&!CRYPTO_memcmp(got,cipher,40)); EVP_CIPHER_CTX_free(ctx);
    puts("ok - NIST example primitive KATs: SHA-256 x2, SHAKE256 x4, AES-256-CTR x3 (local regression)");
}
static void test_parameter_rejection(void) {
    const char *types[]={"EC","ML-DSA-65"};
    for(size_t i=0;i<2;++i) {
        EVP_PKEY_CTX *ctx=EVP_PKEY_CTX_new_from_name(NULL,types[i],NULL);
        EVP_PKEY *native=NULL; unsigned char *der=NULL; SA_PUBLIC_KEY *p=NULL;
        CHECK(ctx); CHECK(EVP_PKEY_keygen_init(ctx)>0);
        if(!i) CHECK(EVP_PKEY_CTX_set_group_name(ctx,"secp384r1")>0);
        CHECK(EVP_PKEY_generate(ctx,&native)>0);
        int n=i2d_PUBKEY(native,&der); CHECK(n>0);
        for(int a=SA_ECDSA;a<=SA_ML_DSA_44;++a) {
            CHECK(!sa_decode_public_key((SA_ALGORITHM)a,sa_view(der,(size_t)n),&p)); CHECK(!p);
        }
        OPENSSL_free(der); EVP_PKEY_free(native); EVP_PKEY_CTX_free(ctx);
    }
    puts("ok - P-384 and ML-DSA-65 keys rejected by all fixed profiles");
}
static void test_algorithm(SA_ALGORITHM algorithm) {
    SA_PUBLIC_KEY *p=NULL,*receiver=NULL,*other=NULL; SA_SECRET_KEY *k=NULL,*other_k=NULL;
    SA_BUFFER pk={0},sig={0},tmp={0}; unsigned char data[1024],ctx[256]={0};
    memset(data,0x5a,sizeof(data)); SA_VIEW input=sa_view(data,sizeof(data));
    SA_VIEW context=algorithm==SA_ML_DSA_44 ? TEXT("HSC1-SCHNORR-P256-SHAKE256-MLDSA44-DIRECT") : sa_view(NULL,0);
    size_t before=checks;
    CHECK(sa_keygen(algorithm,&p,&k)); CHECK(sa_keygen(algorithm,&other,&other_k));
    CHECK(EVP_PKEY_is_a(k->key,algorithm==SA_ML_DSA_44?"ML-DSA-44":"EC"));
    CHECK(sa_encode_public_key(p,&pk)); CHECK(pk.len==(algorithm==SA_ML_DSA_44?1334u:91u));
    CHECK(sa_decode_public_key(algorithm,sa_buffer_view(&pk),&receiver));
    SA_PUBLIC_KEY *wrong=NULL;
    CHECK(!sa_decode_public_key(algorithm==SA_ML_DSA_44?SA_ECDSA:SA_ML_DSA_44,sa_buffer_view(&pk),&wrong));
    CHECK(!wrong);
    SA_BUFFER extra={OPENSSL_malloc(pk.len+1),pk.len+1}; CHECK(extra.data);
    memcpy(extra.data,pk.data,pk.len); extra.data[pk.len]=0;
    CHECK(!sa_decode_public_key(algorithm,sa_buffer_view(&extra),&wrong)); CHECK(!wrong); sa_buffer_free(&extra);
    BIGNUM *secret=NULL;
    CHECK(!EVP_PKEY_get_bn_param(receiver->key,OSSL_PKEY_PARAM_PRIV_KEY,&secret)); BN_clear_free(secret); ERR_clear_error();
    CHECK(sa_sign(k,p,input,context,&sig)); CHECK(sig.len==sa_signature_bytes(algorithm));
    CHECK(sa_verify(receiver,input,context,sa_buffer_view(&sig)));
    CHECK(!sa_verify(other,input,context,sa_buffer_view(&sig)));
    CHECK(!sa_sign(k,other,input,context,&tmp)); CHECK(!tmp.data&&!tmp.len);
    data[0]^=1; CHECK(!sa_verify(p,input,context,sa_buffer_view(&sig))); data[0]^=1;
    for(size_t i=0;i<sig.len;++i) CHECK(!sa_verify(p,input,context,sa_view(sig.data,i)));
    for(size_t i=0;i<pk.len;++i) { SA_PUBLIC_KEY *bad=NULL; CHECK(!sa_decode_public_key(algorithm,sa_view(pk.data,i),&bad)); CHECK(!bad); }
    tmp.data=OPENSSL_malloc(sig.len+1); CHECK(tmp.data); tmp.len=sig.len+1;
    memcpy(tmp.data,sig.data,sig.len); tmp.data[sig.len]=0;
    CHECK(!sa_verify(p,input,context,sa_buffer_view(&tmp))); tmp.len=sig.len;
    tmp.data[0]^=1; CHECK(!sa_verify(p,input,context,sa_buffer_view(&tmp))); sa_buffer_free(&tmp);
    CHECK(!sa_sign(k,p,input,sa_view(ctx,256),&tmp));
    CHECK(!sa_verify(p,input,sa_view(ctx,256),sa_buffer_view(&sig)));
    CHECK(!sa_sign(k,p,sa_view(NULL,1),context,&tmp));
    CHECK(!sa_verify(p,input,context,sa_view(NULL,sig.len)));
    CHECK(sa_sign(k,p,sa_view(NULL,0),context,&tmp));
    CHECK(sa_verify(p,sa_view(NULL,0),context,sa_buffer_view(&tmp))); sa_buffer_free(&tmp);
    if(algorithm==SA_ML_DSA_44) {
        CHECK(sa_sign(k,p,input,sa_view(ctx,255),&tmp));
        CHECK(sa_verify(p,input,sa_view(ctx,255),sa_buffer_view(&tmp)));
        CHECK(!sa_verify(p,input,sa_view(ctx,254),sa_buffer_view(&tmp))); sa_buffer_free(&tmp);
        unsigned char mu[64]={0}; CHECK(sa_mldsa_sign_mu(k,p,sa_view(mu,64),&tmp));
        CHECK(sa_mldsa_verify_mu(p,sa_view(mu,64),sa_buffer_view(&tmp)));
        CHECK(!sa_verify(p,sa_view(mu,64),sa_view(NULL,0),sa_buffer_view(&tmp)));
        mu[0]^=1; CHECK(!sa_mldsa_verify_mu(p,sa_view(mu,64),sa_buffer_view(&tmp)));
        CHECK(!sa_mldsa_verify_mu(p,sa_view(mu,63),sa_buffer_view(&tmp))); sa_buffer_free(&tmp);
        CHECK(!sa_mldsa_sign_mu(k,p,sa_view(mu,65),&tmp));
    } else {
        CHECK(!sa_sign(k,p,input,TEXT("not-a-native-context"),&tmp));
        CHECK(!sa_mldsa_sign_mu(k,p,sa_view(ctx,64),&tmp));
        CHECK(!sa_mldsa_verify_mu(p,sa_view(ctx,64),sa_buffer_view(&sig)));
        if(algorithm==SA_ECDSA) {
            BIGNUM *n=NULL,*s=BN_bin2bn(sig.data+32,32,NULL); unsigned char reflected[64];
            CHECK(BN_hex2bn(&n,"FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551"));
            memcpy(reflected,sig.data,32); CHECK(BN_sub(s,n,s)); CHECK(BN_bn2binpad(s,reflected+32,32)==32);
            CHECK(sa_verify(p,input,context,sa_view(reflected,64))); BN_free(n); BN_free(s);
        } else {
            unsigned char changed[64]; memcpy(changed,sig.data,64);
            BIGNUM *n=NULL; CHECK(BN_hex2bn(&n,"FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551"));
            CHECK(BN_bn2binpad(n,changed+32,32)==32); CHECK(!sa_verify(p,input,context,sa_view(changed,64))); BN_free(n);
            SA_EC ec; unsigned char challenge[32],r[33],response[32],recovered[33]; memset(challenge,255,32);
            CHECK(sa_ec_init(&ec,k->key,1)); CHECK(sa_ec_nonce(&ec,r));
            CHECK(sa_ec_response(&ec,challenge,response)); CHECK(sa_ec_recover(&ec,challenge,sa_view(response,32),recovered));
            CHECK(!memcmp(r,recovered,33)); sa_ec_clear(&ec);
        }
    }
    unsigned char *large=OPENSSL_zalloc(SA_MAX_INPUT_BYTES+1); CHECK(large);
    CHECK(!sa_sign(k,p,sa_view(large,SA_MAX_INPUT_BYTES+1),context,&tmp));
    CHECK(sa_sign(k,p,sa_view(large,SA_MAX_MESSAGE_BYTES),context,&tmp));
    CHECK(sa_verify(p,sa_view(large,SA_MAX_MESSAGE_BYTES),context,sa_buffer_view(&tmp))); sa_buffer_free(&tmp);
    OPENSSL_free(large);
    sa_buffer_free(&sig); sa_buffer_free(&pk); sa_public_key_free(p); sa_public_key_free(receiver);
    sa_public_key_free(other); sa_secret_key_free(k); sa_secret_key_free(other_k);
    printf("ok - %s: %zu checks\n",sa_algorithm_name(algorithm),checks-before);
}
int main(void) {
    test_nist_primitive_kats();
    test_algorithm(SA_ECDSA); test_algorithm(SA_EC_SCHNORR); test_algorithm(SA_ML_DSA_44);
    test_parameter_rejection();
    CHECK(sa_signature_bytes(0)==0); CHECK(!sa_keygen(0,NULL,NULL));
    printf("PASS: %zu independent-algorithm checks\n",checks); return 0;
}
