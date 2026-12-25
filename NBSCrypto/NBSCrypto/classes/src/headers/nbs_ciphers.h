//
//	nbs_ciphers.h
//

#ifndef nbs_ciphers_h
#define nbs_ciphers_h


#pragma mark - CIPHER STRUCTS

struct aegis_state{
    uint32_t s128[8][4];
    uint32_t s256[6][4];
};

struct aes_state{
    int nr;
    unsigned eK[60], dK[60];
};

struct anubis_state {
    int keyBits, R;
    unsigned eK[18 + 1][4], dK[18 + 1][4];
};

struct aria_state{
    int nr;
    unsigned k[16], eK[68], dK[68];
};

struct blowfish_state{
    unsigned P[18], S[4][256];
};

struct camellia_state{
    int R;
    unsigned long long kw[4], k[24], kl[6];
};

struct cast5_state{
    unsigned km[16], kr[16];
    unsigned int nr;
};

struct cast6_state{
    unsigned km[12][4];
    unsigned char kr[12][4];
};

struct chacha_state{
    int nr, pos;
    unsigned state[16];
    unsigned char keystream[64];
};

struct des_state{
    unsigned eK[32], dK[32];
};
struct des3_state{
    unsigned eK[3][32], dK[3][32];
};
struct desx_state {
    unsigned eK[32], dK[32], K[2][2];
};

struct idea_state{
    unsigned short int eK[52], dK[52];
};

struct kasumi_state{
    unsigned KLi1[8], KLi2[8], KOi1[8], KOi2[8], KOi3[8], KIi1[8], KIi2[8], KIi3[8];
};

struct khazad_state {
    unsigned long long eK[8+1], dK[8+1];
};

struct kuznyechik_state
{
    unsigned long long eK[20], dK[20];
};

struct lea_state{
    unsigned int rk[192], round;
};

struct magma_state{
    unsigned char k[32][32];
};

struct mars_state{
    unsigned int k[40];
};

struct multi2_state {
    int N;
    unsigned uk[8];
};

struct noekeon_state{
    unsigned eK[4], dK[4];
};

struct present_state{
    unsigned long long ks[32];
};

typedef struct{unsigned x[8], c[8], carry;}rabbit_ctx;
struct rabbit_state{
    unsigned unused;
    unsigned char block[16];
    rabbit_ctx master_ctx, work_ctx;
};

struct rc2_state{
    unsigned xkey[64];
};

struct rc4_state{
    unsigned int x, y;
    unsigned char buf[256];
};

struct rc5_state {
    int rounds;
    unsigned K[50];
};

struct rc6_state {
    unsigned int l[32 / 4], s[2 * 20 + 4];
};

typedef unsigned char safer_key_t[217];
struct safer_state{
    safer_key_t k;
};
struct saferp_state{
    long R;
    unsigned char k[33][16];
};

struct salsa_state{
    int rounds;
    unsigned input[16];
    unsigned char kstream[64];
    unsigned long ksleft, ivlen;
};

struct seed_state{
    unsigned eK[32], dK[32];
};

struct serpent_state{
    unsigned k[33*4];
};

struct skipjack_state{
    unsigned char k[10];
};

struct sm4_state{
    unsigned long eK[32], dK[32], keylen;
};

struct sober128_state{
    int nbuf;
    unsigned R[17], initR[17], konst, sbuf;
};

struct sosemanuk_state{
    unsigned kc[100], ptr, r1, r2, s00, s01, s02, s03, s04, s05, s06, s07, s08, s09;
    unsigned char buf[80];
};

struct tea_state{
    unsigned long k[4];
};

struct trivium_state{
    unsigned char s[36];
};

struct twofish_state{
    unsigned S[4][256], k[40];
};

struct xtea_state{
    unsigned long A[32], B[32];
};

struct zuc_state{
    uint32_t r1;
    uint32_t r2;
    uint32_t s[16];
    uint32_t ks;
    size_t n;
};




#pragma mark - CIPHER STATES
typedef union cipher_state{
    char dummy[1];

    struct aegis_state		aegis;
    struct aes_state		aes;
    struct anubis_state		anubis;
    struct aria_state		aria;
    struct blowfish_state	blowfish;
    struct camellia_state	camellia;
    struct cast5_state		cast5;
    struct cast6_state		cast6;
    struct chacha_state		chacha;
    struct des_state		des;
    struct des3_state		des3;
    struct desx_state		desx;
    struct idea_state		idea;
    struct kasumi_state		kasumi;
    struct khazad_state		khazad;
    struct kuznyechik_state	kuznyechik;
    struct lea_state		lea;
    struct magma_state		magma;
    struct mars_state		mars;
    struct multi2_state		multi2;
    struct noekeon_state	noekeon;
    struct present_state	present;
    struct rabbit_state		rabbit;
    struct rc2_state		rc2;
    struct rc4_state		rc4;
    struct rc5_state		rc5;
    struct rc6_state		rc6;
    struct safer_state		safer;
    struct saferp_state		saferp;
    struct salsa_state		salsa;
    struct seed_state		seed;
    struct serpent_state	serpent;
    struct skipjack_state	skipjack;
    struct sm4_state		sm4;
    struct sober128_state	sober128;
    struct sosemanuk_state	sosemanuk;
    struct tea_state		tea;
    struct trivium_state	trivium;
    struct twofish_state	twofish;
    struct xtea_state		xtea;
    struct zuc_state		zuc;

    void   *data;
} cipher_state;




#pragma mark - CIPHER DISCRIPTOR
extern struct cipher_descriptor {
    const char *name;
    unsigned long ID;
    int  min_key_length, max_key_length, block_length, default_rounds;

    int  (*setup)(const unsigned char *key, int keylen, int num_rounds, cipher_state *cs);
    int  (*encrypt)(const unsigned char *pt, unsigned char *ct, const cipher_state *cs);
    int  (*decrypt)(const unsigned char *ct, unsigned char *pt, const cipher_state *cs);
    void (*done)(cipher_state *cs);
    int  (*keysize)(int *keysize);

    int (*accel_ecb_encrypt)(const unsigned char *pt, unsigned char *ct, unsigned long blocks, cipher_state *cs);
    int (*accel_ecb_decrypt)(const unsigned char *ct, unsigned char *pt, unsigned long blocks, cipher_state *cs);

    int (*accel_cbc_encrypt)(const unsigned char *pt, unsigned char *ct, unsigned long blocks, unsigned char *IV, cipher_state *cs);
    int (*accel_cbc_decrypt)(const unsigned char *ct, unsigned char *pt, unsigned long blocks, unsigned char *IV, cipher_state *cs);

    int (*accel_ctr_encrypt)(const unsigned char *pt, unsigned char *ct, unsigned long blocks, unsigned char *IV, int mode, cipher_state *cs);

    int (*accel_lrw_encrypt)(const unsigned char *pt, unsigned char *ct, unsigned long blocks, unsigned char *IV, const unsigned char *tweak, cipher_state *cs);
    int (*accel_lrw_decrypt)(const unsigned char *ct, unsigned char *pt, unsigned long blocks, unsigned char *IV, const unsigned char *tweak, cipher_state *cs);

    int (*accel_ccm_memory)(const unsigned char *key, unsigned long keylen, cipher_state *cs, const unsigned char *nonce, unsigned long noncelen, const unsigned char *header, unsigned long headerlen, unsigned char *pt, unsigned long ptlen, unsigned char *ct, unsigned char *tag, unsigned long *taglen, int direction);

    int (*accel_gcm_memory)(const unsigned char *key, unsigned long keylen, const unsigned char *IV, unsigned long IVlen, const unsigned char *adata, unsigned long adatalen, unsigned char *pt, unsigned char *ct, unsigned long len, unsigned char *tag, unsigned long *taglen, int direction);

    int (*accel_xts_encrypt)(const unsigned char *pt, unsigned char *ct, unsigned long blocks, unsigned char *tweak, const cipher_state *cs1, const cipher_state *cs2);
    int (*accel_xts_decrypt)(const unsigned char *ct, unsigned char *pt, unsigned long blocks, unsigned char *tweak, const cipher_state *cs1, const cipher_state *cs2);

    int (*f9_memory)(const unsigned char *key, unsigned long keylen, const unsigned char *in, unsigned long inlen, unsigned char *out, unsigned long *outlen);

    int (*omac_memory)(const unsigned char *key, unsigned long keylen, const unsigned char *in, unsigned long inlen, unsigned char *out, unsigned long *outlen);

    int (*xcbc_memory)(const unsigned char *key, unsigned long keylen, const unsigned char *in, unsigned long inlen, unsigned char *out, unsigned long *outlen);

} cipher_descriptor[];




#pragma mark - CIPHER FUNCTIONS -
#pragma mark AEGIS
int aegis_128l_encrypt(const unsigned char *key, unsigned long keylen, const unsigned char *nonce, unsigned long noncelen, const unsigned char *aad, unsigned long aadlen, const unsigned char *pt, unsigned char *ct, unsigned long len, unsigned char *tag, unsigned long taglen);
int aegis_128l_decrypt(const unsigned char *key, unsigned long keylen, const unsigned char *nonce, unsigned long noncelen, const unsigned char *aad, unsigned long aadlen, const unsigned char *ct, unsigned char *pt, unsigned long len, const unsigned char *tag, unsigned long taglen);
int aegis_256_encrypt(const unsigned char *key, unsigned long keylen, const unsigned char *nonce, unsigned long noncelen, const unsigned char *aad, unsigned long aadlen, const unsigned char *pt, unsigned char *ct, unsigned long len, unsigned char *tag, unsigned long taglen);
int aegis_256_decrypt(const unsigned char *key, unsigned long keylen, const unsigned char *nonce, unsigned long noncelen, const unsigned char *aad, unsigned long aadlen, const unsigned char *ct, unsigned char *pt, unsigned long len, const unsigned char *tag, unsigned long taglen);
extern const struct cipher_descriptor aegis_desc;


#pragma mark AES
int  aes_setup(const unsigned char *key, int keylen, int num_rounds, cipher_state *cs);
int  aes_encrypt(const unsigned char *pt, unsigned char *ct, const cipher_state *cs);
int  aes_decrypt(const unsigned char *ct, unsigned char *pt, const cipher_state *cs);
void aes_done(cipher_state *cs);
extern const struct cipher_descriptor aes_desc;


#pragma mark ANUBIS
int  anubis_setup(const unsigned char *key, int keylen, int num_rounds, cipher_state *cs);
int  anubis_encrypt(const unsigned char *pt, unsigned char *ct, const cipher_state *cs);
int  anubis_decrypt(const unsigned char *ct, unsigned char *pt, const cipher_state *cs);
int  anubis_tweak_setup(const unsigned char *key, int keylen, int num_rounds, cipher_state *cs);
int  anubis_tweak_encrypt(const unsigned char *pt, unsigned char *ct, const cipher_state *cs);
int  anubis_tweak_decrypt(const unsigned char *ct, unsigned char *pt, const cipher_state *cs);
void anubis_done(cipher_state *cs);
extern const struct cipher_descriptor anubis_desc;
extern const struct cipher_descriptor anubis_tweak_desc;


#pragma mark ARIA
int  aria_setup(const unsigned char *key, int keylen, int num_rounds, cipher_state *cs);
int  aria_encrypt(const unsigned char *pt, unsigned char *ct, const cipher_state *cs);
int  aria_decrypt(const unsigned char *ct, unsigned char *pt, const cipher_state *cs);
void aria_done(cipher_state *cs);
extern const struct cipher_descriptor aria_desc;


#pragma mark BLOWFISH
int  blowfish_init_state(cipher_state *cs);
int  blowfish_expand_key(const unsigned char *salt, unsigned long saltlen, const unsigned char *key, unsigned long keylen, cipher_state *cs);
int  blowfish_setup(const unsigned char *key, int keylen, int num_rounds, cipher_state *cs);
int  blowfish_encrypt(const unsigned char *pt, unsigned char *ct, const cipher_state *cs);
int  blowfish_decrypt(const unsigned char *ct, unsigned char *pt, const cipher_state *cs);
void blowfish_done(cipher_state *cs);
extern const struct cipher_descriptor blowfish_desc;


#pragma mark CAMELLIA
int  camellia_setup(const unsigned char *key, int keylen, int num_rounds, cipher_state *cs);
int  camellia_encrypt(const unsigned char *pt, unsigned char *ct, const cipher_state *cs);
int  camellia_decrypt(const unsigned char *ct, unsigned char *pt, const cipher_state *cs);
void camellia_done(cipher_state *cs);
extern const struct cipher_descriptor camellia_desc;


#pragma mark CAST5
int  cast5_setup(const unsigned char *key, int keylen, int num_rounds, cipher_state *cs);
int  cast5_encrypt(const unsigned char *pt, unsigned char *ct, const cipher_state *cs);
int  cast5_decrypt(const unsigned char *ct, unsigned char *pt, const cipher_state *cs);
void cast5_done(cipher_state *cs);
extern const struct cipher_descriptor cast5_desc;


#pragma mark CAST6
int  cast6_setup(const unsigned char *key, int keylen, int num_rounds, cipher_state *cs);
int  cast6_encrypt(const unsigned char *pt, unsigned char *ct, const cipher_state *cs);
int  cast6_decrypt(const unsigned char *ct, unsigned char *pt, const cipher_state *cs);
void cast6_done(cipher_state *cs);
extern const struct cipher_descriptor cast6_desc;


#pragma mark CHACHA
int  chacha_setup(const unsigned char *key, int keylen, const unsigned char *nonce, int noncelen, int num_rounds, cipher_state *cs);
int  chacha_encrypt(const unsigned char *pt, unsigned char *ct, unsigned long len, cipher_state *cs);
int  chacha_decrypt(const unsigned char *ct, unsigned char *pt, unsigned long len, cipher_state *cs);
void chacha_done(cipher_state *cs);
extern const struct cipher_descriptor chacha_desc;


#pragma mark DES
int  des_setup(const unsigned char *key, int keylen, int num_rounds, cipher_state *cs);
int  des_encrypt(const unsigned char *pt, unsigned char *ct, const cipher_state *cs);
int  des_decrypt(const unsigned char *ct, unsigned char *pt, const cipher_state *cs);
void des_done(cipher_state *cs);
extern const struct cipher_descriptor des_desc;

int  des3_setup(const unsigned char *key, int keylen, int num_rounds, cipher_state *cs);
int  des3_encrypt(const unsigned char *pt, unsigned char *ct, const cipher_state *cs);
int  des3_decrypt(const unsigned char *ct, unsigned char *pt, const cipher_state *cs);
void des3_done(cipher_state *cs);
extern const struct cipher_descriptor des3_desc;

int  desx_setup(const unsigned char *key, int keylen, int num_rounds, cipher_state *cs);
int  desx_encrypt(const unsigned char *pt, unsigned char *ct, const cipher_state *cs);
int  desx_decrypt(const unsigned char *ct, unsigned char *pt, const cipher_state *cs);
void desx_done(cipher_state *cs);
extern const struct cipher_descriptor desx_desc;


#pragma mark IDEA
int  idea_setup(const unsigned char *key, int keylen, int num_rounds, cipher_state *cs);
int  idea_encrypt(const unsigned char *pt, unsigned char *ct, const cipher_state *cs);
int  idea_decrypt(const unsigned char *ct, unsigned char *pt, const cipher_state *cs);
void idea_done(cipher_state *cs);
extern const struct cipher_descriptor idea_desc;


#pragma mark KASUMI
int  kasumi_setup(const unsigned char *key, int keylen, int num_rounds, cipher_state *cs);
int  kasumi_encrypt(const unsigned char *pt, unsigned char *ct, const cipher_state *cs);
int  kasumi_decrypt(const unsigned char *ct, unsigned char *pt, const cipher_state *cs);
void kasumi_done(cipher_state *cs);
extern const struct cipher_descriptor kasumi_desc;


#pragma mark KHAZAD
int  khazad_setup(const unsigned char *key, int keylen, int num_rounds, cipher_state *cs);
int  khazad_encrypt(const unsigned char *pt, unsigned char *ct, const cipher_state *cs);
int  khazad_decrypt(const unsigned char *ct, unsigned char *pt, const cipher_state *cs);
void khazad_done(cipher_state *cs);
extern const struct cipher_descriptor khazad_desc;


#pragma mark KUZNYECHIK
int  kuznyechik_setup(const unsigned char *key, int keylen, int num_rounds, cipher_state *cs);
int  kuznyechik_encrypt(const unsigned char *pt, unsigned char *ct, const cipher_state *cs);
int  kuznyechik_decrypt(const unsigned char *ct, unsigned char *pt, const cipher_state *cs);
void kuznyechik_done(cipher_state *cs);
extern const struct cipher_descriptor kuznyechik_desc;


#pragma mark LEA
int  lea_setup(const unsigned char *key, int keylen, int num_rounds, cipher_state *cs);
int  lea_encrypt(const unsigned char *pt, unsigned char *ct, const cipher_state *cs);
int  lea_decrypt(const unsigned char *ct, unsigned char *pt, const cipher_state *cs);
void lea_done(cipher_state *cs);
extern const struct cipher_descriptor lea_desc;


#pragma mark MAGMA
int  magma_setup(const unsigned char *key, int keylen, int num_rounds, cipher_state *cs);
int  magma_encrypt(const unsigned char *pt, unsigned char *ct, const cipher_state *cs);
int  magma_decrypt(const unsigned char *ct, unsigned char *pt, const cipher_state *cs);
void magma_done(cipher_state *cs);
extern const struct cipher_descriptor magma_desc;


#pragma mark MARS
int  mars_setup(const unsigned char *key, int keylen, int num_rounds, cipher_state *cs);
int  mars_encrypt(const unsigned char *pt, unsigned char *ct, const cipher_state *cs);
int  mars_decrypt(const unsigned char *ct, unsigned char *pt, const cipher_state *cs);
void mars_done(cipher_state *cs);
extern const struct cipher_descriptor mars_desc;


#pragma mark MULTI2
int  multi2_setup(const unsigned char *key, int keylen, int num_rounds, cipher_state *cs);
int  multi2_encrypt(const unsigned char *pt, unsigned char *ct, const cipher_state *cs);
int  multi2_decrypt(const unsigned char *ct, unsigned char *pt, const cipher_state *cs);
void multi2_done(cipher_state *cs);
extern const struct cipher_descriptor multi2_desc;


#pragma mark NOEKEON
int  noekeon_setup(const unsigned char *key, int keylen, int num_rounds, cipher_state *cs);
int  noekeon_encrypt(const unsigned char *pt, unsigned char *ct, const cipher_state *cs);
int  noekeon_decrypt(const unsigned char *ct, unsigned char *pt, const cipher_state *cs);
void noekeon_done(cipher_state *cs);
extern const struct cipher_descriptor noekeon_desc;


#pragma mark PRESENT
int  present_setup(const unsigned char *key, int keylen, int num_rounds, cipher_state *cs);
int  present_encrypt(const unsigned char *pt, unsigned char *ct, const cipher_state *cs);
int  present_decrypt(const unsigned char *ct, unsigned char *pt, const cipher_state *cs);
void present_done(cipher_state *cs);
extern const struct cipher_descriptor present_desc;


#pragma mark RABBIT
int  rabbit_setup(const unsigned char *key, int keylen, int num_rounds, cipher_state *cs);
int  rabbit_setiv(const unsigned char *iv, unsigned long ivlen, cipher_state* cs);
int  rabbit_encrypt(const unsigned char *pt, unsigned char *ct, unsigned long len, cipher_state *cs);
int  rabbit_decrypt(const unsigned char *ct, unsigned char *pt, unsigned long len, cipher_state *cs);
void rabbit_done(cipher_state *cs);
extern const struct cipher_descriptor rabbit_desc;


#pragma mark RC2
int  rc2_setup(const unsigned char *key, int keylen, int num_rounds, cipher_state *cs);
int  rc2_encrypt(const unsigned char *pt, unsigned char *ct, const cipher_state *cs);
int  rc2_decrypt(const unsigned char *ct, unsigned char *pt, const cipher_state *cs);
void rc2_done(cipher_state *cs);
extern const struct cipher_descriptor rc2_desc;


#pragma mark RC4
int  rc4_setup(const unsigned char *key, int keylen, int num_rounds, cipher_state *cs);
int  rc4_encrypt(const unsigned char *pt, unsigned char *ct, unsigned long len, cipher_state *cs);
int  rc4_decrypt(const unsigned char *ct, unsigned char *pt, unsigned long len, cipher_state *cs);
void rc4_done(cipher_state *cs);
extern const struct cipher_descriptor rc4_desc;


#pragma mark RC5
int  rc5_setup(const unsigned char *key, int keylen, int num_rounds, cipher_state *skey);
int  rc5_encrypt(const unsigned char *pt, unsigned char *ct, const cipher_state *skey);
int  rc5_decrypt(const unsigned char *ct, unsigned char *pt, const cipher_state *skey);
void rc5_done(cipher_state *skey);
extern const struct cipher_descriptor rc5_desc;


#pragma mark RC6
int  rc6_setup(const unsigned char *key, int keylen, int num_rounds, cipher_state *cs);
int  rc6_encrypt(const unsigned char *pt, unsigned char *ct, const cipher_state *cs);
int  rc6_decrypt(const unsigned char *ct, unsigned char *pt, const cipher_state *cs);
void rc6_done(cipher_state *cs);
extern const struct cipher_descriptor rc6_desc;


#pragma mark SAFER
int  safer_k64_setup(const unsigned char *key, int keylen, int num_rounds, cipher_state *cs);
int  safer_k128_setup(const unsigned char *key, int keylen, int num_rounds, cipher_state *cs);
int  safer_sk64_setup(const unsigned char *key, int keylen, int num_rounds, cipher_state *cs);
int  safer_sk128_setup(const unsigned char *key, int keylen, int num_rounds, cipher_state *cs);
int  safer_encrypt(const unsigned char *pt, unsigned char *ct, const cipher_state *cs);
int  safer_decrypt(const unsigned char *ct, unsigned char *pt, const cipher_state *cs);
void safer_done(cipher_state *cs);
int  saferp_setup(const unsigned char *key, int keylen, int num_rounds, cipher_state *cs);
int  saferp_encrypt(const unsigned char *pt, unsigned char *ct, const cipher_state *cs);
int  saferp_decrypt(const unsigned char *ct, unsigned char *pt, const cipher_state *cs);
void saferp_done(cipher_state *cs);
extern const struct cipher_descriptor safer_k64_desc;
extern const struct cipher_descriptor safer_k128_desc;
extern const struct cipher_descriptor safer_sk64_desc;
extern const struct cipher_descriptor safer_sk128_desc;
extern const struct cipher_descriptor saferp_desc;


#pragma mark SALSA
int  salsa_setup(const unsigned char *key, int keylen, int num_rounds, cipher_state *cs);
int  xsalsa_setup(const unsigned char *key, unsigned long keylen, const unsigned char *nonce, unsigned long noncelen, int rounds, cipher_state *cs);
int  salsa_setiv(const unsigned char *iv, unsigned long ivlen, unsigned long long counter, cipher_state *cs);
int  salsa_encrypt(const unsigned char *pt, unsigned char *ct, unsigned long len, cipher_state *cs);
int  salsa_decrypt(const unsigned char *ct, unsigned char *pt, unsigned long len, cipher_state *cs);
void salsa_done(cipher_state *cs);
extern const struct cipher_descriptor salsa_desc;


#pragma mark SEED
int  seed_setup(const unsigned char *key, int keylen, int num_rounds, cipher_state *cs);
int  seed_encrypt(const unsigned char *pt, unsigned char *ct, const cipher_state *cs);
int  seed_decrypt(const unsigned char *ct, unsigned char *pt, const cipher_state *cs);
void seed_done(cipher_state *cs);
extern const struct cipher_descriptor seed_desc;


#pragma mark SERPENT
int  serpent_setup(const unsigned char *key, int keylen, int num_rounds, cipher_state *cs);
int  serpent_encrypt(const unsigned char *pt, unsigned char *ct, const cipher_state *cs);
int  serpent_decrypt(const unsigned char *ct, unsigned char *pt, const cipher_state *cs);
void serpent_done(cipher_state *cs);
extern const struct cipher_descriptor serpent_desc;


#pragma mark SKIPJACK
int  skipjack_setup(const unsigned char *key, int keylen, int num_rounds, cipher_state *cs);
int  skipjack_encrypt(const unsigned char *pt, unsigned char *ct, const cipher_state *cs);
int  skipjack_decrypt(const unsigned char *ct, unsigned char *pt, const cipher_state *cs);
void skipjack_done(cipher_state *cs);
extern const struct cipher_descriptor skipjack_desc;


#pragma mark SM4
int  sm4_setup(const unsigned char *key, int keylen, int num_rounds, cipher_state *cs);
int  sm4_encrypt(const unsigned char *pt, unsigned char *ct, const cipher_state *cs);
int  sm4_decrypt(const unsigned char *ct, unsigned char *pt, const cipher_state *cs);
void sm4_done(cipher_state *cs);
extern const struct cipher_descriptor sm4_desc;


#pragma mark SOBER128
int  sober128_setup(const unsigned char *key, unsigned long keylen, int num_rounds, cipher_state *cs);
int  sober128_setiv(const unsigned char *iv, unsigned long ivlen, cipher_state* cs);
int  sober128_encrypt(const unsigned char *pt, unsigned char *ct, unsigned long len, cipher_state *cs);
int  sober128_decrypt(const unsigned char *ct, unsigned char *pt, unsigned long len, cipher_state *cs);
void sober128_done(cipher_state *cs);
extern const struct cipher_descriptor sober128_desc;


#pragma mark SOSEMANUK
int  sosemanuk_setup(const unsigned char *key, unsigned long keylen, int num_rounds, cipher_state *cs);
int  sosemanuk_setiv(const unsigned char *iv, unsigned long ivlen, cipher_state* cs);
int  sosemanuk_encrypt(const unsigned char *pt, unsigned char *ct, unsigned long len, cipher_state *cs);
int  sosemanuk_decrypt(const unsigned char *ct, unsigned char *pt, unsigned long len, cipher_state *cs);
void sosemanuk_done(cipher_state *cs);
extern const struct cipher_descriptor sosemanuk_desc;


#pragma mark TEA
int  tea_setup(const unsigned char *key, int keylen, int num_rounds, cipher_state *cs);
int  tea_encrypt(const unsigned char *pt, unsigned char *ct, const cipher_state *cs);
int  tea_decrypt(const unsigned char *ct, unsigned char *pt, const cipher_state *cs);
void tea_done(cipher_state *cs);
extern const struct cipher_descriptor tea_desc;


#pragma mark TRIVIUM
int  trivium_setup(const unsigned char *key, int keylen, const unsigned char *iv, int ivlen, int num_rounds, cipher_state *cs);
int  trivium_encrypt(const unsigned char *pt, unsigned char *ct, unsigned long len, cipher_state *cs);
int  trivium_decrypt(const unsigned char *ct, unsigned char *pt, unsigned long len, cipher_state *cs);
void trivium_done(cipher_state *cs);
extern const struct cipher_descriptor trivium_desc;


#pragma mark TWOFISH
int  twofish_setup(const unsigned char *key, int keylen, int num_rounds, cipher_state *cs);
int  twofish_encrypt(const unsigned char *pt, unsigned char *ct, const cipher_state *cs);
int  twofish_decrypt(const unsigned char *ct, unsigned char *pt, const cipher_state *cs);
void twofish_done(cipher_state *cs);
extern const struct cipher_descriptor twofish_desc;


#pragma mark XTEA
int  xtea_setup(const unsigned char *key, int keylen, int num_rounds, cipher_state *cs);
int  xtea_encrypt(const unsigned char *pt, unsigned char *ct, const cipher_state *cs);
int  xtea_decrypt(const unsigned char *ct, unsigned char *pt, const cipher_state *cs);
void xtea_done(cipher_state *cs);
extern const struct cipher_descriptor xtea_desc;


#pragma mark ZUC
int  zuc_setup(const unsigned char *key, int keylen, const unsigned char *iv, int ivlen, int num_rounds, cipher_state *cs);
int  zuc_encrypt(const unsigned char *pt, unsigned char *ct, unsigned long len, cipher_state *cs);
int  zuc_decrypt(const unsigned char *ct, unsigned char *pt, unsigned long len, cipher_state *cs);
void zuc_done(cipher_state *cs);
extern const struct cipher_descriptor zuc_desc;




#pragma mark - CIPHER GLOBAL FUNCTIONS
int is_cipher_valid(unsigned long idx);
int register_cipher(const struct cipher_descriptor *cipher);
int unregister_cipher(const struct cipher_descriptor *cipher);


#endif /* nbs_ciphers_h */
