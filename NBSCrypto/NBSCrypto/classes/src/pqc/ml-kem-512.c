//
//	ml-kem-512.c
//	Authors / Developers		: ???
//	Last Modified (Original)	: ???
//

#include "nbs_crypto.h"




#define K				2
#define N				256
#define Q				3329

#define SYMBYTES			32
#define SSBYTES				32

#define KYBER_ETA1			3
#define KYBER_ETA2			2

#define KYBER_POLYBYTES			384
#define KYBER_POLYCOMPRESSEDBYTES	128
#define KYBER_POLYVECBYTES		(K * KYBER_POLYBYTES)
#define KYBER_POLYVECCOMPRESSEDBYTES	(K * 320)

#define KYBER_INDCPA_MSGBYTES		(SYMBYTES)
#define KYBER_INDCPA_PUBLICKEYBYTES	(KYBER_POLYVECBYTES + SYMBYTES)
#define KYBER_INDCPA_SECRETKEYBYTES	(KYBER_POLYVECBYTES)
#define KYBER_INDCPA_BYTES		(KYBER_POLYVECCOMPRESSEDBYTES + KYBER_POLYCOMPRESSEDBYTES)

#define KYBER_PUBLICKEYBYTES		(KYBER_INDCPA_PUBLICKEYBYTES)
#define KYBER_SECRETKEYBYTES		(KYBER_INDCPA_SECRETKEYBYTES + KYBER_INDCPA_PUBLICKEYBYTES + 2*SYMBYTES)
#define KYBER_CIPHERTEXTBYTES		(KYBER_INDCPA_BYTES)

#define PQCLEAN_MLKEM512_CLEAN_CRYPTO_SECRETKEYBYTES	KYBER_SECRETKEYBYTES
#define PQCLEAN_MLKEM512_CLEAN_CRYPTO_PUBLICKEYBYTES	KYBER_PUBLICKEYBYTES
#define PQCLEAN_MLKEM512_CLEAN_CRYPTO_CIPHERTEXTBYTES	KYBER_CIPHERTEXTBYTES
#define PQCLEAN_MLKEM512_CLEAN_CRYPTO_BYTES		KYBER_SSBYTES


#define SHAKE128_RATE 168
#define SHAKE256_RATE 136
#define SHA3_256_RATE 136
#define SHA3_384_RATE 104
#define SHA3_512_RATE 72

#define PQC_SHAKEINCCTX_BYTES (sizeof(uint64_t)*26)
#define PQC_SHAKECTX_BYTES (sizeof(uint64_t)*25)


#define XOF_BLOCKBYTES SHAKE128_RATE

#define hash_h(OUT, IN, INBYTES) sha3_256(OUT, IN, INBYTES)
#define hash_g(OUT, IN, INBYTES) sha3_512(OUT, IN, INBYTES)

#define xof_absorb(STATE, SEED, X, Y) PQCLEAN_MLKEM512_CLEAN_kyber_shake128_absorb(STATE, SEED, X, Y)
#define xof_squeezeblocks(OUT, OUTBLOCKS, STATE) shake128_squeezeblocks(OUT, OUTBLOCKS, STATE)
#define xof_ctx_release(STATE) shake128_ctx_release(STATE)
#define prf(OUT, OUTBYTES, KEY, NONCE) PQCLEAN_MLKEM512_CLEAN_kyber_shake256_prf(OUT, OUTBYTES, KEY, NONCE)
#define rkprf(OUT, KEY, INPUT) PQCLEAN_MLKEM512_CLEAN_kyber_shake256_rkprf(OUT, KEY, INPUT)

#define gen_a(A,B)  PQCLEAN_MLKEM512_CLEAN_gen_matrix(A,B,0)
#define gen_at(A,B) PQCLEAN_MLKEM512_CLEAN_gen_matrix(A,B,1)

#define GEN_MATRIX_NBLOCKS ((12*N/8*(1 << 12)/Q + XOF_BLOCKBYTES)/XOF_BLOCKBYTES)

#define NROUNDS 24
#define ROL(a, offset) (((a) << (offset)) ^ ((a) >> (64 - (offset))))

#define PQCLEAN_MLKEM512_CLEAN_CRYPTO_ALGNAME "ML-KEM-512"


#define MONT (-1044)
#define QINV (-3327)

#if defined(__GNUC__) || defined(__clang__)
# define PQCLEAN_PREVENT_BRANCH_HACK(b)  __asm__("" : "+r"(b) : /* no inputs */);
#else
# define PQCLEAN_PREVENT_BRANCH_HACK(b)
#endif


const int16_t PQCLEAN_MLKEM512_CLEAN_zetas[128] = {
    -1044,  -758,  -359, -1517,  1493,  1422,   287,   202,
     -171,   622,  1577,   182,   962, -1202, -1474,  1468,
      573, -1325,   264,   383,  -829,  1458, -1602,  -130,
     -681,  1017,   732,   608, -1542,   411,  -205, -1571,
     1223,   652,  -552,  1015, -1293,  1491,  -282, -1544,
      516,    -8,  -320,  -666, -1618, -1162,   126,  1469,
     -853,   -90,  -271,   830,   107, -1421,  -247,  -951,
     -398,   961, -1508,  -725,   448, -1065,   677, -1275,
    -1103,   430,   555,   843, -1251,   871,  1550,   105,
      422,   587,   177,  -235,  -291,  -460,  1574,  1653,
     -246,   778,  1159,  -147,  -777,  1483,  -602,  1119,
    -1590,   644,  -872,   349,   418,   329,  -156,   -75,
      817,  1097,   603,   610,  1322, -1285, -1465,   384,
    -1215,  -136,  1218, -1335,  -874,   220, -1187, -1659,
    -1185, -1530, -1278,   794, -1510,  -854,  -870,   478,
     -108,  -308,   996,   991,   958, -1460,  1522,  1628
};

static const uint64_t KeccakF_RoundConstants[NROUNDS] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
};


typedef struct {
    int16_t coeffs[N];
} poly;

typedef struct {
    poly vec[K];
} polyvec;

typedef struct {
    uint64_t *ctx;
} shake128incctx;

typedef struct {
    uint64_t *ctx;
} shake128ctx;

typedef struct {
    uint64_t *ctx;
} shake256incctx;

typedef struct {
    uint64_t *ctx;
} shake256ctx;

typedef struct {
    uint64_t *ctx;
} sha3_256incctx;

typedef struct {
    uint64_t *ctx;
} sha3_384incctx;

typedef struct {
    uint64_t *ctx;
} sha3_512incctx;

typedef shake128ctx xof_state;


static inline uint64_t _load64(const uint8_t *x)
{
    uint64_t r = 0;
    for (size_t i = 0; i < 8; ++i) {
	r |= (uint64_t)x[i] << 8 * i;
    }

    return r;
}

static inline void _store64(uint8_t *x, uint64_t u)
{
    for (size_t i = 0; i < 8; ++i) {
	x[i] = (uint8_t) (u >> 8 * i);
    }
}

static inline uint32_t _load24_littleendian(const uint8_t x[3])
{
    uint32_t r;
    r  = (uint32_t)x[0];
    r |= (uint32_t)x[1] << 8;
    r |= (uint32_t)x[2] << 16;
    return r;
}

static inline uint32_t _load32_littleendian(const uint8_t x[4])
{
    uint32_t r;
    r  = (uint32_t)x[0];
    r |= (uint32_t)x[1] << 8;
    r |= (uint32_t)x[2] << 16;
    r |= (uint32_t)x[3] << 24;
    return r;
}

static inline void _cbd2(poly *r, const uint8_t buf[2 * N / 4])
{
    unsigned int i, j;
    uint32_t t, d;
    int16_t a, b;

    for (i = 0; i < N / 8; i++) {
	t  = _load32_littleendian(buf + 4 * i);
	d  = t & 0x55555555;
	d += (t >> 1) & 0x55555555;

	for (j = 0; j < 8; j++) {
	    a = (d >> (4 * j + 0)) & 0x3;
	    b = (d >> (4 * j + 2)) & 0x3;
	    r->coeffs[8 * i + j] = a - b;
	}
    }
}

static inline void _cbd3(poly *r, const uint8_t buf[3 * N / 4])
{
    unsigned int i, j;
    uint32_t t, d;
    int16_t a, b;

    for (i = 0; i < N / 4; i++) {
	t  = _load24_littleendian(buf + 3 * i);
	d  = t & 0x00249249;
	d += (t >> 1) & 0x00249249;
	d += (t >> 2) & 0x00249249;

	for (j = 0; j < 4; j++) {
	    a = (d >> (6 * j + 0)) & 0x7;
	    b = (d >> (6 * j + 3)) & 0x7;
	    r->coeffs[4 * i + j] = a - b;
	}
    }
}


static unsigned int _rej_uniform(int16_t *r, unsigned int len, const uint8_t *buf, unsigned int buflen)
{
    unsigned int ctr, pos;
    uint16_t val0, val1;

    ctr = pos = 0;
    while (ctr < len && pos + 3 <= buflen) {
	val0 = ((buf[pos + 0] >> 0) | ((uint16_t)buf[pos + 1] << 8)) & 0xFFF;
	val1 = ((buf[pos + 1] >> 4) | ((uint16_t)buf[pos + 2] << 4)) & 0xFFF;
	pos += 3;

	if (val0 < Q) {
	    r[ctr++] = val0;
	}
	if (ctr < len && val1 < Q) {
	    r[ctr++] = val1;
	}
    }

    return ctr;
}

static void keccakF1600_StatePermute(uint64_t *state)
{
    int round;

    uint64_t Aba, Abe, Abi, Abo, Abu;
    uint64_t Aga, Age, Agi, Ago, Agu;
    uint64_t Aka, Ake, Aki, Ako, Aku;
    uint64_t Ama, Ame, Ami, Amo, Amu;
    uint64_t Asa, Ase, Asi, Aso, Asu;
    uint64_t BCa, BCe, BCi, BCo, BCu;
    uint64_t Da, De, Di, Do, Du;
    uint64_t Eba, Ebe, Ebi, Ebo, Ebu;
    uint64_t Ega, Ege, Egi, Ego, Egu;
    uint64_t Eka, Eke, Eki, Eko, Eku;
    uint64_t Ema, Eme, Emi, Emo, Emu;
    uint64_t Esa, Ese, Esi, Eso, Esu;

    Aba = state[0];
    Abe = state[1];
    Abi = state[2];
    Abo = state[3];
    Abu = state[4];
    Aga = state[5];
    Age = state[6];
    Agi = state[7];
    Ago = state[8];
    Agu = state[9];
    Aka = state[10];
    Ake = state[11];
    Aki = state[12];
    Ako = state[13];
    Aku = state[14];
    Ama = state[15];
    Ame = state[16];
    Ami = state[17];
    Amo = state[18];
    Amu = state[19];
    Asa = state[20];
    Ase = state[21];
    Asi = state[22];
    Aso = state[23];
    Asu = state[24];

    for (round = 0; round < NROUNDS; round += 2) {
	BCa = Aba ^ Aga ^ Aka ^ Ama ^ Asa;
	BCe = Abe ^ Age ^ Ake ^ Ame ^ Ase;
	BCi = Abi ^ Agi ^ Aki ^ Ami ^ Asi;
	BCo = Abo ^ Ago ^ Ako ^ Amo ^ Aso;
	BCu = Abu ^ Agu ^ Aku ^ Amu ^ Asu;

	Da = BCu ^ ROL(BCe, 1);
	De = BCa ^ ROL(BCi, 1);
	Di = BCe ^ ROL(BCo, 1);
	Do = BCi ^ ROL(BCu, 1);
	Du = BCo ^ ROL(BCa, 1);

	Aba ^= Da;
	BCa = Aba;
	Age ^= De;
	BCe = ROL(Age, 44);
	Aki ^= Di;
	BCi = ROL(Aki, 43);
	Amo ^= Do;
	BCo = ROL(Amo, 21);
	Asu ^= Du;
	BCu = ROL(Asu, 14);
	Eba = BCa ^ ((~BCe) & BCi);
	Eba ^= KeccakF_RoundConstants[round];
	Ebe = BCe ^ ((~BCi) & BCo);
	Ebi = BCi ^ ((~BCo) & BCu);
	Ebo = BCo ^ ((~BCu) & BCa);
	Ebu = BCu ^ ((~BCa) & BCe);

	Abo ^= Do;
	BCa = ROL(Abo, 28);
	Agu ^= Du;
	BCe = ROL(Agu, 20);
	Aka ^= Da;
	BCi = ROL(Aka, 3);
	Ame ^= De;
	BCo = ROL(Ame, 45);
	Asi ^= Di;
	BCu = ROL(Asi, 61);
	Ega = BCa ^ ((~BCe) & BCi);
	Ege = BCe ^ ((~BCi) & BCo);
	Egi = BCi ^ ((~BCo) & BCu);
	Ego = BCo ^ ((~BCu) & BCa);
	Egu = BCu ^ ((~BCa) & BCe);

	Abe ^= De;
	BCa = ROL(Abe, 1);
	Agi ^= Di;
	BCe = ROL(Agi, 6);
	Ako ^= Do;
	BCi = ROL(Ako, 25);
	Amu ^= Du;
	BCo = ROL(Amu, 8);
	Asa ^= Da;
	BCu = ROL(Asa, 18);
	Eka = BCa ^ ((~BCe) & BCi);
	Eke = BCe ^ ((~BCi) & BCo);
	Eki = BCi ^ ((~BCo) & BCu);
	Eko = BCo ^ ((~BCu) & BCa);
	Eku = BCu ^ ((~BCa) & BCe);

	Abu ^= Du;
	BCa = ROL(Abu, 27);
	Aga ^= Da;
	BCe = ROL(Aga, 36);
	Ake ^= De;
	BCi = ROL(Ake, 10);
	Ami ^= Di;
	BCo = ROL(Ami, 15);
	Aso ^= Do;
	BCu = ROL(Aso, 56);
	Ema = BCa ^ ((~BCe) & BCi);
	Eme = BCe ^ ((~BCi) & BCo);
	Emi = BCi ^ ((~BCo) & BCu);
	Emo = BCo ^ ((~BCu) & BCa);
	Emu = BCu ^ ((~BCa) & BCe);

	Abi ^= Di;
	BCa = ROL(Abi, 62);
	Ago ^= Do;
	BCe = ROL(Ago, 55);
	Aku ^= Du;
	BCi = ROL(Aku, 39);
	Ama ^= Da;
	BCo = ROL(Ama, 41);
	Ase ^= De;
	BCu = ROL(Ase, 2);
	Esa = BCa ^ ((~BCe) & BCi);
	Ese = BCe ^ ((~BCi) & BCo);
	Esi = BCi ^ ((~BCo) & BCu);
	Eso = BCo ^ ((~BCu) & BCa);
	Esu = BCu ^ ((~BCa) & BCe);

	BCa = Eba ^ Ega ^ Eka ^ Ema ^ Esa;
	BCe = Ebe ^ Ege ^ Eke ^ Eme ^ Ese;
	BCi = Ebi ^ Egi ^ Eki ^ Emi ^ Esi;
	BCo = Ebo ^ Ego ^ Eko ^ Emo ^ Eso;
	BCu = Ebu ^ Egu ^ Eku ^ Emu ^ Esu;

	Da = BCu ^ ROL(BCe, 1);
	De = BCa ^ ROL(BCi, 1);
	Di = BCe ^ ROL(BCo, 1);
	Do = BCi ^ ROL(BCu, 1);
	Du = BCo ^ ROL(BCa, 1);

	Eba ^= Da;
	BCa = Eba;
	Ege ^= De;
	BCe = ROL(Ege, 44);
	Eki ^= Di;
	BCi = ROL(Eki, 43);
	Emo ^= Do;
	BCo = ROL(Emo, 21);
	Esu ^= Du;
	BCu = ROL(Esu, 14);
	Aba = BCa ^ ((~BCe) & BCi);
	Aba ^= KeccakF_RoundConstants[round + 1];
	Abe = BCe ^ ((~BCi) & BCo);
	Abi = BCi ^ ((~BCo) & BCu);
	Abo = BCo ^ ((~BCu) & BCa);
	Abu = BCu ^ ((~BCa) & BCe);

	Ebo ^= Do;
	BCa = ROL(Ebo, 28);
	Egu ^= Du;
	BCe = ROL(Egu, 20);
	Eka ^= Da;
	BCi = ROL(Eka, 3);
	Eme ^= De;
	BCo = ROL(Eme, 45);
	Esi ^= Di;
	BCu = ROL(Esi, 61);
	Aga = BCa ^ ((~BCe) & BCi);
	Age = BCe ^ ((~BCi) & BCo);
	Agi = BCi ^ ((~BCo) & BCu);
	Ago = BCo ^ ((~BCu) & BCa);
	Agu = BCu ^ ((~BCa) & BCe);

	Ebe ^= De;
	BCa = ROL(Ebe, 1);
	Egi ^= Di;
	BCe = ROL(Egi, 6);
	Eko ^= Do;
	BCi = ROL(Eko, 25);
	Emu ^= Du;
	BCo = ROL(Emu, 8);
	Esa ^= Da;
	BCu = ROL(Esa, 18);
	Aka = BCa ^ ((~BCe) & BCi);
	Ake = BCe ^ ((~BCi) & BCo);
	Aki = BCi ^ ((~BCo) & BCu);
	Ako = BCo ^ ((~BCu) & BCa);
	Aku = BCu ^ ((~BCa) & BCe);

	Ebu ^= Du;
	BCa = ROL(Ebu, 27);
	Ega ^= Da;
	BCe = ROL(Ega, 36);
	Eke ^= De;
	BCi = ROL(Eke, 10);
	Emi ^= Di;
	BCo = ROL(Emi, 15);
	Eso ^= Do;
	BCu = ROL(Eso, 56);
	Ama = BCa ^ ((~BCe) & BCi);
	Ame = BCe ^ ((~BCi) & BCo);
	Ami = BCi ^ ((~BCo) & BCu);
	Amo = BCo ^ ((~BCu) & BCa);
	Amu = BCu ^ ((~BCa) & BCe);

	Ebi ^= Di;
	BCa = ROL(Ebi, 62);
	Ego ^= Do;
	BCe = ROL(Ego, 55);
	Eku ^= Du;
	BCi = ROL(Eku, 39);
	Ema ^= Da;
	BCo = ROL(Ema, 41);
	Ese ^= De;
	BCu = ROL(Ese, 2);
	Asa = BCa ^ ((~BCe) & BCi);
	Ase = BCe ^ ((~BCi) & BCo);
	Asi = BCi ^ ((~BCo) & BCu);
	Aso = BCo ^ ((~BCu) & BCa);
	Asu = BCu ^ ((~BCa) & BCe);
    }

    state[0] = Aba;
    state[1] = Abe;
    state[2] = Abi;
    state[3] = Abo;
    state[4] = Abu;
    state[5] = Aga;
    state[6] = Age;
    state[7] = Agi;
    state[8] = Ago;
    state[9] = Agu;
    state[10] = Aka;
    state[11] = Ake;
    state[12] = Aki;
    state[13] = Ako;
    state[14] = Aku;
    state[15] = Ama;
    state[16] = Ame;
    state[17] = Ami;
    state[18] = Amo;
    state[19] = Amu;
    state[20] = Asa;
    state[21] = Ase;
    state[22] = Asi;
    state[23] = Aso;
    state[24] = Asu;
}

static void keccak_inc_init(uint64_t *s_inc)
{
    size_t i;

    for (i = 0; i < 25; ++i) {
	s_inc[i] = 0;
    }
    s_inc[25] = 0;
}

static void keccak_inc_absorb(uint64_t *s_inc, uint32_t r, const uint8_t *m, size_t mlen)
{
    size_t i;

    while (mlen + s_inc[25] >= r) {
	for (i = 0; i < r - (uint32_t)s_inc[25]; i++) {
	    s_inc[(s_inc[25] + i) >> 3] ^= (uint64_t)m[i] << (8 * ((s_inc[25] + i) & 0x07));
	}
	mlen -= (size_t)(r - s_inc[25]);
	m += r - s_inc[25];
	s_inc[25] = 0;

	keccakF1600_StatePermute(s_inc);
    }

    for (i = 0; i < mlen; i++) {
	s_inc[(s_inc[25] + i) >> 3] ^= (uint64_t)m[i] << (8 * ((s_inc[25] + i) & 0x07));
    }
    s_inc[25] += mlen;
}

static void keccak_inc_finalize(uint64_t *s_inc, uint32_t r, uint8_t p)
{
    s_inc[s_inc[25] >> 3] ^= (uint64_t)p << (8 * (s_inc[25] & 0x07));
    s_inc[(r - 1) >> 3] ^= (uint64_t)128 << (8 * ((r - 1) & 0x07));
    s_inc[25] = 0;
}

static void keccak_inc_squeeze(uint8_t *h, size_t outlen, uint64_t *s_inc, uint32_t r)
{
    size_t i;

    for (i = 0; i < outlen && i < s_inc[25]; i++) {
	h[i] = (uint8_t)(s_inc[(r - s_inc[25] + i) >> 3] >> (8 * ((r - s_inc[25] + i) & 0x07)));
    }
    h += i;
    outlen -= i;
    s_inc[25] -= i;

    while (outlen > 0) {
	keccakF1600_StatePermute(s_inc);

	for (i = 0; i < outlen && i < r; i++) {
	    h[i] = (uint8_t)(s_inc[i >> 3] >> (8 * (i & 0x07)));
	}
	h += i;
	outlen -= i;
	s_inc[25] = r - i;
    }
}

static void keccak_absorb(uint64_t *s, uint32_t r, const uint8_t *m, size_t mlen, uint8_t p)
{
    size_t i;
    uint8_t t[200];

    for (i = 0; i < 25; ++i) {
	s[i] = 0;
    }

    while (mlen >= r) {
	for (i = 0; i < r / 8; ++i) {
	    s[i] ^= _load64(m + 8 * i);
	}

	keccakF1600_StatePermute(s);
	mlen -= r;
	m += r;
    }

    for (i = 0; i < r; ++i) {
	t[i] = 0;
    }
    for (i = 0; i < mlen; ++i) {
	t[i] = m[i];
    }
    t[i] = p;
    t[r - 1] |= 128;
    for (i = 0; i < r / 8; ++i) {
	s[i] ^= _load64(t + 8 * i);
    }
}

static void keccak_squeezeblocks(uint8_t *h, size_t nblocks, uint64_t *s, uint32_t r)
{
    while (nblocks > 0) {
	keccakF1600_StatePermute(s);
	for (size_t i = 0; i < (r >> 3); i++) {
	    _store64(h + 8 * i, s[i]);
	}
	h += r;
	nblocks--;
    }
}

void shake128_absorb(shake128ctx *state, const uint8_t *input, size_t inlen)
{
    state->ctx = malloc(PQC_SHAKECTX_BYTES);
    if (state->ctx == NULL) {
	exit(111);
    }
    keccak_absorb(state->ctx, SHAKE128_RATE, input, inlen, 0x1F);
}

void shake128_squeezeblocks(uint8_t *output, size_t nblocks, shake128ctx *state)
{
    keccak_squeezeblocks(output, nblocks, state->ctx, SHAKE128_RATE);
}

void shake128_ctx_release(shake128ctx *state)
{
    free(state->ctx);
}

void shake256_inc_init(shake256incctx *state)
{
    state->ctx = malloc(PQC_SHAKEINCCTX_BYTES);
    if (state->ctx == NULL) {
	exit(111);
    }
    keccak_inc_init(state->ctx);
}

void shake256_inc_absorb(shake256incctx *state, const uint8_t *input, size_t inlen) {
    keccak_inc_absorb(state->ctx, SHAKE256_RATE, input, inlen);
}

void shake256_inc_finalize(shake256incctx *state)
{
    keccak_inc_finalize(state->ctx, SHAKE256_RATE, 0x1F);
}

void shake256_inc_squeeze(uint8_t *output, size_t outlen, shake256incctx *state)
{
    keccak_inc_squeeze(output, outlen, state->ctx, SHAKE256_RATE);
}

void shake256_inc_ctx_release(shake256incctx *state)
{
    free(state->ctx);
}

void shake256_absorb(shake256ctx *state, const uint8_t *input, size_t inlen)
{
    state->ctx = malloc(PQC_SHAKECTX_BYTES);
    if (state->ctx == NULL) {
	exit(111);
    }
    keccak_absorb(state->ctx, SHAKE256_RATE, input, inlen, 0x1F);
}

void shake256_squeezeblocks(uint8_t *output, size_t nblocks, shake256ctx *state)
{
    keccak_squeezeblocks(output, nblocks, state->ctx, SHAKE256_RATE);
}

void shake256_ctx_release(shake256ctx *state)
{
    free(state->ctx);
}

void shake256(uint8_t *output, size_t outlen, const uint8_t *input, size_t inlen)
{
    size_t nblocks = outlen / SHAKE256_RATE;
    uint8_t t[SHAKE256_RATE];
    shake256ctx s;

    shake256_absorb(&s, input, inlen);
    shake256_squeezeblocks(output, nblocks, &s);

    output += nblocks * SHAKE256_RATE;
    outlen -= nblocks * SHAKE256_RATE;

    if (outlen) {
	shake256_squeezeblocks(t, 1, &s);
	for (size_t i = 0; i < outlen; ++i) {
	    output[i] = t[i];
	}
    }
    shake256_ctx_release(&s);
}

void sha3_256(uint8_t *output, const uint8_t *input, size_t inlen)
{
    uint64_t s[25];
    uint8_t t[SHA3_256_RATE];

    keccak_absorb(s, SHA3_256_RATE, input, inlen, 0x06);
    keccak_squeezeblocks(t, 1, s, SHA3_256_RATE);

    for (size_t i = 0; i < 32; i++) {
	output[i] = t[i];
    }
}

void sha3_512(uint8_t *output, const uint8_t *input, size_t inlen)
{
    uint64_t s[25];
    uint8_t t[SHA3_512_RATE];

    keccak_absorb(s, SHA3_512_RATE, input, inlen, 0x06);
    keccak_squeezeblocks(t, 1, s, SHA3_512_RATE);

    for (size_t i = 0; i < 64; i++) {
	output[i] = t[i];
    }
}




void PQCLEAN_MLKEM512_CLEAN_kyber_shake128_absorb(xof_state *state, const uint8_t seed[SYMBYTES], uint8_t x, uint8_t y)
{
    uint8_t extseed[SYMBYTES + 2];

    memcpy(extseed, seed, SYMBYTES);
    extseed[SYMBYTES + 0] = x;
    extseed[SYMBYTES + 1] = y;

    shake128_absorb(state, extseed, sizeof(extseed));
}

void PQCLEAN_MLKEM512_CLEAN_kyber_shake256_prf(uint8_t *out, size_t outlen, const uint8_t key[SYMBYTES], uint8_t nonce)
{
    uint8_t extkey[SYMBYTES + 1];

    memcpy(extkey, key, SYMBYTES);
    extkey[SYMBYTES] = nonce;

    shake256(out, outlen, extkey, sizeof(extkey));
}

void PQCLEAN_MLKEM512_CLEAN_kyber_shake256_rkprf(uint8_t out[SSBYTES], const uint8_t key[SYMBYTES], const uint8_t input[KYBER_CIPHERTEXTBYTES])
{
    shake256incctx s;

    shake256_inc_init(&s);
    shake256_inc_absorb(&s, key, SYMBYTES);
    shake256_inc_absorb(&s, input, KYBER_CIPHERTEXTBYTES);
    shake256_inc_finalize(&s);
    shake256_inc_squeeze(out, SSBYTES, &s);
    shake256_inc_ctx_release(&s);
}

void PQCLEAN_MLKEM512_CLEAN_gen_matrix(polyvec *a, const uint8_t seed[SYMBYTES], int transposed)
{
    unsigned int ctr, i, j;
    unsigned int buflen;
    uint8_t buf[GEN_MATRIX_NBLOCKS * XOF_BLOCKBYTES];
    xof_state state;

    for (i = 0; i < K; i++) {
	for (j = 0; j < K; j++) {
	    if (transposed) {
		xof_absorb(&state, seed, (uint8_t)i, (uint8_t)j);
	    } else {
		xof_absorb(&state, seed, (uint8_t)j, (uint8_t)i);
	    }

	    xof_squeezeblocks(buf, GEN_MATRIX_NBLOCKS, &state);
	    buflen = GEN_MATRIX_NBLOCKS * XOF_BLOCKBYTES;
	    ctr = _rej_uniform(a[i].vec[j].coeffs, N, buf, buflen);

	    while (ctr < N) {
		xof_squeezeblocks(buf, 1, &state);
		buflen = XOF_BLOCKBYTES;
		ctr += _rej_uniform(a[i].vec[j].coeffs + ctr, N - ctr, buf, buflen);
	    }
	    xof_ctx_release(&state);
	}
    }
}

int16_t PQCLEAN_MLKEM512_CLEAN_montgomery_reduce(int32_t a)
{
    int16_t t;

    t = (int16_t)a * QINV;
    t = (a - (int32_t)t * Q) >> 16;
    return t;
}

int16_t PQCLEAN_MLKEM512_CLEAN_barrett_reduce(int16_t a)
{
    int16_t t;
    const int16_t v = ((1 << 26) + Q / 2) / Q;

    t  = ((int32_t)v * a + (1 << 25)) >> 26;
    t *= Q;
    return a - t;
}

static inline int16_t _fqmul(int16_t a, int16_t b)
{
    return PQCLEAN_MLKEM512_CLEAN_montgomery_reduce((int32_t)a * b);
}

void PQCLEAN_MLKEM512_CLEAN_ntt(int16_t r[256])
{
    unsigned int len, start, j, k;
    int16_t t, zeta;

    k = 1;
    for (len = 128; len >= 2; len >>= 1) {
	for (start = 0; start < 256; start = j + len) {
	    zeta = PQCLEAN_MLKEM512_CLEAN_zetas[k++];
	    for (j = start; j < start + len; j++) {
		t = _fqmul(zeta, r[j + len]);
		r[j + len] = r[j] - t;
		r[j] = r[j] + t;
	    }
	}
    }
}

void PQCLEAN_MLKEM512_CLEAN_invntt(int16_t r[256])
{
    unsigned int start, len, j, k;
    int16_t t, zeta;
    const int16_t f = 1441;

    k = 127;
    for (len = 2; len <= 128; len <<= 1) {
	for (start = 0; start < 256; start = j + len) {
	    zeta = PQCLEAN_MLKEM512_CLEAN_zetas[k--];
	    for (j = start; j < start + len; j++) {
		t = r[j];
		r[j] = PQCLEAN_MLKEM512_CLEAN_barrett_reduce(t + r[j + len]);
		r[j + len] = r[j + len] - t;
		r[j + len] = _fqmul(zeta, r[j + len]);
	    }
	}
    }

    for (j = 0; j < 256; j++) {
	r[j] = _fqmul(r[j], f);
    }
}

void PQCLEAN_MLKEM512_CLEAN_basemul(int16_t r[2], const int16_t a[2], const int16_t b[2], int16_t zeta) {
    r[0]  = _fqmul(a[1], b[1]);
    r[0]  = _fqmul(r[0], zeta);
    r[0] += _fqmul(a[0], b[0]);
    r[1]  = _fqmul(a[0], b[1]);
    r[1] += _fqmul(a[1], b[0]);
}

void PQCLEAN_MLKEM512_CLEAN_cmov_int16(int16_t *r, int16_t v, uint16_t b)
{
    b = -b;
    *r ^= b & ((*r) ^ v);
}

void PQCLEAN_MLKEM512_CLEAN_cmov(uint8_t *r, const uint8_t *x, size_t len, uint8_t b) {
    size_t i;

    PQCLEAN_PREVENT_BRANCH_HACK(b);

    b = -b;
    for (i = 0; i < len; i++) {
	r[i] ^= b & (r[i] ^ x[i]);
    }
}

int PQCLEAN_MLKEM512_CLEAN_verify(const uint8_t *a, const uint8_t *b, size_t len)
{
    size_t i;
    uint8_t r = 0;

    for (i = 0; i < len; i++) {
	r |= a[i] ^ b[i];
    }

    return (-(uint64_t)r) >> 63;
}

void PQCLEAN_MLKEM512_CLEAN_poly_cbd_eta1(poly *r, const uint8_t buf[KYBER_ETA1 * N / 4])
{
    _cbd3(r, buf);
}

void PQCLEAN_MLKEM512_CLEAN_poly_cbd_eta2(poly *r, const uint8_t buf[KYBER_ETA2 * N / 4])
{
    _cbd2(r, buf);
}

void PQCLEAN_MLKEM512_CLEAN_poly_getnoise_eta1(poly *r, const uint8_t seed[SYMBYTES], uint8_t nonce)
{
    uint8_t buf[KYBER_ETA1 * N / 4];
    prf(buf, sizeof(buf), seed, nonce);
    PQCLEAN_MLKEM512_CLEAN_poly_cbd_eta1(r, buf);
}

void PQCLEAN_MLKEM512_CLEAN_poly_getnoise_eta2(poly *r, const uint8_t seed[SYMBYTES], uint8_t nonce)
{
    uint8_t buf[KYBER_ETA2 * N / 4];
    prf(buf, sizeof(buf), seed, nonce);
    PQCLEAN_MLKEM512_CLEAN_poly_cbd_eta2(r, buf);
}

void PQCLEAN_MLKEM512_CLEAN_poly_tobytes(uint8_t r[KYBER_POLYBYTES], const poly *a)
{
    size_t i;
    uint16_t t0, t1;

    for (i = 0; i < N / 2; i++) {
	t0  = a->coeffs[2 * i];
	t0 += ((int16_t)t0 >> 15) & Q;
	t1 = a->coeffs[2 * i + 1];
	t1 += ((int16_t)t1 >> 15) & Q;
	r[3 * i + 0] = (uint8_t)(t0 >> 0);
	r[3 * i + 1] = (uint8_t)((t0 >> 8) | (t1 << 4));
	r[3 * i + 2] = (uint8_t)(t1 >> 4);
    }
}

void PQCLEAN_MLKEM512_CLEAN_poly_frombytes(poly *r, const uint8_t a[KYBER_POLYBYTES])
{
    size_t i;
    for (i = 0; i < N / 2; i++) {
	r->coeffs[2 * i]   = ((a[3 * i + 0] >> 0) | ((uint16_t)a[3 * i + 1] << 8)) & 0xFFF;
	r->coeffs[2 * i + 1] = ((a[3 * i + 1] >> 4) | ((uint16_t)a[3 * i + 2] << 4)) & 0xFFF;
    }
}

void PQCLEAN_MLKEM512_CLEAN_poly_frommsg(poly *r, const uint8_t msg[KYBER_INDCPA_MSGBYTES])
{
    size_t i, j;

    for (i = 0; i < N / 8; i++) {
	for (j = 0; j < 8; j++) {
	    r->coeffs[8 * i + j] = 0;
	    PQCLEAN_MLKEM512_CLEAN_cmov_int16(r->coeffs + 8 * i + j, ((Q + 1) / 2), (msg[i] >> j) & 1);
	}
    }
}

void PQCLEAN_MLKEM512_CLEAN_poly_tomsg(uint8_t msg[KYBER_INDCPA_MSGBYTES], const poly *a)
{
    unsigned int i, j;
    uint32_t t;

    for (i = 0; i < N / 8; i++) {
	msg[i] = 0;
	for (j = 0; j < 8; j++) {
	    t  = a->coeffs[8 * i + j];
	    t <<= 1;
	    t += 1665;
	    t *= 80635;
	    t >>= 28;
	    t &= 1;
	    msg[i] |= t << j;
	}
    }
}

void PQCLEAN_MLKEM512_CLEAN_poly_tomont(poly *r)
{
    size_t i;
    const int16_t f = (1ULL << 32) % Q;
    for (i = 0; i < N; i++) {
	r->coeffs[i] = PQCLEAN_MLKEM512_CLEAN_montgomery_reduce((int32_t)r->coeffs[i] * f);
    }
}

void PQCLEAN_MLKEM512_CLEAN_poly_reduce(poly *r)
{
    size_t i;
    for (i = 0; i < N; i++) {
	r->coeffs[i] = PQCLEAN_MLKEM512_CLEAN_barrett_reduce(r->coeffs[i]);
    }
}

void PQCLEAN_MLKEM512_CLEAN_poly_ntt(poly *r)
{
    PQCLEAN_MLKEM512_CLEAN_ntt(r->coeffs);
    PQCLEAN_MLKEM512_CLEAN_poly_reduce(r);
}

void PQCLEAN_MLKEM512_CLEAN_poly_invntt_tomont(poly *r)
{
    PQCLEAN_MLKEM512_CLEAN_invntt(r->coeffs);
}

void PQCLEAN_MLKEM512_CLEAN_poly_add(poly *r, const poly *a, const poly *b)
{
    size_t i;
    for (i = 0; i < N; i++) {
	r->coeffs[i] = a->coeffs[i] + b->coeffs[i];
    }
}

void PQCLEAN_MLKEM512_CLEAN_poly_sub(poly *r, const poly *a, const poly *b)
{
    size_t i;
    for (i = 0; i < N; i++) {
	r->coeffs[i] = a->coeffs[i] - b->coeffs[i];
    }
}

void PQCLEAN_MLKEM512_CLEAN_poly_basemul_montgomery(poly *r, const poly *a, const poly *b)
{
    size_t i;
    for (i = 0; i < N / 4; i++) {
	PQCLEAN_MLKEM512_CLEAN_basemul(&r->coeffs[4 * i], &a->coeffs[4 * i], &b->coeffs[4 * i], PQCLEAN_MLKEM512_CLEAN_zetas[64 + i]);
	PQCLEAN_MLKEM512_CLEAN_basemul(&r->coeffs[4 * i + 2], &a->coeffs[4 * i + 2], &b->coeffs[4 * i + 2], -PQCLEAN_MLKEM512_CLEAN_zetas[64 + i]);
    }
}

void PQCLEAN_MLKEM512_CLEAN_poly_compress(uint8_t r[KYBER_POLYCOMPRESSEDBYTES], const poly *a)
{
    unsigned int i, j;
    int16_t u;
    uint32_t d0;
    uint8_t t[8];


    for (i = 0; i < N / 8; i++) {
	for (j = 0; j < 8; j++) {
	    u  = a->coeffs[8 * i + j];
	    u += (u >> 15) & Q;

	    d0 = u << 4;
	    d0 += 1665;
	    d0 *= 80635;
	    d0 >>= 28;
	    t[j] = d0 & 0xf;
	}

	r[0] = t[0] | (t[1] << 4);
	r[1] = t[2] | (t[3] << 4);
	r[2] = t[4] | (t[5] << 4);
	r[3] = t[6] | (t[7] << 4);
	r += 4;
    }
}

void PQCLEAN_MLKEM512_CLEAN_poly_decompress(poly *r, const uint8_t a[KYBER_POLYCOMPRESSEDBYTES])
{
    size_t i;

    for (i = 0; i < N / 2; i++) {
	r->coeffs[2 * i + 0] = (((uint16_t)(a[0] & 15) * Q) + 8) >> 4;
	r->coeffs[2 * i + 1] = (((uint16_t)(a[0] >> 4) * Q) + 8) >> 4;
	a += 1;
    }
}

void PQCLEAN_MLKEM512_CLEAN_polyvec_tobytes(uint8_t r[KYBER_POLYVECBYTES], const polyvec *a)
{
    unsigned int i;
    for (i = 0; i < K; i++) {
	PQCLEAN_MLKEM512_CLEAN_poly_tobytes(r + i * KYBER_POLYBYTES, &a->vec[i]);
    }
}

void PQCLEAN_MLKEM512_CLEAN_polyvec_frombytes(polyvec *r, const uint8_t a[KYBER_POLYVECBYTES])
{
    unsigned int i;
    for (i = 0; i < K; i++) {
	PQCLEAN_MLKEM512_CLEAN_poly_frombytes(&r->vec[i], a + i * KYBER_POLYBYTES);
    }
}

void PQCLEAN_MLKEM512_CLEAN_polyvec_reduce(polyvec *r) {
    unsigned int i;
    for (i = 0; i < K; i++) {
	PQCLEAN_MLKEM512_CLEAN_poly_reduce(&r->vec[i]);
    }
}

void PQCLEAN_MLKEM512_CLEAN_polyvec_ntt(polyvec *r)
{
    unsigned int i;
    for (i = 0; i < K; i++) {
	PQCLEAN_MLKEM512_CLEAN_poly_ntt(&r->vec[i]);
    }
}

void PQCLEAN_MLKEM512_CLEAN_polyvec_invntt_tomont(polyvec *r) {
    unsigned int i;
    for (i = 0; i < K; i++) {
	PQCLEAN_MLKEM512_CLEAN_poly_invntt_tomont(&r->vec[i]);
    }
}

void PQCLEAN_MLKEM512_CLEAN_polyvec_add(polyvec *r, const polyvec *a, const polyvec *b) {
    unsigned int i;
    for (i = 0; i < K; i++) {
	PQCLEAN_MLKEM512_CLEAN_poly_add(&r->vec[i], &a->vec[i], &b->vec[i]);
    }
}

void PQCLEAN_MLKEM512_CLEAN_polyvec_basemul_acc_montgomery(poly *r, const polyvec *a, const polyvec *b)
{
    unsigned int i;
    poly t;

    PQCLEAN_MLKEM512_CLEAN_poly_basemul_montgomery(r, &a->vec[0], &b->vec[0]);
    for (i = 1; i < K; i++) {
	PQCLEAN_MLKEM512_CLEAN_poly_basemul_montgomery(&t, &a->vec[i], &b->vec[i]);
	PQCLEAN_MLKEM512_CLEAN_poly_add(r, r, &t);
    }

    PQCLEAN_MLKEM512_CLEAN_poly_reduce(r);
}

void PQCLEAN_MLKEM512_CLEAN_polyvec_compress(uint8_t r[KYBER_POLYVECCOMPRESSEDBYTES], const polyvec *a)
{
    unsigned int i, j, k;
    uint64_t d0;

    uint16_t t[4];
    for (i = 0; i < K; i++) {
	for (j = 0; j < N / 4; j++) {
	    for (k = 0; k < 4; k++) {
		t[k]  = a->vec[i].coeffs[4 * j + k];
		t[k] += ((int16_t)t[k] >> 15) & Q;

		d0 = t[k];
		d0 <<= 10;
		d0 += 1665;
		d0 *= 1290167;
		d0 >>= 32;
		t[k] = d0 & 0x3ff;
	    }

	    r[0] = (uint8_t)(t[0] >> 0);
	    r[1] = (uint8_t)((t[0] >> 8) | (t[1] << 2));
	    r[2] = (uint8_t)((t[1] >> 6) | (t[2] << 4));
	    r[3] = (uint8_t)((t[2] >> 4) | (t[3] << 6));
	    r[4] = (uint8_t)(t[3] >> 2);
	    r += 5;
	}
    }
}

void PQCLEAN_MLKEM512_CLEAN_polyvec_decompress(polyvec *r, const uint8_t a[KYBER_POLYVECCOMPRESSEDBYTES])
{
    unsigned int i, j, k;

    uint16_t t[4];
    for (i = 0; i < K; i++) {
	for (j = 0; j < N / 4; j++) {
	    t[0] = (a[0] >> 0) | ((uint16_t)a[1] << 8);
	    t[1] = (a[1] >> 2) | ((uint16_t)a[2] << 6);
	    t[2] = (a[2] >> 4) | ((uint16_t)a[3] << 4);
	    t[3] = (a[3] >> 6) | ((uint16_t)a[4] << 2);
	    a += 5;

	    for (k = 0; k < 4; k++) {
		r->vec[i].coeffs[4 * j + k] = ((uint32_t)(t[k] & 0x3FF) * Q + 512) >> 10;
	    }
	}
    }
}

static inline void _pack_pk(uint8_t r[KYBER_INDCPA_PUBLICKEYBYTES], polyvec *pk, const uint8_t seed[SYMBYTES])
{
    PQCLEAN_MLKEM512_CLEAN_polyvec_tobytes(r, pk);
    memcpy(r + KYBER_POLYVECBYTES, seed, SYMBYTES);
}

static inline void _unpack_pk(polyvec *pk, uint8_t seed[SYMBYTES], const uint8_t packedpk[KYBER_INDCPA_PUBLICKEYBYTES])
{
    PQCLEAN_MLKEM512_CLEAN_polyvec_frombytes(pk, packedpk);
    memcpy(seed, packedpk + KYBER_POLYVECBYTES, SYMBYTES);
}

static inline void _pack_sk(uint8_t r[KYBER_INDCPA_SECRETKEYBYTES], polyvec *sk)
{
    PQCLEAN_MLKEM512_CLEAN_polyvec_tobytes(r, sk);
}

static inline void _unpack_sk(polyvec *sk, const uint8_t packedsk[KYBER_INDCPA_SECRETKEYBYTES])
{
    PQCLEAN_MLKEM512_CLEAN_polyvec_frombytes(sk, packedsk);
}

static inline void _pack_ciphertext(uint8_t r[KYBER_INDCPA_BYTES], polyvec *b, poly *v) {
    PQCLEAN_MLKEM512_CLEAN_polyvec_compress(r, b);
    PQCLEAN_MLKEM512_CLEAN_poly_compress(r + KYBER_POLYVECCOMPRESSEDBYTES, v);
}

static inline void _unpack_ciphertext(polyvec *b, poly *v, const uint8_t c[KYBER_INDCPA_BYTES]) {
    PQCLEAN_MLKEM512_CLEAN_polyvec_decompress(b, c);
    PQCLEAN_MLKEM512_CLEAN_poly_decompress(v, c + KYBER_POLYVECCOMPRESSEDBYTES);
}


void PQCLEAN_MLKEM512_CLEAN_indcpa_keypair_derand(uint8_t pk[KYBER_INDCPA_PUBLICKEYBYTES], uint8_t sk[KYBER_INDCPA_SECRETKEYBYTES], const uint8_t coins[SYMBYTES])
{
    unsigned int i;
    uint8_t buf[2 * SYMBYTES];
    const uint8_t *publicseed = buf;
    const uint8_t *noiseseed = buf + SYMBYTES;
    uint8_t nonce = 0;
    polyvec a[K], e, pkpv, skpv;

    memcpy(buf, coins, SYMBYTES);
    buf[SYMBYTES] = K;
    hash_g(buf, buf, SYMBYTES + 1);

    gen_a(a, publicseed);

    for (i = 0; i < K; i++) {
	PQCLEAN_MLKEM512_CLEAN_poly_getnoise_eta1(&skpv.vec[i], noiseseed, nonce++);
    }
    for (i = 0; i < K; i++) {
	PQCLEAN_MLKEM512_CLEAN_poly_getnoise_eta1(&e.vec[i], noiseseed, nonce++);
    }

    PQCLEAN_MLKEM512_CLEAN_polyvec_ntt(&skpv);
    PQCLEAN_MLKEM512_CLEAN_polyvec_ntt(&e);

    for (i = 0; i < K; i++) {
	PQCLEAN_MLKEM512_CLEAN_polyvec_basemul_acc_montgomery(&pkpv.vec[i], &a[i], &skpv);
	PQCLEAN_MLKEM512_CLEAN_poly_tomont(&pkpv.vec[i]);
    }

    PQCLEAN_MLKEM512_CLEAN_polyvec_add(&pkpv, &pkpv, &e);
    PQCLEAN_MLKEM512_CLEAN_polyvec_reduce(&pkpv);

    _pack_sk(sk, &skpv);
    _pack_pk(pk, &pkpv, publicseed);
}

void PQCLEAN_MLKEM512_CLEAN_indcpa_enc(uint8_t c[KYBER_INDCPA_BYTES], const uint8_t m[KYBER_INDCPA_MSGBYTES], const uint8_t pk[KYBER_INDCPA_PUBLICKEYBYTES], const uint8_t coins[SYMBYTES])
{
    unsigned int i;
    uint8_t seed[SYMBYTES];
    uint8_t nonce = 0;
    polyvec sp, pkpv, ep, at[K], b;
    poly v, k, epp;

    _unpack_pk(&pkpv, seed, pk);
    PQCLEAN_MLKEM512_CLEAN_poly_frommsg(&k, m);
    gen_at(at, seed);

    for (i = 0; i < K; i++) {
	PQCLEAN_MLKEM512_CLEAN_poly_getnoise_eta1(sp.vec + i, coins, nonce++);
    }
    for (i = 0; i < K; i++) {
	PQCLEAN_MLKEM512_CLEAN_poly_getnoise_eta2(ep.vec + i, coins, nonce++);
    }
    PQCLEAN_MLKEM512_CLEAN_poly_getnoise_eta2(&epp, coins, nonce++);

    PQCLEAN_MLKEM512_CLEAN_polyvec_ntt(&sp);

    for (i = 0; i < K; i++) {
	PQCLEAN_MLKEM512_CLEAN_polyvec_basemul_acc_montgomery(&b.vec[i], &at[i], &sp);
    }

    PQCLEAN_MLKEM512_CLEAN_polyvec_basemul_acc_montgomery(&v, &pkpv, &sp);

    PQCLEAN_MLKEM512_CLEAN_polyvec_invntt_tomont(&b);
    PQCLEAN_MLKEM512_CLEAN_poly_invntt_tomont(&v);

    PQCLEAN_MLKEM512_CLEAN_polyvec_add(&b, &b, &ep);
    PQCLEAN_MLKEM512_CLEAN_poly_add(&v, &v, &epp);
    PQCLEAN_MLKEM512_CLEAN_poly_add(&v, &v, &k);
    PQCLEAN_MLKEM512_CLEAN_polyvec_reduce(&b);
    PQCLEAN_MLKEM512_CLEAN_poly_reduce(&v);

    _pack_ciphertext(c, &b, &v);
}

void PQCLEAN_MLKEM512_CLEAN_indcpa_dec(uint8_t m[KYBER_INDCPA_MSGBYTES], const uint8_t c[KYBER_INDCPA_BYTES], const uint8_t sk[KYBER_INDCPA_SECRETKEYBYTES])
{
    polyvec b, skpv;
    poly v, mp;

    _unpack_ciphertext(&b, &v, c);
    _unpack_sk(&skpv, sk);

    PQCLEAN_MLKEM512_CLEAN_polyvec_ntt(&b);
    PQCLEAN_MLKEM512_CLEAN_polyvec_basemul_acc_montgomery(&mp, &skpv, &b);
    PQCLEAN_MLKEM512_CLEAN_poly_invntt_tomont(&mp);

    PQCLEAN_MLKEM512_CLEAN_poly_sub(&mp, &v, &mp);
    PQCLEAN_MLKEM512_CLEAN_poly_reduce(&mp);

    PQCLEAN_MLKEM512_CLEAN_poly_tomsg(m, &mp);
}

int PQCLEAN_MLKEM512_CLEAN_crypto_kem_keypair_derand(uint8_t *pk, uint8_t *sk, const uint8_t *coins)
{
    PQCLEAN_MLKEM512_CLEAN_indcpa_keypair_derand(pk, sk, coins);
    memcpy(sk + KYBER_INDCPA_SECRETKEYBYTES, pk, KYBER_PUBLICKEYBYTES);
    hash_h(sk + KYBER_SECRETKEYBYTES - 2 * SYMBYTES, pk, KYBER_PUBLICKEYBYTES);
    memcpy(sk + KYBER_SECRETKEYBYTES - SYMBYTES, coins + SYMBYTES, SYMBYTES);
    return 0;
}

int PQCLEAN_MLKEM512_CLEAN_crypto_kem_keypair(uint8_t *pk, uint8_t *sk)
{
    uint8_t coins[2 * SYMBYTES];
    randombytes(coins, 2 * SYMBYTES);
    PQCLEAN_MLKEM512_CLEAN_crypto_kem_keypair_derand(pk, sk, coins);
    return 0;
}

int PQCLEAN_MLKEM512_CLEAN_crypto_kem_enc_derand(uint8_t *ct, uint8_t *ss, const uint8_t *pk, const uint8_t *coins)
{
    uint8_t buf[2 * SYMBYTES];
    uint8_t kr[2 * SYMBYTES];

    memcpy(buf, coins, SYMBYTES);

    hash_h(buf + SYMBYTES, pk, KYBER_PUBLICKEYBYTES);
    hash_g(kr, buf, 2 * SYMBYTES);

    PQCLEAN_MLKEM512_CLEAN_indcpa_enc(ct, buf, pk, kr + SYMBYTES);

    memcpy(ss, kr, SYMBYTES);
    return 0;
}

int PQCLEAN_MLKEM512_CLEAN_crypto_kem_enc(uint8_t *ct, uint8_t *ss, const uint8_t *pk)
{
    uint8_t coins[SYMBYTES];
    randombytes(coins, SYMBYTES);
    PQCLEAN_MLKEM512_CLEAN_crypto_kem_enc_derand(ct, ss, pk, coins);
    return 0;
}

int PQCLEAN_MLKEM512_CLEAN_crypto_kem_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk)
{
    int fail;
    uint8_t buf[2 * SYMBYTES];
    uint8_t kr[2 * SYMBYTES];
    uint8_t cmp[KYBER_CIPHERTEXTBYTES + SYMBYTES];
    const uint8_t *pk = sk + KYBER_INDCPA_SECRETKEYBYTES;

    PQCLEAN_MLKEM512_CLEAN_indcpa_dec(buf, ct, sk);

    memcpy(buf + SYMBYTES, sk + KYBER_SECRETKEYBYTES - 2 * SYMBYTES, SYMBYTES);
    hash_g(kr, buf, 2 * SYMBYTES);

    PQCLEAN_MLKEM512_CLEAN_indcpa_enc(cmp, buf, pk, kr + SYMBYTES);

    fail = PQCLEAN_MLKEM512_CLEAN_verify(ct, cmp, KYBER_CIPHERTEXTBYTES);

    rkprf(ss, sk + KYBER_SECRETKEYBYTES - SYMBYTES, ct);

    PQCLEAN_MLKEM512_CLEAN_cmov(ss, kr, SYMBYTES, (uint8_t) (1 - fail));

    return 0;
}
