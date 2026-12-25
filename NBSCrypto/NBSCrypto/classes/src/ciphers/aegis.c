//
//	aegis.c
//	Authors / Developers		: Hongjun Wu, Bart Preneel, Frank Denis, Samuel Lucas, F.E.R. Scotoni
//	Last Modified (Original)	: 2013
//

#include "nbs_crypto.h"


#pragma mark DESCRIPTOR
const struct cipher_descriptor aegis_desc =
{
    "aegis",
    1,
    16, 32, 16, 10,
    NULL,
    NULL,
    NULL,
    NULL
};




#pragma mark - DEFINES

#define LOAD32LE(p) (				\
    ((uint32_t)(((uint8_t *)(p))[0]) <<  0) |	\
    ((uint32_t)(((uint8_t *)(p))[1]) <<  8) |	\
    ((uint32_t)(((uint8_t *)(p))[2]) << 16) |	\
    ((uint32_t)(((uint8_t *)(p))[3]) << 24))

#define STORE32LE(a, p)					\
    ((uint8_t *)(p))[0] = ((uint32_t)(a) >>  0) & 0xFFU,\
    ((uint8_t *)(p))[1] = ((uint32_t)(a) >>  8) & 0xFFU,\
    ((uint8_t *)(p))[2] = ((uint32_t)(a) >> 16) & 0xFFU,\
    ((uint8_t *)(p))[3] = ((uint32_t)(a) >> 24) & 0xFFU

#define STORE64LE(a, p)					\
    ((uint8_t *)(p))[0] = ((uint64_t)(a) >>  0) & 0xFFU,\
    ((uint8_t *)(p))[1] = ((uint64_t)(a) >>  8) & 0xFFU,\
    ((uint8_t *)(p))[2] = ((uint64_t)(a) >> 16) & 0xFFU,\
    ((uint8_t *)(p))[3] = ((uint64_t)(a) >> 24) & 0xFFU,\
    ((uint8_t *)(p))[4] = ((uint64_t)(a) >> 32) & 0xFFU,\
    ((uint8_t *)(p))[5] = ((uint64_t)(a) >> 40) & 0xFFU,\
    ((uint8_t *)(p))[6] = ((uint64_t)(a) >> 48) & 0xFFU,\
    ((uint8_t *)(p))[7] = ((uint64_t)(a) >> 56) & 0xFFU

#define ROL32(a, n) (((a) << ((n) & 31)) | ((a) >> ((32 - (n)) & 31)))


static const uint32_t c0[4] = {
    0x02010100, 0x0D080503, 0x59372215, 0x6279E990
};

static const uint32_t c1[4] = {
    0x55183DDB, 0xF12FC26D, 0x42311120, 0xDD28B573
};

static const uint32_t te[256] = {
    0xA56363C6, 0x847C7CF8, 0x997777EE, 0x8D7B7BF6, 0x0DF2F2FF, 0xBD6B6BD6, 0xB16F6FDE, 0x54C5C591,
    0x50303060, 0x03010102, 0xA96767CE, 0x7D2B2B56, 0x19FEFEE7, 0x62D7D7B5, 0xE6ABAB4D, 0x9A7676EC,
    0x45CACA8F, 0x9D82821F, 0x40C9C989, 0x877D7DFA, 0x15FAFAEF, 0xEB5959B2, 0xC947478E, 0x0BF0F0FB,
    0xECADAD41, 0x67D4D4B3, 0xFDA2A25F, 0xEAAFAF45, 0xBF9C9C23, 0xF7A4A453, 0x967272E4, 0x5BC0C09B,
    0xC2B7B775, 0x1CFDFDE1, 0xAE93933D, 0x6A26264C, 0x5A36366C, 0x413F3F7E, 0x02F7F7F5, 0x4FCCCC83,
    0x5C343468, 0xF4A5A551, 0x34E5E5D1, 0x08F1F1F9, 0x937171E2, 0x73D8D8AB, 0x53313162, 0x3F15152A,
    0x0C040408, 0x52C7C795, 0x65232346, 0x5EC3C39D, 0x28181830, 0xA1969637, 0x0F05050A, 0xB59A9A2F,
    0x0907070E, 0x36121224, 0x9B80801B, 0x3DE2E2DF, 0x26EBEBCD, 0x6927274E, 0xCDB2B27F, 0x9F7575EA,
    0x1B090912, 0x9E83831D, 0x742C2C58, 0x2E1A1A34, 0x2D1B1B36, 0xB26E6EDC, 0xEE5A5AB4, 0xFBA0A05B,
    0xF65252A4, 0x4D3B3B76, 0x61D6D6B7, 0xCEB3B37D, 0x7B292952, 0x3EE3E3DD, 0x712F2F5E, 0x97848413,
    0xF55353A6, 0x68D1D1B9, 0x00000000, 0x2CEDEDC1, 0x60202040, 0x1FFCFCE3, 0xC8B1B179, 0xED5B5BB6,
    0xBE6A6AD4, 0x46CBCB8D, 0xD9BEBE67, 0x4B393972, 0xDE4A4A94, 0xD44C4C98, 0xE85858B0, 0x4ACFCF85,
    0x6BD0D0BB, 0x2AEFEFC5, 0xE5AAAA4F, 0x16FBFBED, 0xC5434386, 0xD74D4D9A, 0x55333366, 0x94858511,
    0xCF45458A, 0x10F9F9E9, 0x06020204, 0x817F7FFE, 0xF05050A0, 0x443C3C78, 0xBA9F9F25, 0xE3A8A84B,
    0xF35151A2, 0xFEA3A35D, 0xC0404080, 0x8A8F8F05, 0xAD92923F, 0xBC9D9D21, 0x48383870, 0x04F5F5F1,
    0xDFBCBC63, 0xC1B6B677, 0x75DADAAF, 0x63212142, 0x30101020, 0x1AFFFFE5, 0x0EF3F3FD, 0x6DD2D2BF,
    0x4CCDCD81, 0x140C0C18, 0x35131326, 0x2FECECC3, 0xE15F5FBE, 0xA2979735, 0xCC444488, 0x3917172E,
    0x57C4C493, 0xF2A7A755, 0x827E7EFC, 0x473D3D7A, 0xAC6464C8, 0xE75D5DBA, 0x2B191932, 0x957373E6,
    0xA06060C0, 0x98818119, 0xD14F4F9E, 0x7FDCDCA3, 0x66222244, 0x7E2A2A54, 0xAB90903B, 0x8388880B,
    0xCA46468C, 0x29EEEEC7, 0xD3B8B86B, 0x3C141428, 0x79DEDEA7, 0xE25E5EBC, 0x1D0B0B16, 0x76DBDBAD,
    0x3BE0E0DB, 0x56323264, 0x4E3A3A74, 0x1E0A0A14, 0xDB494992, 0x0A06060C, 0x6C242448, 0xE45C5CB8,
    0x5DC2C29F, 0x6ED3D3BD, 0xEFACAC43, 0xA66262C4, 0xA8919139, 0xA4959531, 0x37E4E4D3, 0x8B7979F2,
    0x32E7E7D5, 0x43C8C88B, 0x5937376E, 0xB76D6DDA, 0x8C8D8D01, 0x64D5D5B1, 0xD24E4E9C, 0xE0A9A949,
    0xB46C6CD8, 0xFA5656AC, 0x07F4F4F3, 0x25EAEACF, 0xAF6565CA, 0x8E7A7AF4, 0xE9AEAE47, 0x18080810,
    0xD5BABA6F, 0x887878F0, 0x6F25254A, 0x722E2E5C, 0x241C1C38, 0xF1A6A657, 0xC7B4B473, 0x51C6C697,
    0x23E8E8CB, 0x7CDDDDA1, 0x9C7474E8, 0x211F1F3E, 0xDD4B4B96, 0xDCBDBD61, 0x868B8B0D, 0x858A8A0F,
    0x907070E0, 0x423E3E7C, 0xC4B5B571, 0xAA6666CC, 0xD8484890, 0x05030306, 0x01F6F6F7, 0x120E0E1C,
    0xA36161C2, 0x5F35356A, 0xF95757AE, 0xD0B9B969, 0x91868617, 0x58C1C199, 0x271D1D3A, 0xB99E9E27,
    0x38E1E1D9, 0x13F8F8EB, 0xB398982B, 0x33111122, 0xBB6969D2, 0x70D9D9A9, 0x898E8E07, 0xA7949433,
    0xB69B9B2D, 0x221E1E3C, 0x92878715, 0x20E9E9C9, 0x49CECE87, 0xFF5555AA, 0x78282850, 0x7ADFDFA5,
    0x8F8C8C03, 0xF8A1A159, 0x80898909, 0x170D0D1A, 0xDABFBF65, 0x31E6E6D7, 0xC6424284, 0xB86868D0,
    0xC3414182, 0xB0999929, 0x772D2D5A, 0x110F0F1E, 0xCBB0B07B, 0xFC5454A8, 0xD6BBBB6D, 0x3A16162C
};




#pragma mark - INLINE
static inline void _aesRound(uint32_t *output, const uint32_t *input, const uint32_t *rk)
{
    uint32_t s0, s1, s2, s3;
    uint32_t t0, t1, t2, t3;
    uint32_t temp;

    s0 = input[0];
    s1 = input[1];
    s2 = input[2];
    s3 = input[3];

    t0 = te[s0 & 0xFF];
    temp = te[(s1 >>  8) & 0xFF];
    t0 ^= ROL32(temp, 8);
    temp = te[(s2 >> 16) & 0xFF];
    t0 ^= ROL32(temp, 16);
    temp = te[(s3 >> 24) & 0xFF];
    t0 ^= ROL32(temp, 24);

    t1 = te[s1 & 0xFF];
    temp = te[(s2 >>  8) & 0xFF];
    t1 ^= ROL32(temp, 8);
    temp = te[(s3 >> 16) & 0xFF];
    t1 ^= ROL32(temp, 16);
    temp = te[(s0 >> 24) & 0xFF];
    t1 ^= ROL32(temp, 24);

    t2 = te[s2 & 0xFF];
    temp = te[(s3 >>  8) & 0xFF];
    t2 ^= ROL32(temp, 8);
    temp = te[(s0 >> 16) & 0xFF];
    t2 ^= ROL32(temp, 16);
    temp = te[(s1 >> 24) & 0xFF];
    t2 ^= ROL32(temp, 24);

    t3 = te[s3 & 0xFF];
    temp = te[(s0 >>  8) & 0xFF];
    t3 ^= ROL32(temp, 8);
    temp = te[(s1 >> 16) & 0xFF];
    t3 ^= ROL32(temp, 16);
    temp = te[(s2 >> 24) & 0xFF];
    t3 ^= ROL32(temp, 24);

    output[0] = t0 ^ rk[0];
    output[1] = t1 ^ rk[1];
    output[2] = t2 ^ rk[2];
    output[3] = t3 ^ rk[3];
}

static inline void _aegis128l_update(const uint8_t *m0, const uint8_t *m1, cipher_state *cs)
{
    uint32_t s7[4];

    s7[0] = cs->aegis.s128[7][0];
    s7[1] = cs->aegis.s128[7][1];
    s7[2] = cs->aegis.s128[7][2];
    s7[3] = cs->aegis.s128[7][3];

    _aesRound(cs->aegis.s128[7], cs->aegis.s128[6], cs->aegis.s128[7]);
    _aesRound(cs->aegis.s128[6], cs->aegis.s128[5], cs->aegis.s128[6]);
    _aesRound(cs->aegis.s128[5], cs->aegis.s128[4], cs->aegis.s128[5]);

    cs->aegis.s128[4][0] ^= LOAD32LE(m1);
    cs->aegis.s128[4][1] ^= LOAD32LE(m1 +  4);
    cs->aegis.s128[4][2] ^= LOAD32LE(m1 +  8);
    cs->aegis.s128[4][3] ^= LOAD32LE(m1 + 12);

    _aesRound(cs->aegis.s128[4], cs->aegis.s128[3], cs->aegis.s128[4]);
    _aesRound(cs->aegis.s128[3], cs->aegis.s128[2], cs->aegis.s128[3]);
    _aesRound(cs->aegis.s128[2], cs->aegis.s128[1], cs->aegis.s128[2]);
    _aesRound(cs->aegis.s128[1], cs->aegis.s128[0], cs->aegis.s128[1]);

    cs->aegis.s128[0][0] ^= LOAD32LE(m0);
    cs->aegis.s128[0][1] ^= LOAD32LE(m0 +  4);
    cs->aegis.s128[0][2] ^= LOAD32LE(m0 +  8);
    cs->aegis.s128[0][3] ^= LOAD32LE(m0 + 12);

    _aesRound(cs->aegis.s128[0], s7, cs->aegis.s128[0]);
}

static inline void _aegis256_update(const uint8_t *m, cipher_state *cs)
{
    uint32_t s5[4];

    s5[0] = cs->aegis.s256[5][0];
    s5[1] = cs->aegis.s256[5][1];
    s5[2] = cs->aegis.s256[5][2];
    s5[3] = cs->aegis.s256[5][3];

    _aesRound(cs->aegis.s256[5], cs->aegis.s256[4], cs->aegis.s256[5]);
    _aesRound(cs->aegis.s256[4], cs->aegis.s256[3], cs->aegis.s256[4]);
    _aesRound(cs->aegis.s256[3], cs->aegis.s256[2], cs->aegis.s256[3]);
    _aesRound(cs->aegis.s256[2], cs->aegis.s256[1], cs->aegis.s256[2]);
    _aesRound(cs->aegis.s256[1], cs->aegis.s256[0], cs->aegis.s256[1]);

    cs->aegis.s256[0][0] ^= LOAD32LE(m);
    cs->aegis.s256[0][1] ^= LOAD32LE(m + 4);
    cs->aegis.s256[0][2] ^= LOAD32LE(m + 8);
    cs->aegis.s256[0][3] ^= LOAD32LE(m + 12);

    _aesRound(cs->aegis.s256[0], s5, cs->aegis.s256[0]);
}

static inline void _aegis128l_absorb(const uint8_t *ai, cipher_state *cs)
{
    _aegis128l_update(ai, ai + 16, cs);
}

static inline void _aegis256_absorb(const uint8_t *ai, cipher_state *cs)
{
    _aegis256_update(ai, cs);
}

static inline void _aegis128l_enc(const uint8_t *xi, uint8_t *ci, cipher_state *cs)
{
    uint32_t z0[4];
    uint32_t z1[4];

    z0[0] = cs->aegis.s128[1][0] ^ cs->aegis.s128[6][0] ^ (cs->aegis.s128[2][0] & cs->aegis.s128[3][0]);
    z0[1] = cs->aegis.s128[1][1] ^ cs->aegis.s128[6][1] ^ (cs->aegis.s128[2][1] & cs->aegis.s128[3][1]);
    z0[2] = cs->aegis.s128[1][2] ^ cs->aegis.s128[6][2] ^ (cs->aegis.s128[2][2] & cs->aegis.s128[3][2]);
    z0[3] = cs->aegis.s128[1][3] ^ cs->aegis.s128[6][3] ^ (cs->aegis.s128[2][3] & cs->aegis.s128[3][3]);

    z1[0] = cs->aegis.s128[2][0] ^ cs->aegis.s128[5][0] ^ (cs->aegis.s128[6][0] & cs->aegis.s128[7][0]);
    z1[1] = cs->aegis.s128[2][1] ^ cs->aegis.s128[5][1] ^ (cs->aegis.s128[6][1] & cs->aegis.s128[7][1]);
    z1[2] = cs->aegis.s128[2][2] ^ cs->aegis.s128[5][2] ^ (cs->aegis.s128[6][2] & cs->aegis.s128[7][2]);
    z1[3] = cs->aegis.s128[2][3] ^ cs->aegis.s128[5][3] ^ (cs->aegis.s128[6][3] & cs->aegis.s128[7][3]);

    z0[0] ^= LOAD32LE(xi);
    z0[1] ^= LOAD32LE(xi + 4);
    z0[2] ^= LOAD32LE(xi + 8);
    z0[3] ^= LOAD32LE(xi + 12);

    z1[0] ^= LOAD32LE(xi + 16);
    z1[1] ^= LOAD32LE(xi + 20);
    z1[2] ^= LOAD32LE(xi + 24);
    z1[3] ^= LOAD32LE(xi + 28);

    _aegis128l_update(xi, xi + 16, cs);

    STORE32LE(z0[0], ci);
    STORE32LE(z0[1], ci + 4);
    STORE32LE(z0[2], ci + 8);
    STORE32LE(z0[3], ci + 12);
    STORE32LE(z1[0], ci + 16);
    STORE32LE(z1[1], ci + 20);
    STORE32LE(z1[2], ci + 24);
    STORE32LE(z1[3], ci + 28);
}

static inline void _aegis256_enc(const uint8_t *xi, uint8_t *ci, cipher_state *cs)
{
    uint32_t z[4];

    z[0] = cs->aegis.s256[1][0] ^ cs->aegis.s256[4][0] ^ cs->aegis.s256[5][0] ^ (cs->aegis.s256[2][0] & cs->aegis.s256[3][0]);
    z[1] = cs->aegis.s256[1][1] ^ cs->aegis.s256[4][1] ^ cs->aegis.s256[5][1] ^ (cs->aegis.s256[2][1] & cs->aegis.s256[3][1]);
    z[2] = cs->aegis.s256[1][2] ^ cs->aegis.s256[4][2] ^ cs->aegis.s256[5][2] ^ (cs->aegis.s256[2][2] & cs->aegis.s256[3][2]);
    z[3] = cs->aegis.s256[1][3] ^ cs->aegis.s256[4][3] ^ cs->aegis.s256[5][3] ^ (cs->aegis.s256[2][3] & cs->aegis.s256[3][3]);

    z[0] ^= LOAD32LE(xi);
    z[1] ^= LOAD32LE(xi + 4);
    z[2] ^= LOAD32LE(xi + 8);
    z[3] ^= LOAD32LE(xi + 12);

    _aegis256_update(xi, cs);

    STORE32LE(z[0], ci);
    STORE32LE(z[1], ci + 4);
    STORE32LE(z[2], ci + 8);
    STORE32LE(z[3], ci + 12);
}

static inline void _aegis128l_dec(const uint8_t *ci, uint8_t *xi, cipher_state *cs)
{
    uint32_t z0[4];
    uint32_t z1[4];

    z0[0] = cs->aegis.s128[1][0] ^ cs->aegis.s128[6][0] ^ (cs->aegis.s128[2][0] & cs->aegis.s128[3][0]);
    z0[1] = cs->aegis.s128[1][1] ^ cs->aegis.s128[6][1] ^ (cs->aegis.s128[2][1] & cs->aegis.s128[3][1]);
    z0[2] = cs->aegis.s128[1][2] ^ cs->aegis.s128[6][2] ^ (cs->aegis.s128[2][2] & cs->aegis.s128[3][2]);
    z0[3] = cs->aegis.s128[1][3] ^ cs->aegis.s128[6][3] ^ (cs->aegis.s128[2][3] & cs->aegis.s128[3][3]);

    z1[0] = cs->aegis.s128[2][0] ^ cs->aegis.s128[5][0] ^ (cs->aegis.s128[6][0] & cs->aegis.s128[7][0]);
    z1[1] = cs->aegis.s128[2][1] ^ cs->aegis.s128[5][1] ^ (cs->aegis.s128[6][1] & cs->aegis.s128[7][1]);
    z1[2] = cs->aegis.s128[2][2] ^ cs->aegis.s128[5][2] ^ (cs->aegis.s128[6][2] & cs->aegis.s128[7][2]);
    z1[3] = cs->aegis.s128[2][3] ^ cs->aegis.s128[5][3] ^ (cs->aegis.s128[6][3] & cs->aegis.s128[7][3]);

    z0[0] ^= LOAD32LE(ci);
    z0[1] ^= LOAD32LE(ci +  4);
    z0[2] ^= LOAD32LE(ci +  8);
    z0[3] ^= LOAD32LE(ci + 12);

    z1[0] ^= LOAD32LE(ci + 16);
    z1[1] ^= LOAD32LE(ci + 20);
    z1[2] ^= LOAD32LE(ci + 24);
    z1[3] ^= LOAD32LE(ci + 28);

    STORE32LE(z0[0], xi);
    STORE32LE(z0[1], xi +  4);
    STORE32LE(z0[2], xi +  8);
    STORE32LE(z0[3], xi + 12);
    STORE32LE(z1[0], xi + 16);
    STORE32LE(z1[1], xi + 20);
    STORE32LE(z1[2], xi + 24);
    STORE32LE(z1[3], xi + 28);

    _aegis128l_update(xi, xi + 16, cs);
}

static inline void _aegis256_dec(const uint8_t *ci, uint8_t *xi, cipher_state *cs)
{
    uint32_t z[4];

    z[0] = cs->aegis.s256[1][0] ^ cs->aegis.s256[4][0] ^ cs->aegis.s256[5][0] ^ (cs->aegis.s256[2][0] & cs->aegis.s256[3][0]);
    z[1] = cs->aegis.s256[1][1] ^ cs->aegis.s256[4][1] ^ cs->aegis.s256[5][1] ^ (cs->aegis.s256[2][1] & cs->aegis.s256[3][1]);
    z[2] = cs->aegis.s256[1][2] ^ cs->aegis.s256[4][2] ^ cs->aegis.s256[5][2] ^ (cs->aegis.s256[2][2] & cs->aegis.s256[3][2]);
    z[3] = cs->aegis.s256[1][3] ^ cs->aegis.s256[4][3] ^ cs->aegis.s256[5][3] ^ (cs->aegis.s256[2][3] & cs->aegis.s256[3][3]);

    z[0] ^= LOAD32LE(ci);
    z[1] ^= LOAD32LE(ci +  4);
    z[2] ^= LOAD32LE(ci +  8);
    z[3] ^= LOAD32LE(ci + 12);

    STORE32LE(z[0], xi);
    STORE32LE(z[1], xi +  4);
    STORE32LE(z[2], xi +  8);
    STORE32LE(z[3], xi + 12);

    _aegis256_update(xi, cs);
}

static inline void _aegis128l_dec_partial(const uint8_t *cn, uint8_t *xn, size_t length, cipher_state *cs)
{
    uint8_t t[32];
    uint32_t z0[4];
    uint32_t z1[4];

    z0[0] = cs->aegis.s128[1][0] ^ cs->aegis.s128[6][0] ^ (cs->aegis.s128[2][0] & cs->aegis.s128[3][0]);
    z0[1] = cs->aegis.s128[1][1] ^ cs->aegis.s128[6][1] ^ (cs->aegis.s128[2][1] & cs->aegis.s128[3][1]);
    z0[2] = cs->aegis.s128[1][2] ^ cs->aegis.s128[6][2] ^ (cs->aegis.s128[2][2] & cs->aegis.s128[3][2]);
    z0[3] = cs->aegis.s128[1][3] ^ cs->aegis.s128[6][3] ^ (cs->aegis.s128[2][3] & cs->aegis.s128[3][3]);

    z1[0] = cs->aegis.s128[2][0] ^ cs->aegis.s128[5][0] ^ (cs->aegis.s128[6][0] & cs->aegis.s128[7][0]);
    z1[1] = cs->aegis.s128[2][1] ^ cs->aegis.s128[5][1] ^ (cs->aegis.s128[6][1] & cs->aegis.s128[7][1]);
    z1[2] = cs->aegis.s128[2][2] ^ cs->aegis.s128[5][2] ^ (cs->aegis.s128[6][2] & cs->aegis.s128[7][2]);
    z1[3] = cs->aegis.s128[2][3] ^ cs->aegis.s128[5][3] ^ (cs->aegis.s128[6][3] & cs->aegis.s128[7][3]);

    memset(t, 0, 32);
    memcpy(t, cn, length);

    z0[0] ^= LOAD32LE(t);
    z0[1] ^= LOAD32LE(t + 4);
    z0[2] ^= LOAD32LE(t + 8);
    z0[3] ^= LOAD32LE(t + 12);

    z1[0] ^= LOAD32LE(t + 16);
    z1[1] ^= LOAD32LE(t + 20);
    z1[2] ^= LOAD32LE(t + 24);
    z1[3] ^= LOAD32LE(t + 28);

    STORE32LE(z0[0], t);
    STORE32LE(z0[1], t + 4);
    STORE32LE(z0[2], t + 8);
    STORE32LE(z0[3], t + 12);
    STORE32LE(z1[0], t + 16);
    STORE32LE(z1[1], t + 20);
    STORE32LE(z1[2], t + 24);
    STORE32LE(z1[3], t + 28);

    memcpy(xn, t, length);
    memset(t + length, 0, 32 - length);

    _aegis128l_update(t, t + 16, cs);
}

void _aegis256_dec_partial(const uint8_t *cn, uint8_t *xn, size_t length, cipher_state *cs)
{
    uint8_t t[16];
    uint32_t z[4];

    z[0] = cs->aegis.s256[1][0] ^ cs->aegis.s256[4][0] ^ cs->aegis.s256[5][0] ^ (cs->aegis.s256[2][0] & cs->aegis.s256[3][0]);
    z[1] = cs->aegis.s256[1][1] ^ cs->aegis.s256[4][1] ^ cs->aegis.s256[5][1] ^ (cs->aegis.s256[2][1] & cs->aegis.s256[3][1]);
    z[2] = cs->aegis.s256[1][2] ^ cs->aegis.s256[4][2] ^ cs->aegis.s256[5][2] ^ (cs->aegis.s256[2][2] & cs->aegis.s256[3][2]);
    z[3] = cs->aegis.s256[1][3] ^ cs->aegis.s256[4][3] ^ cs->aegis.s256[5][3] ^ (cs->aegis.s256[2][3] & cs->aegis.s256[3][3]);

    memset(t, 0, 16);
    memcpy(t, cn, length);

    z[0] ^= LOAD32LE(t);
    z[1] ^= LOAD32LE(t +  4);
    z[2] ^= LOAD32LE(t +  8);
    z[3] ^= LOAD32LE(t + 12);

    STORE32LE(z[0], t);
    STORE32LE(z[1], t +  4);
    STORE32LE(z[2], t +  8);
    STORE32LE(z[3], t + 12);

    memcpy(xn, t, length);
    memset(t + length, 0, 16 - length);
    _aegis256_update(t, cs);
}

static inline void _aegis128l_init(const uint8_t *key, const uint8_t *nonce, cipher_state *cs)
{
    int i;

    cs->aegis.s128[0][0] = LOAD32LE(key)	^ LOAD32LE(nonce);
    cs->aegis.s128[0][1] = LOAD32LE(key +  4)	^ LOAD32LE(nonce +  4);
    cs->aegis.s128[0][2] = LOAD32LE(key +  8)	^ LOAD32LE(nonce +  8);
    cs->aegis.s128[0][3] = LOAD32LE(key + 12)	^ LOAD32LE(nonce + 12);

    cs->aegis.s128[1][0] = c1[0];
    cs->aegis.s128[1][1] = c1[1];
    cs->aegis.s128[1][2] = c1[2];
    cs->aegis.s128[1][3] = c1[3];

    cs->aegis.s128[2][0] = c0[0];
    cs->aegis.s128[2][1] = c0[1];
    cs->aegis.s128[2][2] = c0[2];
    cs->aegis.s128[2][3] = c0[3];

    cs->aegis.s128[3][0] = c1[0];
    cs->aegis.s128[3][1] = c1[1];
    cs->aegis.s128[3][2] = c1[2];
    cs->aegis.s128[3][3] = c1[3];

    cs->aegis.s128[4][0] = LOAD32LE(key)	^ LOAD32LE(nonce);
    cs->aegis.s128[4][1] = LOAD32LE(key +  4)	^ LOAD32LE(nonce +  4);
    cs->aegis.s128[4][2] = LOAD32LE(key +  8)	^ LOAD32LE(nonce +  8);
    cs->aegis.s128[4][3] = LOAD32LE(key + 12)	^ LOAD32LE(nonce + 12);

    cs->aegis.s128[5][0] = LOAD32LE(key)	^ c0[0];
    cs->aegis.s128[5][1] = LOAD32LE(key +  4)	^ c0[1];
    cs->aegis.s128[5][2] = LOAD32LE(key +  8)	^ c0[2];
    cs->aegis.s128[5][3] = LOAD32LE(key + 12)	^ c0[3];

    cs->aegis.s128[6][0] = LOAD32LE(key)	^ c1[0];
    cs->aegis.s128[6][1] = LOAD32LE(key +  4)	^ c1[1];
    cs->aegis.s128[6][2] = LOAD32LE(key +  8)	^ c1[2];
    cs->aegis.s128[6][3] = LOAD32LE(key + 12)	^ c1[3];

    cs->aegis.s128[7][0] = LOAD32LE(key)	^ c0[0];
    cs->aegis.s128[7][1] = LOAD32LE(key +  4)	^ c0[1];
    cs->aegis.s128[7][2] = LOAD32LE(key +  8)	^ c0[2];
    cs->aegis.s128[7][3] = LOAD32LE(key + 12)	^ c0[3];

    for(i = 0; i < 10; i++){
	_aegis128l_update(nonce, key, cs);
    }
}

static inline void _aegis256_init(const uint8_t *key, const uint8_t *nonce, cipher_state *cs)
{
    int i;
    uint8_t kn[32];

    for(i = 0; i < 32; i++){
	kn[i] = key[i] ^ nonce[i];
    }

    cs->aegis.s256[0][0] = LOAD32LE(kn);
    cs->aegis.s256[0][1] = LOAD32LE(kn + 4);
    cs->aegis.s256[0][2] = LOAD32LE(kn + 8);
    cs->aegis.s256[0][3] = LOAD32LE(kn + 12);

    cs->aegis.s256[1][0] = LOAD32LE(kn + 16);
    cs->aegis.s256[1][1] = LOAD32LE(kn + 20);
    cs->aegis.s256[1][2] = LOAD32LE(kn + 24);
    cs->aegis.s256[1][3] = LOAD32LE(kn + 28);

    cs->aegis.s256[2][0] = c1[0];
    cs->aegis.s256[2][1] = c1[1];
    cs->aegis.s256[2][2] = c1[2];
    cs->aegis.s256[2][3] = c1[3];

    cs->aegis.s256[3][0] = c0[0];
    cs->aegis.s256[3][1] = c0[1];
    cs->aegis.s256[3][2] = c0[2];
    cs->aegis.s256[3][3] = c0[3];

    cs->aegis.s256[4][0] = LOAD32LE(key) 	^ c0[0];
    cs->aegis.s256[4][1] = LOAD32LE(key +  4)	^ c0[1];
    cs->aegis.s256[4][2] = LOAD32LE(key +  8)	^ c0[2];
    cs->aegis.s256[4][3] = LOAD32LE(key + 12)	^ c0[3];

    cs->aegis.s256[5][0] = LOAD32LE(key + 16) ^ c1[0];
    cs->aegis.s256[5][1] = LOAD32LE(key + 20) ^ c1[1];
    cs->aegis.s256[5][2] = LOAD32LE(key + 24) ^ c1[2];
    cs->aegis.s256[5][3] = LOAD32LE(key + 28) ^ c1[3];

    for(i = 0; i < 4; i++){
	_aegis256_update(key, cs);
	_aegis256_update(key + 16, cs);
	_aegis256_update(kn, cs);
	_aegis256_update(kn + 16, cs);
    }

    zeromem(kn, sizeof(kn));
}

static inline void _aegis128l_finalize(size_t adLen, size_t msgLen, uint8_t *tag, size_t tagLen, cipher_state *cs)
{
    int i;
    uint8_t t[16];

    STORE64LE(adLen * 8, t);
    STORE64LE(msgLen * 8, t + 8);

    t[ 0] ^= cs->aegis.s128[2][0] & 0xFF;
    t[ 1] ^= (cs->aegis.s128[2][0] >>  8) & 0xFF;
    t[ 2] ^= (cs->aegis.s128[2][0] >> 16) & 0xFF;
    t[ 3] ^= (cs->aegis.s128[2][0] >> 24) & 0xFF;
    t[ 4] ^= cs->aegis.s128[2][1] & 0xFF;
    t[ 5] ^= (cs->aegis.s128[2][1] >>  8) & 0xFF;
    t[ 6] ^= (cs->aegis.s128[2][1] >> 16) & 0xFF;
    t[ 7] ^= (cs->aegis.s128[2][1] >> 24) & 0xFF;
    t[ 8] ^= cs->aegis.s128[2][2] & 0xFF;
    t[ 9] ^= (cs->aegis.s128[2][2] >>  8) & 0xFF;
    t[10] ^= (cs->aegis.s128[2][2] >> 16) & 0xFF;
    t[11] ^= (cs->aegis.s128[2][2] >> 24) & 0xFF;
    t[12] ^= cs->aegis.s128[2][3] & 0xFF;
    t[13] ^= (cs->aegis.s128[2][3] >>  8) & 0xFF;
    t[14] ^= (cs->aegis.s128[2][3] >> 16) & 0xFF;
    t[15] ^= (cs->aegis.s128[2][3] >> 24) & 0xFF;

    for(i = 0; i < 7; i++){
	_aegis128l_update(t, t, cs);
    }

    if(tagLen == 16){
	cs->aegis.s128[0][0] ^= cs->aegis.s128[1][0] ^ cs->aegis.s128[2][0] ^ cs->aegis.s128[3][0] ^ cs->aegis.s128[4][0] ^ cs->aegis.s128[5][0] ^ cs->aegis.s128[6][0];
	cs->aegis.s128[0][1] ^= cs->aegis.s128[1][1] ^ cs->aegis.s128[2][1] ^ cs->aegis.s128[3][1] ^ cs->aegis.s128[4][1] ^ cs->aegis.s128[5][1] ^ cs->aegis.s128[6][1];
	cs->aegis.s128[0][2] ^= cs->aegis.s128[1][2] ^ cs->aegis.s128[2][2] ^ cs->aegis.s128[3][2] ^ cs->aegis.s128[4][2] ^ cs->aegis.s128[5][2] ^ cs->aegis.s128[6][2];
	cs->aegis.s128[0][3] ^= cs->aegis.s128[1][3] ^ cs->aegis.s128[2][3] ^ cs->aegis.s128[3][3] ^ cs->aegis.s128[4][3] ^ cs->aegis.s128[5][3] ^ cs->aegis.s128[6][3];

	STORE32LE(cs->aegis.s128[0][0], tag);
	STORE32LE(cs->aegis.s128[0][1], tag + 4);
	STORE32LE(cs->aegis.s128[0][2], tag + 8);
	STORE32LE(cs->aegis.s128[0][3], tag + 12);
    }else{
	cs->aegis.s128[0][0] ^= cs->aegis.s128[1][0] ^ cs->aegis.s128[2][0] ^ cs->aegis.s128[3][0];
	cs->aegis.s128[0][1] ^= cs->aegis.s128[1][1] ^ cs->aegis.s128[2][1] ^ cs->aegis.s128[3][1];
	cs->aegis.s128[0][2] ^= cs->aegis.s128[1][2] ^ cs->aegis.s128[2][2] ^ cs->aegis.s128[3][2];
	cs->aegis.s128[0][3] ^= cs->aegis.s128[1][3] ^ cs->aegis.s128[2][3] ^ cs->aegis.s128[3][3];
	cs->aegis.s128[4][0] ^= cs->aegis.s128[5][0] ^ cs->aegis.s128[6][0] ^ cs->aegis.s128[7][0];
	cs->aegis.s128[4][1] ^= cs->aegis.s128[5][1] ^ cs->aegis.s128[6][1] ^ cs->aegis.s128[7][1];
	cs->aegis.s128[4][2] ^= cs->aegis.s128[5][2] ^ cs->aegis.s128[6][2] ^ cs->aegis.s128[7][2];
	cs->aegis.s128[4][3] ^= cs->aegis.s128[5][3] ^ cs->aegis.s128[6][3] ^ cs->aegis.s128[7][3];

	STORE32LE(cs->aegis.s128[0][0], tag);
	STORE32LE(cs->aegis.s128[0][1], tag + 4);
	STORE32LE(cs->aegis.s128[0][2], tag + 8);
	STORE32LE(cs->aegis.s128[0][3], tag + 12);
	STORE32LE(cs->aegis.s128[4][0], tag + 16);
	STORE32LE(cs->aegis.s128[4][1], tag + 20);
	STORE32LE(cs->aegis.s128[4][2], tag + 24);
	STORE32LE(cs->aegis.s128[4][3], tag + 28);
    }
}

static inline void _aegis256_finalize(size_t adLen, size_t msgLen, uint8_t *tag, size_t tagLen, cipher_state *cs)
{
    int i;
    uint8_t t[16];

    STORE64LE(adLen * 8, t);
    STORE64LE(msgLen * 8, t + 8);

    t[ 0] ^= cs->aegis.s256[3][0] & 0xFF;
    t[ 1] ^= (cs->aegis.s256[3][0] >>  8) & 0xFF;
    t[ 2] ^= (cs->aegis.s256[3][0] >> 16) & 0xFF;
    t[ 3] ^= (cs->aegis.s256[3][0] >> 24) & 0xFF;
    t[ 4] ^= cs->aegis.s256[3][1] & 0xFF;
    t[ 5] ^= (cs->aegis.s256[3][1] >>  8) & 0xFF;
    t[ 6] ^= (cs->aegis.s256[3][1] >> 16) & 0xFF;
    t[ 7] ^= (cs->aegis.s256[3][1] >> 24) & 0xFF;
    t[ 8] ^= cs->aegis.s256[3][2] & 0xFF;
    t[ 9] ^= (cs->aegis.s256[3][2] >>  8) & 0xFF;
    t[10] ^= (cs->aegis.s256[3][2] >> 16) & 0xFF;
    t[11] ^= (cs->aegis.s256[3][2] >> 24) & 0xFF;
    t[12] ^= cs->aegis.s256[3][3] & 0xFF;
    t[13] ^= (cs->aegis.s256[3][3] >>  8) & 0xFF;
    t[14] ^= (cs->aegis.s256[3][3] >> 16) & 0xFF;
    t[15] ^= (cs->aegis.s256[3][3] >> 24) & 0xFF;

    for(i = 0; i < 7; i++){
	_aegis256_update(t, cs);
    }

    if(tagLen == 16){
	cs->aegis.s256[0][0] ^= cs->aegis.s256[1][0] ^ cs->aegis.s256[2][0] ^ cs->aegis.s256[3][0] ^ cs->aegis.s256[4][0] ^ cs->aegis.s256[5][0];
	cs->aegis.s256[0][1] ^= cs->aegis.s256[1][1] ^ cs->aegis.s256[2][1] ^ cs->aegis.s256[3][1] ^ cs->aegis.s256[4][1] ^ cs->aegis.s256[5][1];
	cs->aegis.s256[0][2] ^= cs->aegis.s256[1][2] ^ cs->aegis.s256[2][2] ^ cs->aegis.s256[3][2] ^ cs->aegis.s256[4][2] ^ cs->aegis.s256[5][2];
	cs->aegis.s256[0][3] ^= cs->aegis.s256[1][3] ^ cs->aegis.s256[2][3] ^ cs->aegis.s256[3][3] ^ cs->aegis.s256[4][3] ^ cs->aegis.s256[5][3];

	STORE32LE(cs->aegis.s256[0][0], tag);
	STORE32LE(cs->aegis.s256[0][1], tag +  4);
	STORE32LE(cs->aegis.s256[0][2], tag +  8);
	STORE32LE(cs->aegis.s256[0][3], tag + 12);
    }else{
	cs->aegis.s256[0][0] ^= cs->aegis.s256[1][0] ^ cs->aegis.s256[2][0];
	cs->aegis.s256[0][1] ^= cs->aegis.s256[1][1] ^ cs->aegis.s256[2][1];
	cs->aegis.s256[0][2] ^= cs->aegis.s256[1][2] ^ cs->aegis.s256[2][2];
	cs->aegis.s256[0][3] ^= cs->aegis.s256[1][3] ^ cs->aegis.s256[2][3];
	cs->aegis.s256[3][0] ^= cs->aegis.s256[4][0] ^ cs->aegis.s256[5][0];
	cs->aegis.s256[3][1] ^= cs->aegis.s256[4][1] ^ cs->aegis.s256[5][1];
	cs->aegis.s256[3][2] ^= cs->aegis.s256[4][2] ^ cs->aegis.s256[5][2];
	cs->aegis.s256[3][3] ^= cs->aegis.s256[4][3] ^ cs->aegis.s256[5][3];

	STORE32LE(cs->aegis.s256[0][0], tag);
	STORE32LE(cs->aegis.s256[0][1], tag +  4);
	STORE32LE(cs->aegis.s256[0][2], tag +  8);
	STORE32LE(cs->aegis.s256[0][3], tag + 12);
	STORE32LE(cs->aegis.s256[3][0], tag + 16);
	STORE32LE(cs->aegis.s256[3][1], tag + 20);
	STORE32LE(cs->aegis.s256[3][2], tag + 24);
	STORE32LE(cs->aegis.s256[3][3], tag + 28);
    }
}




#pragma mark - FUNCTIONS

int aegis_128l_encrypt(const unsigned char *key, unsigned long keylen, const unsigned char *nonce, unsigned long noncelen, const unsigned char *aad, unsigned long aadlen, const unsigned char *pt, unsigned char *ct, unsigned long len, unsigned char *tag, unsigned long taglen)
{
    size_t i;
    uint8_t buffer[32];
    cipher_state cs;

    if(key == NULL || nonce == NULL || tag == NULL){
	return NBSCrypto_ERROR;
    }

    if(aad == NULL && aadlen != 0){
	return NBSCrypto_ERROR;
    }

    if((pt == NULL || ct == NULL) && len != 0){
	return NBSCrypto_ERROR;
    }

    if(keylen != 16){
	return NBSCrypto_ERROR;
    }

    if(noncelen != 16){
	return NBSCrypto_ERROR;
    }


    if(taglen != 16 && taglen != 32){
	return NBSCrypto_ERROR;
    }


    _aegis128l_init(key, nonce, &cs);

    for(i = 0; (i + 32) <= aadlen; i += 32){
	_aegis128l_absorb(aad + i, &cs);
    }

    if(i < aadlen){
	memset(buffer, 0, 32);
	memcpy(buffer, aad + i, aadlen - i);
	_aegis128l_absorb(buffer, &cs);
    }

    for(i = 0; (i + 32) <= len; i += 32){
	_aegis128l_enc(pt + i, ct + i, &cs);
    }

    if(i < len){
	memset(buffer, 0, 32);
	memcpy(buffer, pt + i, len - i);
	_aegis128l_enc(buffer, buffer, &cs);
	memcpy(ct + i, buffer, len - i);
    }

    _aegis128l_finalize(aadlen, len, tag, taglen, &cs);

    zeromem(&cs, sizeof(cs));
    zeromem(buffer, sizeof(buffer));

    return NBSCrypto_OK;
}

int aegis_128l_decrypt(const unsigned char *key, unsigned long keylen, const unsigned char *nonce, unsigned long noncelen, const unsigned char *aad, unsigned long aadlen, const unsigned char *ct, unsigned char *pt, unsigned long len, const unsigned char *tag, unsigned long taglen)
{
    size_t i;
    uint8_t buffer[32];
    cipher_state cs;

    if(key == NULL || nonce == NULL || tag == NULL){
	return NBSCrypto_ERROR;
    }

    if(aad == NULL && aadlen != 0){
	return NBSCrypto_ERROR;
    }

    if((ct == NULL || pt == NULL) && len != 0){
	return NBSCrypto_ERROR;
    }

    if(keylen != 16){
	return NBSCrypto_ERROR;
    }

    if(noncelen != 16){
	return NBSCrypto_ERROR;
    }

    if(taglen != 16 && taglen != 32){
	return NBSCrypto_ERROR;
    }

    _aegis128l_init(key, nonce, &cs);

    for(i = 0; (i + 32) <= aadlen; i += 32){
	_aegis128l_absorb(aad + i, &cs);
    }

    if(i < aadlen){
	memset(buffer, 0, 32);
	memcpy(buffer, aad + i, aadlen - i);
	_aegis128l_absorb(buffer, &cs);
    }

    for(i = 0; (i + 32) <= len; i += 32){
	_aegis128l_dec(ct + i, pt + i, &cs);
    }

    if(i < len){
	_aegis128l_dec_partial(ct + i, pt + i, len - i, &cs);
    }

    _aegis128l_finalize(aadlen, len, (unsigned char*)tag, taglen, &cs);

    zeromem(&cs, sizeof(cs));
    zeromem(buffer, sizeof(buffer));

    return NBSCrypto_OK;
}


int aegis_256_encrypt(const unsigned char *key, unsigned long keylen, const unsigned char *nonce, unsigned long noncelen, const unsigned char *aad, unsigned long aadlen, const unsigned char *pt, unsigned char *ct, unsigned long len, unsigned char *tag, unsigned long taglen)
{
    size_t i;
    uint8_t buffer[16];
    cipher_state cs;

    if(key == NULL || nonce == NULL || tag == NULL){
	return NBSCrypto_ERROR;
    }

    if(aad == NULL && aadlen != 0){
	return NBSCrypto_ERROR;
    }

    if((pt == NULL || ct == NULL) && len != 0){
	return NBSCrypto_ERROR;
    }

    if(keylen != 32){
	return NBSCrypto_ERROR;
    }

    if(noncelen != 32){
	return NBSCrypto_ERROR;
    }

    if(taglen != 16 && taglen != 32){
	return NBSCrypto_ERROR;
    }

    _aegis256_init(key, nonce, &cs);

    for(i = 0; (i + 16) <= aadlen; i += 16){
	_aegis256_absorb(aad + i, &cs);
    }

    if(i < aadlen){
	memset(buffer, 0, 16);
	memcpy(buffer, aad + i, aadlen - i);
	_aegis256_absorb(buffer, &cs);
    }

    for(i = 0; (i + 16) <= len; i += 16){
	_aegis256_enc(pt + i, ct + i, &cs);
    }

    if(i < len){
	memset(buffer, 0, 16);
	memcpy(buffer, pt + i, len - i);

	_aegis256_enc(buffer, buffer, &cs);

	memcpy(ct + i, buffer, len - i);
    }

    _aegis256_finalize(aadlen, len, tag, taglen, &cs);

    zeromem(&cs, sizeof(cs));
    zeromem(buffer, sizeof(buffer));

    return NBSCrypto_OK;
}

int aegis_256_decrypt(const unsigned char *key, unsigned long keylen, const unsigned char *nonce, unsigned long noncelen, const unsigned char *aad, unsigned long aadlen, const unsigned char *ct, unsigned char *pt, unsigned long len, const unsigned char *tag, unsigned long taglen)
{
    size_t i;
    uint8_t buffer[16];
    cipher_state cs;

    if(key == NULL || nonce == NULL || tag == NULL)
    {
	return NBSCrypto_ERROR;
    }

    if(aad == NULL && aadlen != 0)
    {
	return NBSCrypto_ERROR;
    }

    if((ct == NULL || pt == NULL) && len != 0)
    {
	return NBSCrypto_ERROR;
    }

    if(keylen != 32){
	return NBSCrypto_ERROR;
    }

    if(noncelen != 32){
	return NBSCrypto_ERROR;
    }

    if(taglen != 16 && taglen != 32){
	return NBSCrypto_ERROR;
    }

    _aegis256_init(key, nonce, &cs);

    for(i = 0; (i + 16) <= aadlen; i += 16){
	_aegis256_absorb(aad + i, &cs);
    }

    if(i < aadlen){
	memset(buffer, 0, 16);
	memcpy(buffer, aad + i, aadlen - i);

	_aegis256_absorb(buffer, &cs);
    }

    for(i = 0; (i + 16) <= len; i += 16){
	_aegis256_dec(ct + i, pt + i, &cs);
    }

    if(i < len){
	_aegis256_dec_partial(ct + i, pt + i, len - i, &cs);
    }

    _aegis256_finalize(aadlen, len, (unsigned char*)tag, taglen, &cs);

    zeromem(&cs, sizeof(cs));
    zeromem(buffer, sizeof(buffer));

    return NBSCrypto_OK;
}
