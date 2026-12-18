//
//	zeromem.c
//

#include "nbs_crypto.h"
#include <Security/Security.h>



#define CIPHER_TBL_SIZE	43
#define HASH_TBL_SIZE	254




#pragma mark - Hash Functions
struct hash_descriptor hash_descriptor[HASH_TBL_SIZE] = {
    {
	NULL,	//Name of Hash
	0,	//Internal ID
	0,	//Hashsize
	0,	//Blocksize
	NULL,	//Hash INIT function
	NULL,	//Hash PROCESS function
	NULL,	//Hash DONE function
	NULL	//HMAC Block
    }
};

int is_hash_valid(unsigned long idx)
{
    if (idx < 0 || idx >= HASH_TBL_SIZE || hash_descriptor[idx].name == NULL) {
	return NBSCrypto_ERROR;
    }
    return NBSCrypto_OK;
}

int register_hash(const struct hash_descriptor *hash)
{
    int x;
    for (x = 0; x < HASH_TBL_SIZE; x++) {
	if (hash_descriptor[x].name != NULL && hash_descriptor[x].ID == hash->ID) {
	    return x;
	}
    }

    for (x = 0; x < HASH_TBL_SIZE; x++) {
	if (hash_descriptor[x].name == NULL) {
	    memcpy(&hash_descriptor[x], hash, sizeof(struct hash_descriptor));
	    return x;
	}
    }

    return -1;
}

int unregister_hash(const struct hash_descriptor *hash)
{
    int x;
    for (x = 0; x < HASH_TBL_SIZE; x++) {
	if (memcpy(&hash_descriptor[x], hash, sizeof(struct hash_descriptor)) == 0) {
	    hash_descriptor[x].name = NULL;
	    hash_descriptor[x].ID   = 0;
	    return NBSCrypto_OK;
	}
    }
    return NBSCrypto_ERROR;
}




#pragma mark - Cipher Functions
struct cipher_descriptor cipher_descriptor[CIPHER_TBL_SIZE] = {
    {
	NULL,	//Name of Cipher
	0,	//Internal ID
	0,	//Minimum KEY length
	0,	//Maximum KEY length
	0,	//Block length
	0,	//Number of rounds
	NULL,	//Cipher SETUP function
	NULL,	//Cipher EnCRYPT function
	NULL,	//Cipher DeCRYPT function
	NULL	//Cipher DONE function
    }
};

int is_cipher_valid(unsigned long idx)
{
    if (idx < 0 || idx >= CIPHER_TBL_SIZE || cipher_descriptor[idx].name == NULL) {
	return NBSCrypto_ERROR;
    }
    return NBSCrypto_OK;
}

int register_cipher(const struct cipher_descriptor *cipher)
{
    int x;
    for (x = 0; x < CIPHER_TBL_SIZE; x++) {
	if (cipher_descriptor[x].name != NULL && cipher_descriptor[x].ID == cipher->ID) {
	    return x;
	}
    }

    for (x = 0; x < CIPHER_TBL_SIZE; x++) {
	if (cipher_descriptor[x].name == NULL) {
	    memcpy(&cipher_descriptor[x], cipher, sizeof(struct cipher_descriptor));
	    return x;
	}
    }

    return -1;
}

int unregister_cipher(const struct cipher_descriptor *cipher)
{
    int x;
    for (x = 0; x < CIPHER_TBL_SIZE; x++) {
	if (memcpy(&cipher_descriptor[x], cipher, sizeof(struct cipher_descriptor)) == 0) {
	    cipher_descriptor[x].name = NULL;
	    cipher_descriptor[x].ID   = 0;
	    return NBSCrypto_OK;
	}
    }
    return NBSCrypto_ERROR;
}




#pragma mark - General Functions
int splitStr(const unsigned char *txt, char delim, char ***tokens)
{
    if (txt == NULL || tokens == NULL) {
	return -1;
    }

    const char *str = (const char *)txt;
    const unsigned char udelim = (unsigned char)delim;

    int count = 1;
    for (const char *p = str; *p != '\0'; p++) {
	if ((unsigned char)*p == udelim) {
	    count++;
	}
    }

    char **arr = malloc((size_t)count * sizeof(char *));
    if (arr == NULL) {
	return -1;
    }

    const char *start = str;
    for (int i = 0; i < count; i++) {
	const char *end = (udelim != '\0') ? strchr(start, delim) : NULL;
	size_t len = (end != NULL) ? (size_t)(end - start) : strlen(start);

	arr[i] = malloc(len + 1);
	if (arr[i] == NULL) {
	    for (int j = 0; j < i; j++) {
		free(arr[j]);
	    }
	    free(arr);
	    return -1;
	}

	memcpy(arr[i], start, len);
	arr[i][len] = '\0';

	if (end != NULL) {
	    start = end + 1;
	}
    }

    *tokens = arr;
    return count;
}

int mem_neq(const void *a, const void *b, size_t len)
{
    unsigned char ret = 0;
    const unsigned char* pa;
    const unsigned char* pb;

    pa = a;
    pb = b;

    while (len-- > 0) {
	ret |= *pa ^ *pb;
	++pa;
	++pb;
    }

    ret |= ret >> 4;
    ret |= ret >> 2;
    ret |= ret >> 1;
    ret &= 1;

    return ret;
}

void zeromem(volatile void *o, size_t ol)
{
    volatile char *m = o;
    while (ol-- > 0) {
	*m++ = '\0';
    }
}

void copy_or_zeromem(const unsigned char *in, unsigned char *out, unsigned long len, int coz)
{
    if (in == NULL || out == NULL || len == 0) {
	return;
    }

    volatile unsigned int v_coz = (unsigned int)coz;
    unsigned int is_nonzero = (v_coz | -v_coz) >> (sizeof(unsigned int) * 8 - 1);
    unsigned char mask = (unsigned char)(is_nonzero - 1U);

    size_t word_mask = (size_t)0 - (size_t)(mask & 1U);
    unsigned long i = 0;

    if (sizeof(size_t) == 8) {
	for (; i + 8 <= len; i += 8) {
	    size_t val;
	    __builtin_memcpy(&val, in + i, 8);
	    val &= word_mask;
	    __builtin_memcpy(out + i, &val, 8);
	}
    }

    for (; i < len; i++) {
	out[i] = in[i] & mask;
    }
}

int randombytes(void *buf, size_t n)
{
    arc4random_buf(buf, n);
    return 0;
}

unsigned char* generateSaltOrPassword(int length, int outputFormat)
{
    if (length <= 0) {
	return NULL;
    }

    const char r64[] = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    const char b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const char hex[] = "0123456789abcdef";

    uint32_t r64Size = sizeof(r64) - 1;
    uint32_t b64Size = sizeof(b64) - 1;
    uint32_t hexSize = sizeof(hex) - 1;

    const char *charset;
    uint32_t charsetSize;

    switch (outputFormat) {
	case 1:
	    charset = b64;
	    charsetSize = b64Size;
	    break;
	case 2:
	    charset = hex;
	    charsetSize = hexSize;
	    break;
	case 0:
	default:
	    charset = r64;
	    charsetSize = r64Size;
	    break;
    }

    unsigned char *pw = malloc((length + 1) * sizeof(unsigned char));
    if (!pw) {
	return NULL;
    }

    for (int i = 0; i < length; i++) {
	uint32_t rval = arc4random_uniform(charsetSize);
	pw[i] = (unsigned char)charset[rval];
    }

    pw[length] = '\0';
    return pw;
}
