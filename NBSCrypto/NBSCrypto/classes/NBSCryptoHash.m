//
//	NBSCryptoHash.m
//	NBSCrypto
//

#import "NBSCryptoHash.h"
#import "NBSCryptoCrypt_Internal.h"
#import "nbs_crypto.h"

@implementation NBSCryptoHash


NBSCrypto_MAC _mac;
NBSCrypto_MAC_CIPHER _cipher_algorithm;
NBSCrypto_HASH _hash_algorithm;

NSString *_iv;
NSString *_key;
NSString *_customizing;
NSUInteger _cipher_bitLength;
unsigned long _outputLengthMAC;




- (const struct hash_descriptor*)_getHashDescriptor
{
    const struct hash_descriptor* r = NULL;

    switch (_hash_algorithm) {
	case NBSCrypto_HASH_ADLER32:			{r=&adler32_desc;break;}
	case NBSCrypto_HASH_ARIRANG_224:		{r=&arirang_224_desc;break;}
	case NBSCrypto_HASH_ARIRANG_256:		{r=&arirang_256_desc;break;}
	case NBSCrypto_HASH_ARIRANG_384:		{r=&arirang_384_desc;break;}
	case NBSCrypto_HASH_ARIRANG_512:		{r=&arirang_512_desc;break;}
	case NBSCrypto_HASH_BLAKE2B_160:		{r=&blake2b_160_desc;break;}
	case NBSCrypto_HASH_BLAKE2B_256:		{r=&blake2b_256_desc;break;}
	case NBSCrypto_HASH_BLAKE2B_384:		{r=&blake2b_384_desc;break;}
	case NBSCrypto_HASH_BLAKE2B_512:		{r=&blake2b_512_desc;break;}
	case NBSCrypto_HASH_BLAKE2S_128:		{r=&blake2s_128_desc;break;}
	case NBSCrypto_HASH_BLAKE2S_160:		{r=&blake2s_160_desc;break;}
	case NBSCrypto_HASH_BLAKE2S_224:		{r=&blake2s_224_desc;break;}
	case NBSCrypto_HASH_BLAKE2S_256:		{r=&blake2s_256_desc;break;}
	case NBSCrypto_HASH_BLAKE3:			{r=&blake3_desc;break;}
	case NBSCrypto_HASH_BLUEMIDNIGHTWISH_224:	{r=&bluemidnightwish_224_desc;break;}
	case NBSCrypto_HASH_BLUEMIDNIGHTWISH_256:	{r=&bluemidnightwish_256_desc;break;}
	case NBSCrypto_HASH_BLUEMIDNIGHTWISH_384:	{r=&bluemidnightwish_384_desc;break;}
	case NBSCrypto_HASH_BLUEMIDNIGHTWISH_512:	{r=&bluemidnightwish_512_desc;break;}
	case NBSCrypto_HASH_CHI_224:			{r=&chi_224_desc;break;}
	case NBSCrypto_HASH_CHI_256:			{r=&chi_256_desc;break;}
	case NBSCrypto_HASH_CHI_384:			{r=&chi_384_desc;break;}
	case NBSCrypto_HASH_CHI_512:			{r=&chi_512_desc;break;}
	case NBSCrypto_HASH_CRC8_AUTOSAR:		{r=&crc8_AUTOSAR_desc;break;}
	case NBSCrypto_HASH_CRC8_BLUETOOTH:		{r=&crc8_BLUETOOTH_desc;break;}
	case NBSCrypto_HASH_CRC8_CDMA2000:		{r=&crc8_CDMA2000_desc;break;}
	case NBSCrypto_HASH_CRC8_DARC:			{r=&crc8_DARC_desc;break;}
	case NBSCrypto_HASH_CRC8_DVB_S2:		{r=&crc8_DVB_S2_desc;break;}
	case NBSCrypto_HASH_CRC8_GSM_A:			{r=&crc8_GSM_A_desc;break;}
	case NBSCrypto_HASH_CRC8_GSM_B:			{r=&crc8_GSM_B_desc;break;}
	case NBSCrypto_HASH_CRC8_HITAG:			{r=&crc8_HITAG_desc;break;}
	case NBSCrypto_HASH_CRC8_ICODE:			{r=&crc8_ICODE_desc;break;}
	case NBSCrypto_HASH_CRC8_ITU:			{r=&crc8_ITU_desc;break;}
	case NBSCrypto_HASH_CRC8_LTE:			{r=&crc8_LTE_desc;break;}
	case NBSCrypto_HASH_CRC8_MAXIM:			{r=&crc8_MAXIM_desc;break;}
	case NBSCrypto_HASH_CRC8_MIFARE_MAD:		{r=&crc8_MIFARE_MAD_desc;break;}
	case NBSCrypto_HASH_CRC8_NRSC_5:		{r=&crc8_NRSC_5_desc;break;}
	case NBSCrypto_HASH_CRC8_OPENSAFETY:		{r=&crc8_OPENSAFETY_desc;break;}
	case NBSCrypto_HASH_CRC8_ROHC:			{r=&crc8_ROHC_desc;break;}
	case NBSCrypto_HASH_CRC8_SAE_J1850:		{r=&crc8_SAE_J1850_desc;break;}
	case NBSCrypto_HASH_CRC8_SMBUS:			{r=&crc8_SMBUS_desc;break;}
	case NBSCrypto_HASH_CRC8_TECH_3250:		{r=&crc8_TECH_3250_desc;break;}
	case NBSCrypto_HASH_CRC8_WCDMA:			{r=&crc8_WCDMA_desc;break;}
	case NBSCrypto_HASH_CRC16:			{r=&crc16_desc;break;}
	case NBSCrypto_HASH_CRC16_CDMA2000:		{r=&crc16_CDMA2000_desc;break;}
	case NBSCrypto_HASH_CRC16_CMS:			{r=&crc16_CMS_desc;break;}
	case NBSCrypto_HASH_CRC16_DDS110:		{r=&crc16_DDS110_desc;break;}
	case NBSCrypto_HASH_CRC16_DECT_R:		{r=&crc16_DECTR_desc;break;}
	case NBSCrypto_HASH_CRC16_DECT_X:		{r=&crc16_DECTX_desc;break;}
	case NBSCrypto_HASH_CRC16_DNP:			{r=&crc16_DNP_desc;break;}
	case NBSCrypto_HASH_CRC16_EN_13757:		{r=&crc16_EN13757_desc;break;}
	case NBSCrypto_HASH_CRC16_GENIBUS:		{r=&crc16_GENIBUS_desc;break;}
	case NBSCrypto_HASH_CRC16_GSM:			{r=&crc16_GSM_desc;break;}
	case NBSCrypto_HASH_CRC16_IBM_3740:		{r=&crc16_IBM3740_desc;break;}
	case NBSCrypto_HASH_CRC16_IBM_SDLC:		{r=&crc16_IBMSDLC_desc;break;}
	case NBSCrypto_HASH_CRC16_ISO_IEC_14443_3_A:	{r=&crc16_ISO_IEC_14443_3_A_desc;break;}
	case NBSCrypto_HASH_CRC16_KERMIT:		{r=&crc16_KERMIT_desc;break;}
	case NBSCrypto_HASH_CRC16_LJ1200:		{r=&crc16_LJ1200_desc;break;}
	case NBSCrypto_HASH_CRC16_M17:			{r=&crc16_M17_desc;break;}
	case NBSCrypto_HASH_CRC16_MAXIM:		{r=&crc16_MAXIM_desc;break;}
	case NBSCrypto_HASH_CRC16_MCRF4XX:		{r=&crc16_MCRF4XX_desc;break;}
	case NBSCrypto_HASH_CRC16_MODBUS:		{r=&crc16_MODBUS_desc;break;}
	case NBSCrypto_HASH_CRC16_NRSC_5:		{r=&crc16_NRSC5_desc;break;}
	case NBSCrypto_HASH_CRC16_OPENSAFETY_A:		{r=&crc16_OPENSAFETY_A_desc;break;}
	case NBSCrypto_HASH_CRC16_OPENSAFETY_B:		{r=&crc16_OPENSAFETY_B_desc;break;}
	case NBSCrypto_HASH_CRC16_PROFIBUS:		{r=&crc16_PROFIBUS_desc;break;}
	case NBSCrypto_HASH_CRC16_RIELLO:		{r=&crc16_RIELLO_desc;break;}
	case NBSCrypto_HASH_CRC16_SPI_FUJITSU:		{r=&crc16_SPI_FUJITSU_desc;break;}
	case NBSCrypto_HASH_CRC16_T10_DIF:		{r=&crc16_T10DIF_desc;break;}
	case NBSCrypto_HASH_CRC16_TELEDISK:		{r=&crc16_TELEDISK_desc;break;}
	case NBSCrypto_HASH_CRC16_TMS37157:		{r=&crc16_TMS37157_desc;break;}
	case NBSCrypto_HASH_CRC16_UMTS:			{r=&crc16_UMTS_desc;break;}
	case NBSCrypto_HASH_CRC16_USB:			{r=&crc16_USB_desc;break;}
	case NBSCrypto_HASH_CRC16_XMODEM:		{r=&crc16_XMODEM_desc;break;}
	case NBSCrypto_HASH_CRC24_BLE:			{r=&crc24_BLE_desc;break;}
	case NBSCrypto_HASH_CRC24_FLEXRAY_A:		{r=&crc24_FLEXRAY_A_desc;break;}
	case NBSCrypto_HASH_CRC24_FLEXRAY_B:		{r=&crc24_FLEXRAY_B_desc;break;}
	case NBSCrypto_HASH_CRC24_INTERLAKEN:		{r=&crc24_INTERLAKEN_desc;break;}
	case NBSCrypto_HASH_CRC24_LTE_A:		{r=&crc24_LTE_A_desc;break;}
	case NBSCrypto_HASH_CRC24_LTE_B:		{r=&crc24_LTE_B_desc;break;}
	case NBSCrypto_HASH_CRC24_OPENPGP:		{r=&crc24_OPENPGP_desc;break;}
	case NBSCrypto_HASH_CRC24_OS_9:			{r=&crc24_OS_9_desc;break;}
	case NBSCrypto_HASH_CRC32_AIXM:			{r=&crc32_AIXM_desc;break;}
	case NBSCrypto_HASH_CRC32_AUTOSAR:		{r=&crc32_AUTOSAR_desc;break;}
	case NBSCrypto_HASH_CRC32_BASE91_D:		{r=&crc32_BASE91_D_desc;break;}
	case NBSCrypto_HASH_CRC32_BZIP2:		{r=&crc32_BZIP2_desc;break;}
	case NBSCrypto_HASH_CRC32_CD_ROM_EDC:		{r=&crc32_CD_ROM_EDC_desc;break;}
	case NBSCrypto_HASH_CRC32_CKSUM:		{r=&crc32_CKSUM_desc;break;}
	case NBSCrypto_HASH_CRC32_ISCSI:		{r=&crc32_ISCSI_desc;break;}
	case NBSCrypto_HASH_CRC32_ISO_HDLC:		{r=&crc32_ISO_HDLC_desc;break;}
	case NBSCrypto_HASH_CRC32_JAMCRC:		{r=&crc32_JAMCRC_desc;break;}
	case NBSCrypto_HASH_CRC32_MEF:			{r=&crc32_MEF_desc;break;}
	case NBSCrypto_HASH_CRC32_MPEG2:		{r=&crc32_MPEG2_desc;break;}
	case NBSCrypto_HASH_CRC32_XFER:			{r=&crc32_XFER_desc;break;}
	case NBSCrypto_HASH_CRC64_ECMA_182:		{r=&crc64_ECMA_182_desc;break;}
	case NBSCrypto_HASH_CRC64_ISO_3309:		{r=&crc64_ISO_3309_desc;break;}
	case NBSCrypto_HASH_CRC64_MS:			{r=&crc64_MS_desc;break;}
	case NBSCrypto_HASH_CRC64_NVME:			{r=&crc64_NVME_desc;break;}
	case NBSCrypto_HASH_CRC64_REDIS:		{r=&crc64_REDIS_desc;break;}
	case NBSCrypto_HASH_CRC64_WE:			{r=&crc64_WE_desc;break;}
	case NBSCrypto_HASH_CRC64_XZ:			{r=&crc64_XZ_desc;break;}
	case NBSCrypto_HASH_ECHO_224:			{r=&echo_224_desc;break;}
	case NBSCrypto_HASH_ECHO_256:			{r=&echo_256_desc;break;}
	case NBSCrypto_HASH_ECHO_384:			{r=&echo_384_desc;break;}
	case NBSCrypto_HASH_ECHO_512:			{r=&echo_512_desc;break;}
	case NBSCrypto_HASH_FNV132:			{r=&fnv1_32_desc;break;}
	case NBSCrypto_HASH_FNV1a32:			{r=&fnv1a_32_desc;break;}
	case NBSCrypto_HASH_FNV164:			{r=&fnv1_64_desc;break;}
	case NBSCrypto_HASH_FNV1a64:			{r=&fnv1a_64_desc;break;}
	case NBSCrypto_HASH_FUGUE_224:			{r=&fugue_224_desc;break;}
	case NBSCrypto_HASH_FUGUE_256:			{r=&fugue_256_desc;break;}
	case NBSCrypto_HASH_FUGUE_384:			{r=&fugue_384_desc;break;}
	case NBSCrypto_HASH_FUGUE_512:			{r=&fugue_512_desc;break;}
	case NBSCrypto_HASH_GOST:			{r=&gost_desc;break;}
	case NBSCrypto_HASH_GOST_CRYPTO:		{r=&gost_crypto_desc;break;}
	case NBSCrypto_HASH_GROESTL_224:		{r=&groestl_224_desc;break;}
	case NBSCrypto_HASH_GROESTL_256:		{r=&groestl_256_desc;break;}
	case NBSCrypto_HASH_GROESTL_384:		{r=&groestl_384_desc;break;}
	case NBSCrypto_HASH_GROESTL_512:		{r=&groestl_512_desc;break;}
	case NBSCrypto_HASH_HAMSI_224:			{r=&hamsi_224_desc;break;}
	case NBSCrypto_HASH_HAMSI_256:			{r=&hamsi_256_desc;break;}
	case NBSCrypto_HASH_HAMSI_384:			{r=&hamsi_384_desc;break;}
	case NBSCrypto_HASH_HAMSI_512:			{r=&hamsi_512_desc;break;}
	case NBSCrypto_HASH_HAVAL_128_3:		{r=&haval_128_3_desc;break;}
	case NBSCrypto_HASH_HAVAL_160_3:		{r=&haval_160_3_desc;break;}
	case NBSCrypto_HASH_HAVAL_192_3:		{r=&haval_192_3_desc;break;}
	case NBSCrypto_HASH_HAVAL_224_3:		{r=&haval_224_3_desc;break;}
	case NBSCrypto_HASH_HAVAL_256_3:		{r=&haval_256_3_desc;break;}
	case NBSCrypto_HASH_HAVAL_128_4:		{r=&haval_128_4_desc;break;}
	case NBSCrypto_HASH_HAVAL_160_4:		{r=&haval_160_4_desc;break;}
	case NBSCrypto_HASH_HAVAL_192_4:		{r=&haval_192_4_desc;break;}
	case NBSCrypto_HASH_HAVAL_224_4:		{r=&haval_224_4_desc;break;}
	case NBSCrypto_HASH_HAVAL_256_4:		{r=&haval_256_4_desc;break;}
	case NBSCrypto_HASH_HAVAL_128_5:		{r=&haval_128_5_desc;break;}
	case NBSCrypto_HASH_HAVAL_160_5:		{r=&haval_160_5_desc;break;}
	case NBSCrypto_HASH_HAVAL_192_5:		{r=&haval_192_5_desc;break;}
	case NBSCrypto_HASH_HAVAL_224_5:		{r=&haval_224_5_desc;break;}
	case NBSCrypto_HASH_HAVAL_256_5:		{r=&haval_256_5_desc;break;}
	case NBSCrypto_HASH_JH_224:			{r=&jh_224_desc;break;}
	case NBSCrypto_HASH_JH_256:			{r=&jh_256_desc;break;}
	case NBSCrypto_HASH_JH_384:			{r=&jh_384_desc;break;}
	case NBSCrypto_HASH_JH_512:			{r=&jh_512_desc;break;}
	case NBSCrypto_HASH_JOAAT:			{r=&joaat_desc;break;}
	case NBSCrypto_HASH_KANGAROOTWELVE_128:		{r=&kangarootwelve_128_desc;break;}
	case NBSCrypto_HASH_KANGAROOTWELVE_256:		{r=&kangarootwelve_256_desc;break;}
	case NBSCrypto_HASH_KECCAK_224:			{r=&keccak_224_desc;break;}
	case NBSCrypto_HASH_KECCAK_256:			{r=&keccak_256_desc;break;}
	case NBSCrypto_HASH_KECCAK_384:			{r=&keccak_384_desc;break;}
	case NBSCrypto_HASH_KECCAK_512:			{r=&keccak_512_desc;break;}
	case NBSCrypto_HASH_KOMIHASH:			{r=&komihash_desc;break;}
	case NBSCrypto_HASH_KUPYNA_256:			{r=&kupyna_256_desc;break;}
	case NBSCrypto_HASH_KUPYNA_512:			{r=&kupyna_512_desc;break;}
	case NBSCrypto_HASH_LANE_224:			{r=&lane_224_desc;break;}
	case NBSCrypto_HASH_LANE_256:			{r=&lane_256_desc;break;}
	case NBSCrypto_HASH_LANE_384:			{r=&lane_384_desc;break;}
	case NBSCrypto_HASH_LANE_512:			{r=&lane_512_desc;break;}
	case NBSCrypto_HASH_LESAMNTA_224:		{r=&lesamnta_224_desc;break;}
	case NBSCrypto_HASH_LESAMNTA_256:		{r=&lesamnta_256_desc;break;}
	case NBSCrypto_HASH_LESAMNTA_384:		{r=&lesamnta_384_desc;break;}
	case NBSCrypto_HASH_LESAMNTA_512:		{r=&lesamnta_512_desc;break;}
	case NBSCrypto_HASH_LUFFA_224:			{r=&luffa_224_desc;break;}
	case NBSCrypto_HASH_LUFFA_256:			{r=&luffa_256_desc;break;}
	case NBSCrypto_HASH_LUFFA_384:			{r=&luffa_384_desc;break;}
	case NBSCrypto_HASH_LUFFA_512:			{r=&luffa_512_desc;break;}
	case NBSCrypto_HASH_MD2:			{r=&md2_desc;break;}
	case NBSCrypto_HASH_MD4:			{r=&md4_desc;break;}
	case NBSCrypto_HASH_MD5:			{r=&md5_desc;break;}
	case NBSCrypto_HASH_MD6_128:			{r=&md6_128_desc;break;}
	case NBSCrypto_HASH_MD6_160:			{r=&md6_160_desc;break;}
	case NBSCrypto_HASH_MD6_192:			{r=&md6_192_desc;break;}
	case NBSCrypto_HASH_MD6_224:			{r=&md6_224_desc;break;}
	case NBSCrypto_HASH_MD6_256:			{r=&md6_256_desc;break;}
	case NBSCrypto_HASH_MD6_384:			{r=&md6_384_desc;break;}
	case NBSCrypto_HASH_MD6_512:			{r=&md6_512_desc;break;}
	case NBSCrypto_HASH_MESHHASH2_128:		{r=&meshhash2_128_desc;break;}
	case NBSCrypto_HASH_MESHHASH2_160:		{r=&meshhash2_160_desc;break;}
	case NBSCrypto_HASH_MESHHASH2_192:		{r=&meshhash2_192_desc;break;}
	case NBSCrypto_HASH_MESHHASH2_224:		{r=&meshhash2_224_desc;break;}
	case NBSCrypto_HASH_MESHHASH2_256:		{r=&meshhash2_256_desc;break;}
	case NBSCrypto_HASH_MESHHASH2_384:		{r=&meshhash2_384_desc;break;}
	case NBSCrypto_HASH_MESHHASH2_512:		{r=&meshhash2_512_desc;break;}
	case NBSCrypto_HASH_MESHHASH2_1024:		{r=&meshhash2_1024_desc;break;}
	case NBSCrypto_HASH_MESHHASH2_2048:		{r=&meshhash2_2048_desc;break;}
	case NBSCrypto_HASH_MURMUR3A:			{r=&murmur3a_desc;break;}
	case NBSCrypto_HASH_MURMUR3C:			{r=&murmur3c_desc;break;}
	case NBSCrypto_HASH_MURMUR3F:			{r=&murmur3f_desc;break;}
	case NBSCrypto_HASH_RIPEMD_128:			{r=&ripemd_128_desc;break;}
	case NBSCrypto_HASH_RIPEMD_160:			{r=&ripemd_160_desc;break;}
	case NBSCrypto_HASH_RIPEMD_256:			{r=&ripemd_256_desc;break;}
	case NBSCrypto_HASH_RIPEMD_320:			{r=&ripemd_320_desc;break;}
	case NBSCrypto_HASH_SHA1:			{r=&sha1_desc;break;}
	case NBSCrypto_HASH_SHA224:			{r=&sha224_desc;break;}
	case NBSCrypto_HASH_SHA256:			{r=&sha256_desc;break;}
	case NBSCrypto_HASH_SHA384:			{r=&sha384_desc;break;}
	case NBSCrypto_HASH_SHA512:			{r=&sha512_desc;break;}
	case NBSCrypto_HASH_SHA512_224:			{r=&sha512_224_desc;break;}
	case NBSCrypto_HASH_SHA512_256:			{r=&sha512_256_desc;break;}
	case NBSCrypto_HASH_SHA3_224:			{r=&sha3_224_desc;break;}
	case NBSCrypto_HASH_SHA3_256:			{r=&sha3_256_desc;break;}
	case NBSCrypto_HASH_SHA3_384:			{r=&sha3_384_desc;break;}
	case NBSCrypto_HASH_SHA3_512:			{r=&sha3_512_desc;break;}
	case NBSCrypto_HASH_SHABAL_192:			{r=&shabal_192_desc;break;}
	case NBSCrypto_HASH_SHABAL_224:			{r=&shabal_224_desc;break;}
	case NBSCrypto_HASH_SHABAL_256:			{r=&shabal_256_desc;break;}
	case NBSCrypto_HASH_SHABAL_384:			{r=&shabal_384_desc;break;}
	case NBSCrypto_HASH_SHABAL_512:			{r=&shabal_512_desc;break;}
	case NBSCrypto_HASH_SHAKE_128:			{r=&shake_128_desc;break;}
	case NBSCrypto_HASH_SHAKE_256:			{r=&shake_256_desc;break;}
	case NBSCrypto_HASH_SHAVITE3_224:		{r=&shavite3_224_desc;break;}
	case NBSCrypto_HASH_SHAVITE3_256:		{r=&shavite3_256_desc;break;}
	case NBSCrypto_HASH_SHAVITE3_384:		{r=&shavite3_384_desc;break;}
	case NBSCrypto_HASH_SHAVITE3_512:		{r=&shavite3_512_desc;break;}
	case NBSCrypto_HASH_SIMD_224:			{r=&simd_224_desc;break;}
	case NBSCrypto_HASH_SIMD_256:			{r=&simd_256_desc;break;}
	case NBSCrypto_HASH_SIMD_384:			{r=&simd_384_desc;break;}
	case NBSCrypto_HASH_SIMD_512:			{r=&simd_512_desc;break;}
	case NBSCrypto_HASH_SKEIN_224:			{r=&skein_224_desc;break;}
	case NBSCrypto_HASH_SKEIN_256:			{r=&skein_256_desc;break;}
	case NBSCrypto_HASH_SKEIN_384:			{r=&skein_384_desc;break;}
	case NBSCrypto_HASH_SKEIN_512:			{r=&skein_512_desc;break;}
	case NBSCrypto_HASH_SKEIN_1024:			{r=&skein_1024_desc;break;}
	case NBSCrypto_HASH_SM3:			{r=&sm3_desc;break;}
	case NBSCrypto_HASH_SNEFRU:			{r=&snefru_desc;break;}
	case NBSCrypto_HASH_STREEBOG_256:		{r=&streebog_256_desc;break;}
	case NBSCrypto_HASH_STREEBOG_512:		{r=&streebog_512_desc;break;}
	case NBSCrypto_HASH_SWIFFTX_224:		{r=&swifftx_224_desc;break;}
	case NBSCrypto_HASH_SWIFFTX_256:		{r=&swifftx_256_desc;break;}
	case NBSCrypto_HASH_SWIFFTX_384:		{r=&swifftx_384_desc;break;}
	case NBSCrypto_HASH_SWIFFTX_512:		{r=&swifftx_512_desc;break;}
	case NBSCrypto_HASH_TIGER1_128_3:		{r=&tiger1_128_3_desc;break;}
	case NBSCrypto_HASH_TIGER1_160_3:		{r=&tiger1_160_3_desc;break;}
	case NBSCrypto_HASH_TIGER1_192_3:		{r=&tiger1_192_3_desc;break;}
	case NBSCrypto_HASH_TIGER1_128_4:		{r=&tiger1_128_4_desc;break;}
	case NBSCrypto_HASH_TIGER1_160_4:		{r=&tiger1_160_4_desc;break;}
	case NBSCrypto_HASH_TIGER1_192_4:		{r=&tiger1_192_4_desc;break;}
	case NBSCrypto_HASH_TIGER2_128_3:		{r=&tiger2_128_3_desc;break;}
	case NBSCrypto_HASH_TIGER2_160_3:		{r=&tiger2_160_3_desc;break;}
	case NBSCrypto_HASH_TIGER2_192_3:		{r=&tiger2_192_3_desc;break;}
	case NBSCrypto_HASH_TIGER2_128_4:		{r=&tiger2_128_4_desc;break;}
	case NBSCrypto_HASH_TIGER2_160_4:		{r=&tiger2_160_4_desc;break;}
	case NBSCrypto_HASH_TIGER2_192_4:		{r=&tiger2_192_4_desc;break;}
	case NBSCrypto_HASH_WHIRLPOOL:			{r=&whirlpool_desc;break;}
#if !TARGET_OS_WATCH
	case NBSCrypto_HASH_XXH_32:			{r=&xxh_32_desc;break;}
	case NBSCrypto_HASH_XXH_64:			{r=&xxh_64_desc;break;}
	case NBSCrypto_HASH_XXH3_64:			{r=&xxh3_64_desc;break;}
	case NBSCrypto_HASH_XXH3_128:			{r=&xxh3_128_desc;break;}
#endif
	default:					{r=&sha3_512_desc;break;}
    }
    unregister_hash(r);
    return r;
}

- (const struct cipher_descriptor*)_getCipherDescriptor{
    const struct cipher_descriptor* r = NULL;

    for (int i=0; i<(sizeof(_MAC_CIPHER_PRESETS) / sizeof(_MAC_CIPHER_PRESETS[0])); i++) {
	if (_MAC_CIPHER_PRESETS[i][0] == _cipher_algorithm) {
	    switch (_MAC_CIPHER_PRESETS[i][1]) {
		case _CIPHER_AES:		{r=&aes_desc;break;}
		case _CIPHER_ANUBIS:		{r=&anubis_desc;break;}
		case _CIPHER_ANUBIS_TWEAK:	{r=&anubis_tweak_desc;break;}
		case _CIPHER_ARIA:		{r=&aria_desc;break;}
		case _CIPHER_BLOWFISH:		{r=&blowfish_desc;break;}
		case _CIPHER_CAMELLIA:		{r=&camellia_desc;break;}
		case _CIPHER_CAST5:		{r=&cast5_desc;break;}
		case _CIPHER_CAST6:		{r=&cast6_desc;break;}
		case _CIPHER_CHACHA:		{r=&chacha_desc;break;}
		case _CIPHER_DES:		{r=&des_desc;break;}
		case _CIPHER_DES3:		{r=&des3_desc;break;}
		case _CIPHER_DESX:		{r=&desx_desc;break;}
		case _CIPHER_IDEA:		{r=&idea_desc;break;}
		case _CIPHER_KASUMI:		{r=&kasumi_desc;break;}
		case _CIPHER_KHAZAD:		{r=&khazad_desc;break;}
		case _CIPHER_KUZNYECHIK:	{r=&kuznyechik_desc;break;}
		case _CIPHER_LEA:		{r=&lea_desc;break;}
		case _CIPHER_MAGMA:		{r=&magma_desc;break;}
		case _CIPHER_MARS:		{r=&mars_desc;break;}
		case _CIPHER_MULTI2:		{r=&multi2_desc;break;}
		case _CIPHER_NOEKEON:		{r=&noekeon_desc;break;}
		case _CIPHER_PRESENT:		{r=&present_desc;break;}
		case _CIPHER_RABBIT:		{r=&rabbit_desc;break;}
		case _CIPHER_RC2:		{r=&rc2_desc;break;}
		case _CIPHER_RC4:		{r=&rc4_desc;break;}
		case _CIPHER_RC5:		{r=&rc5_desc;break;}
		case _CIPHER_RC6:		{r=&rc6_desc;break;}
		case _CIPHER_SAFER_K64:		{r=&safer_k64_desc;break;}
		case _CIPHER_SAFER_K128:	{r=&safer_k128_desc;break;}
		case _CIPHER_SAFER_SK64:	{r=&safer_sk64_desc;break;}
		case _CIPHER_SAFER_SK128:	{r=&safer_sk128_desc;break;}
		case _CIPHER_SAFER_PLUS:	{r=&saferp_desc;break;}
		case _CIPHER_SALSA:		{r=&salsa_desc;break;}
		case _CIPHER_SEED:		{r=&seed_desc;break;}
		case _CIPHER_SERPENT:		{r=&serpent_desc;break;}
		case _CIPHER_SKIPJACK:		{r=&skipjack_desc;break;}
		case _CIPHER_SM4:		{r=&sm4_desc;break;}
		case _CIPHER_SOBER128:		{r=&sober128_desc;break;}
		case _CIPHER_SOSEMANUK:		{r=&sosemanuk_desc;break;}
		case _CIPHER_TEA:		{r=&tea_desc;break;}
		case _CIPHER_TRIVIUM:		{r=&trivium_desc;break;}
		case _CIPHER_TWOFISH:		{r=&twofish_desc;break;}
		case _CIPHER_XTEA:		{r=&xtea_desc;break;}
		default:			{r=&aes_desc;break;}
	    }
	    unregister_cipher(r);
	    _cipher_bitLength = _MAC_CIPHER_PRESETS[i][2];
	}
    }
    return r;
}

- (NSString*)_paddingString:(NSString*)s withLength:(unsigned long)sl{
    if(s.length<sl | s.length>sl){
	return [s stringByPaddingToLength:sl withString:[_HEX_PADDING objectAtIndex:0] startingAtIndex:0];
    }
    return s;
}

- (NSString*)_base64FromChar:(const unsigned char*)s withLength:(unsigned long)sl{
    unsigned long oL;

    switch (sl) {
	case 0:{
	    oL=2;
	    break;
	}
	case 1:{
	    oL=(sl*2)+3;
	    break;
	}
	case 2:{
	    oL=(sl*2)+2;
	    break;
	}
	case 3:{
	    oL=(sl*2);
	    break;
	}
	case 4:{
	    oL=(sl*2)+1;
	    break;
	}
	default:{
	    oL=(sl*2);
	    break;
	}
    }

    char o[oL];
    base64_encode(s, sl, o, &oL);
    return [NSString stringWithCString:o encoding:NSUTF8StringEncoding];
}

- (NSString*)_hashData:(NSData*)d{
    NSMutableString *r;

    register_hash([self _getHashDescriptor]);
    unsigned char h[hash_descriptor[0].hashsize];

    switch(_mac){
#pragma mark NO MAC
	case NBSCrypto_MAC_NONE:{
	    hash_state s;
	    hash_descriptor[0].init(&s);
	    hash_descriptor[0].process(&s, d.bytes, d.length);
	    hash_descriptor[0].done(&s, h);
	    break;
	}
#pragma mark BLAKE2B
	case NBSCrypto_MAC_BLAKE2B_160:
	case NBSCrypto_MAC_BLAKE2B_256:
	case NBSCrypto_MAC_BLAKE2B_384:
	case NBSCrypto_MAC_BLAKE2B_512: {
	    NSString *sKEY=[_key stringByAppendingString:[_HEX_PADDING objectAtIndex:0]];
	    if (_key.length >= 64) {
		sKEY = [self _paddingString:sKEY withLength:64];
	    }else{
		sKEY = [self _paddingString:sKEY withLength:_key.length];
	    }

	    unsigned long oL = _outputLengthMAC;
	    unsigned char out[oL];

	    blake2bmac_state s;
	    blake2bmac_init((const unsigned char *)[sKEY UTF8String], sKEY.length, oL, &s);
	    blake2bmac_process(d.bytes, d.length, &s);
	    blake2bmac_done(out, &oL, &s);

	    NSMutableString *pr;
	    pr=[NSMutableString stringWithCapacity:oL*2];
	    for(int i=0;i<oL;i++){[pr appendFormat:@"%02x",out[i]];}
	    return pr;

	    break;
	}
#pragma mark BLAKE2S
	case NBSCrypto_MAC_BLAKE2S_128:
	case NBSCrypto_MAC_BLAKE2S_160:
	case NBSCrypto_MAC_BLAKE2S_224:
	case NBSCrypto_MAC_BLAKE2S_256: {
	    NSString *sKEY=[_key stringByAppendingString:[_HEX_PADDING objectAtIndex:0]];
	    if (_key.length >= 32) {
		sKEY = [self _paddingString:sKEY withLength:32];
	    }else{
		sKEY = [self _paddingString:sKEY withLength:_key.length];
	    }

	    unsigned long oL = _outputLengthMAC;
	    unsigned char out[oL];

	    blake2smac_state s;
	    blake2smac_init((const unsigned char *)[sKEY UTF8String], sKEY.length, oL, &s);
	    blake2smac_process(d.bytes, d.length, &s);
	    blake2smac_done(out, &oL, &s);

	    NSMutableString *pr;
	    pr=[NSMutableString stringWithCapacity:oL*2];
	    for(int i=0;i<oL;i++){[pr appendFormat:@"%02x",out[i]];}
	    return pr;

	    break;
	}
#pragma mark F9
	case NBSCrypto_MAC_F9:{
	    const struct cipher_descriptor *cD = [self _getCipherDescriptor];
	    register_cipher([self _getCipherDescriptor]);

	    NSString *sKEY=[_key stringByAppendingString:[_HEX_PADDING objectAtIndex:0]];
	    //HANDLE sKEY
	    if( ([self _getCipherDescriptor] == &blowfish_desc) | ([self _getCipherDescriptor] == &cast5_desc) | ([self _getCipherDescriptor] == &rc2_desc) | ([self _getCipherDescriptor] == &rc4_desc) | ([self _getCipherDescriptor] == &rc5_desc) | ([self _getCipherDescriptor] == &rc6_desc) ){
		//BLOWFISH, CAST5, RC2, RC4, RC5, RC6
		if(_key.length < cipher_descriptor[0].min_key_length){
		    sKEY = [self _paddingString:sKEY withLength:(unsigned long)cipher_descriptor[0].min_key_length];
		}else if(_key.length > cipher_descriptor[0].max_key_length){
		    sKEY = [self _paddingString:sKEY withLength:(unsigned long)cipher_descriptor[0].max_key_length];
		}else{
		    sKEY = [self _paddingString:sKEY withLength:(unsigned long)_key.length];
		}
	    }else{
		//ALL OTHER CIPHERS
		sKEY = [self _paddingString:sKEY withLength:_cipher_bitLength];
	    }

	    unsigned long oL = _outputLengthMAC;
	    unsigned char out[oL];

	    f9_state s;
	    f9_init(0, (const unsigned char *)[sKEY UTF8String], sKEY.length, &s);
	    f9_process(d.bytes, d.length, &s);
	    f9_done(out, &oL, &s);

	    NSMutableString *pr;
	    pr=[NSMutableString stringWithCapacity:oL*2];
	    for(int i=0;i<oL;i++){[pr appendFormat:@"%02x",out[i]];}
	    unregister_cipher(cD);
	    return pr;

	    break;
	}
#pragma mark GMAC
	case NBSCrypto_MAC_GMAC:{
	    const struct cipher_descriptor *cD = [self _getCipherDescriptor];
	    register_cipher([self _getCipherDescriptor]);

	    NSString *sKEY=[_key stringByAppendingString:[_HEX_PADDING objectAtIndex:0]];
	    //HANDLE sKEY
	    if( ([self _getCipherDescriptor] == &blowfish_desc) | ([self _getCipherDescriptor] == &cast5_desc) | ([self _getCipherDescriptor] == &rc2_desc) | ([self _getCipherDescriptor] == &rc4_desc) | ([self _getCipherDescriptor] == &rc5_desc) | ([self _getCipherDescriptor] == &rc6_desc) ){
		//BLOWFISH, CAST5, RC2, RC4, RC5, RC6
		if(_key.length < cipher_descriptor[0].min_key_length){
		    sKEY = [self _paddingString:sKEY withLength:(unsigned long)cipher_descriptor[0].min_key_length];
		}else if(_key.length > cipher_descriptor[0].max_key_length){
		    sKEY = [self _paddingString:sKEY withLength:(unsigned long)cipher_descriptor[0].max_key_length];
		}else{
		    sKEY = [self _paddingString:sKEY withLength:(unsigned long)_key.length];
		}
	    }else{
		//ALL OTHER CIPHERS
		sKEY = [self _paddingString:sKEY withLength:_cipher_bitLength];
	    }

	    NSString *sIV=[_iv stringByAppendingString:[_HEX_PADDING objectAtIndex:0]];
	    if ((_iv.length >= 1) || (_iv.length <= 12)) {
		sIV = _iv;
	    }else{
		sIV = [self _paddingString:sIV withLength:12];
	    }

	    unsigned long oL = cipher_descriptor[0].block_length;
	    unsigned char out[oL];

	    gmac_state s;
	    gmac_init(0, (const unsigned char *)[sKEY UTF8String], sKEY.length, &s);
	    gmac_setIV((const unsigned char *)[sIV UTF8String], sIV.length, &s);
	    gmac_process(d.bytes, d.length, &s);
	    gmac_done(out, &oL, &s);

	    NSMutableString *pr;
	    pr=[NSMutableString stringWithCapacity:oL*2];
	    for(int i=0;i<oL;i++){[pr appendFormat:@"%02x",out[i]];}
	    unregister_cipher(cD);
	    return pr;

	    break;
	}
#pragma mark HMAC
	case NBSCrypto_MAC_HMAC:{
	    NSString *sKEY=[_key stringByAppendingString:[_HEX_PADDING objectAtIndex:0]];
	    if (_key.length >= hash_descriptor[0].blocksize) {
		sKEY = _key;
	    }else{
		sKEY = [self _paddingString:sKEY withLength:hash_descriptor[0].blocksize];
	    }

	    hmac_state s;
	    hmac_init(hash_descriptor[0].ID, (const unsigned char *)[sKEY UTF8String], sKEY.length, &s);
	    hmac_process(d.bytes, d.length, &s);
	    hmac_done(h, &hash_descriptor[0].hashsize, &s);
	    break;
	}
#pragma mark KMAC
	case NBSCrypto_MAC_KMAC_128:{
	    unsigned long oL = _outputLengthMAC;
	    unsigned char out[oL];

	    kmac_state s;
	    kmac_init(1, (const unsigned char *)[_key UTF8String], _key.length, (const unsigned char *)[_customizing UTF8String], _customizing.length, &s);
	    kmac_process(d.bytes, d.length, &s);
	    kmac_done(out, &oL, &s);

	    NSMutableString *pr;
	    pr=[NSMutableString stringWithCapacity:oL*2];
	    for(int i=0;i<oL;i++){[pr appendFormat:@"%02x",out[i]];}
	    return pr;

	    break;
	}
	case NBSCrypto_MAC_KMAC_128_XOF:{
	    unsigned long oL = _outputLengthMAC;
	    unsigned char out[oL];

	    kmac_state s;
	    kmac_init(3, (const unsigned char *)[_key UTF8String], _key.length, (const unsigned char *)[_customizing UTF8String], _customizing.length, &s);
	    kmac_process(d.bytes, d.length, &s);
	    kmac_done(out, &oL, &s);

	    NSMutableString *pr;
	    pr=[NSMutableString stringWithCapacity:oL*2];
	    for(int i=0;i<oL;i++){[pr appendFormat:@"%02x",out[i]];}
	    return pr;

	    break;
	}
	case NBSCrypto_MAC_KMAC_256:{
	    unsigned long oL = _outputLengthMAC;
	    unsigned char out[oL];

	    kmac_state s;
	    kmac_init(2, (const unsigned char *)[_key UTF8String], _key.length, (const unsigned char *)[_customizing UTF8String], _customizing.length, &s);
	    kmac_process(d.bytes, d.length, &s);
	    kmac_done(out, &oL, &s);

	    NSMutableString *pr;
	    pr=[NSMutableString stringWithCapacity:oL*2];
	    for(int i=0;i<oL;i++){[pr appendFormat:@"%02x",out[i]];}
	    return pr;

	    break;
	}
	case NBSCrypto_MAC_KMAC_256_XOF:{
	    unsigned long oL = _outputLengthMAC;
	    unsigned char out[oL];

	    kmac_state s;
	    kmac_init(4, (const unsigned char *)[_key UTF8String], _key.length, (const unsigned char *)[_customizing UTF8String], _customizing.length, &s);
	    kmac_process(d.bytes, d.length, &s);
	    kmac_done(out, &oL, &s);

	    NSMutableString *pr;
	    pr=[NSMutableString stringWithCapacity:oL*2];
	    for(int i=0;i<oL;i++){[pr appendFormat:@"%02x",out[i]];}
	    return pr;

	    break;
	}
#pragma mark OMAC1 / CMAC
	case NBSCrypto_MAC_OMAC:{
	    const struct cipher_descriptor *cD = [self _getCipherDescriptor];
	    register_cipher([self _getCipherDescriptor]);

	    NSString *sKEY=[_key stringByAppendingString:[_HEX_PADDING objectAtIndex:0]];
	    //HANDLE sKEY
	    if( ([self _getCipherDescriptor] == &blowfish_desc) | ([self _getCipherDescriptor] == &cast5_desc) | ([self _getCipherDescriptor] == &rc2_desc) | ([self _getCipherDescriptor] == &rc4_desc) | ([self _getCipherDescriptor] == &rc5_desc) | ([self _getCipherDescriptor] == &rc6_desc) ){
		//BLOWFISH, CAST5, RC2, RC4, RC5, RC6
		if(_key.length < cipher_descriptor[0].min_key_length){
		    sKEY = [self _paddingString:sKEY withLength:(unsigned long)cipher_descriptor[0].min_key_length];
		}else if(_key.length > cipher_descriptor[0].max_key_length){
		    sKEY = [self _paddingString:sKEY withLength:(unsigned long)cipher_descriptor[0].max_key_length];
		}else{
		    sKEY = [self _paddingString:sKEY withLength:(unsigned long)_key.length];
		}
	    }else{
		//ALL OTHER CIPHERS
		sKEY = [self _paddingString:sKEY withLength:_cipher_bitLength];
	    }

	    unsigned long oL = cipher_descriptor[0].block_length;
	    unsigned char out[oL];

	    omac_state s;
	    omac_init(0, (const unsigned char *)[sKEY UTF8String], sKEY.length, &s);
	    omac_process(d.bytes, d.length, &s);
	    omac_done(out, &oL, &s);

	    NSMutableString *pr;
	    pr=[NSMutableString stringWithCapacity:oL*2];
	    for(int i=0;i<oL;i++){[pr appendFormat:@"%02x",out[i]];}
	    unregister_cipher(cD);
	    return pr;

	    break;
	}
#pragma mark PELICAN
	case NBSCrypto_MAC_PELICAN:{
	    NSString *sKEY=[_key stringByAppendingString:[_HEX_PADDING objectAtIndex:0]];
	    sKEY = [self _paddingString:sKEY withLength:_BIT_LENGTH_256];

	    unsigned long oL = _outputLengthMAC;
	    unsigned char out[oL];

	    pelican_state s;
	    pelican_init((const unsigned char *)[sKEY UTF8String], sKEY.length, &s);
	    pelican_process(d.bytes, d.length, &s);
	    pelican_done(out, &s);

	    NSMutableString *pr;
	    pr=[NSMutableString stringWithCapacity:oL*2];
	    for(int i=0;i<oL;i++){[pr appendFormat:@"%02x",out[i]];}
	    return pr;

	    break;
	}
#pragma mark PMAC
	case NBSCrypto_MAC_PMAC:{
	    const struct cipher_descriptor *cD = [self _getCipherDescriptor];
	    register_cipher([self _getCipherDescriptor]);

	    NSString *sKEY=[_key stringByAppendingString:[_HEX_PADDING objectAtIndex:0]];
	    //HANDLE sKEY
	    if( ([self _getCipherDescriptor] == &blowfish_desc) | ([self _getCipherDescriptor] == &cast5_desc) | ([self _getCipherDescriptor] == &rc2_desc) | ([self _getCipherDescriptor] == &rc4_desc) | ([self _getCipherDescriptor] == &rc5_desc) | ([self _getCipherDescriptor] == &rc6_desc) ){
		//BLOWFISH, CAST5, RC2, RC4, RC5, RC6
		if(_key.length < cipher_descriptor[0].min_key_length){
		    sKEY = [self _paddingString:sKEY withLength:(unsigned long)cipher_descriptor[0].min_key_length];
		}else if(_key.length > cipher_descriptor[0].max_key_length){
		    sKEY = [self _paddingString:sKEY withLength:(unsigned long)cipher_descriptor[0].max_key_length];
		}else{
		    sKEY = [self _paddingString:sKEY withLength:(unsigned long)_key.length];
		}
	    }else{
		//ALL OTHER CIPHERS
		sKEY = [self _paddingString:sKEY withLength:_cipher_bitLength];
	    }

	    unsigned long oL = cipher_descriptor[0].block_length;
	    unsigned char out[oL];

	    pmac_state s;
	    pmac_init(0, (const unsigned char *)[sKEY UTF8String], sKEY.length, &s);
	    pmac_process(d.bytes, d.length, &s);
	    pmac_done(out, &oL, &s);

	    NSMutableString *pr;
	    pr=[NSMutableString stringWithCapacity:oL*2];
	    for(int i=0;i<oL;i++){[pr appendFormat:@"%02x",out[i]];}
	    unregister_cipher(cD);
	    return pr;

	    break;
	}
#pragma mark POLY1305
	case NBSCrypto_MAC_POLY1305:{
	    NSString *sKEY=[_key stringByAppendingString:[_HEX_PADDING objectAtIndex:0]];
	    sKEY = [self _paddingString:sKEY withLength:_BIT_LENGTH_256];

	    unsigned long oL = _outputLengthMAC;
	    unsigned char out[oL];

	    poly1305_state s;
	    poly1305_init((const unsigned char *)[sKEY UTF8String], &s);
	    poly1305_process(d.bytes, d.length, &s);
	    poly1305_done(out, &s);

	    NSMutableString *pr;
	    pr=[NSMutableString stringWithCapacity:oL*2];
	    for(int i=0;i<oL;i++){[pr appendFormat:@"%02x",out[i]];}
	    return pr;

	    break;
	}
#pragma mark XCBC
	case NBSCrypto_MAC_XCBC:{
	    const struct cipher_descriptor *cD = [self _getCipherDescriptor];
	    register_cipher([self _getCipherDescriptor]);

	    NSString *sKEY=[_key stringByAppendingString:[_HEX_PADDING objectAtIndex:0]];
	    //HANDLE sKEY
	    if( ([self _getCipherDescriptor] == &blowfish_desc) | ([self _getCipherDescriptor] == &cast5_desc) | ([self _getCipherDescriptor] == &rc2_desc) | ([self _getCipherDescriptor] == &rc4_desc) | ([self _getCipherDescriptor] == &rc5_desc) | ([self _getCipherDescriptor] == &rc6_desc) ){
		//BLOWFISH, CAST5, RC2, RC4, RC5, RC6
		if(_key.length < cipher_descriptor[0].min_key_length){
		    sKEY = [self _paddingString:sKEY withLength:(unsigned long)cipher_descriptor[0].min_key_length];
		}else if(_key.length > cipher_descriptor[0].max_key_length){
		    sKEY = [self _paddingString:sKEY withLength:(unsigned long)cipher_descriptor[0].max_key_length];
		}else{
		    sKEY = [self _paddingString:sKEY withLength:(unsigned long)_key.length];
		}
	    }else{
		//ALL OTHER CIPHERS
		sKEY = [self _paddingString:sKEY withLength:_cipher_bitLength];
	    }

	    unsigned long oL = cipher_descriptor[0].block_length;
	    unsigned char out[oL];

	    xcbc_state s;
	    xcbc_init(0, (const unsigned char *)[sKEY UTF8String], sKEY.length, &s);
	    xcbc_process(d.bytes, d.length, &s);
	    xcbc_done(out, &oL, &s);

	    NSMutableString *pr;
	    pr=[NSMutableString stringWithCapacity:oL*2];
	    for(int i=0;i<oL;i++){[pr appendFormat:@"%02x",out[i]];}
	    unregister_cipher(cD);
	    return pr;

	    break;
	}
    }

    r=[NSMutableString stringWithCapacity:hash_descriptor[0].hashsize*2];
    for(int i=0;i<hash_descriptor[0].hashsize;i++){[r appendFormat:@"%02x",h[i]];}

    unregister_hash([self _getHashDescriptor]);

    return r;
}

- (instancetype)init{
    self = [super init];
    if(self){
	_hash_algorithm = NBSCrypto_HASH_SHA3_512;
	_cipher_algorithm = NBSCrypto_MAC_CIPHER_AES_128;
	_cipher_bitLength = 0;
	_key = @"";
	_iv = @"";
	_mac = NBSCrypto_MAC_NONE;
    }
    return self;
}

- (void)dealloc{
    unregister_hash([self _getHashDescriptor]);
    unregister_cipher([self _getCipherDescriptor]);
    _hash_algorithm = NBSCrypto_HASH_SHA3_512;
    _cipher_algorithm = NBSCrypto_MAC_CIPHER_AES_128;
    _cipher_bitLength = 0;
    _key = @"";
    _iv = @"";
    _mac = NBSCrypto_MAC_NONE;
}

- (void)setHashAlgorithm:(NBSCrypto_HASH)HASHALGORITHM{
    _hash_algorithm = HASHALGORITHM;
}

- (void)setCipherAlgorithm:(NBSCrypto_MAC_CIPHER)CIPHERALGORITHM{
    _cipher_algorithm = CIPHERALGORITHM;
}

- (void)useMAC:(NBSCrypto_MAC)MAC{
    _mac = MAC;

    switch (_mac) {
	case NBSCrypto_MAC_NONE:{
	    break;
	}
	case NBSCrypto_MAC_BLAKE2B_160: {
	    _outputLengthMAC = _BIT_LENGTH_160;
	    break;
	}
	case NBSCrypto_MAC_BLAKE2B_256: {
	    _outputLengthMAC = _BIT_LENGTH_256;
	    break;
	}
	case NBSCrypto_MAC_BLAKE2B_384: {
	    _outputLengthMAC = _BIT_LENGTH_384;
	    break;
	}
	case NBSCrypto_MAC_BLAKE2B_512: {
	    _outputLengthMAC = _BIT_LENGTH_512;
	    break;
	}
	case NBSCrypto_MAC_BLAKE2S_128:{
	    _outputLengthMAC = _BIT_LENGTH_128;
	    break;
	}
	case NBSCrypto_MAC_BLAKE2S_160:{
	    _outputLengthMAC = _BIT_LENGTH_160;
	    break;
	}
	case NBSCrypto_MAC_BLAKE2S_224:{
	    _outputLengthMAC = _BIT_LENGTH_224;
	    break;
	}
	case NBSCrypto_MAC_BLAKE2S_256:{
	    _outputLengthMAC = _BIT_LENGTH_256;
	    break;
	}
	case NBSCrypto_MAC_F9:{
	    _outputLengthMAC = _BIT_LENGTH_128;
	    break;
	}
	case NBSCrypto_MAC_GMAC:{
	    break;
	}
	case NBSCrypto_MAC_HMAC:{
	    break;
	}
	case NBSCrypto_MAC_KMAC_128:{
	    _outputLengthMAC = _BIT_LENGTH_256;
	    break;
	}
	case NBSCrypto_MAC_KMAC_128_XOF: {
	    _outputLengthMAC = _BIT_LENGTH_256;
	    break;
	}
	case NBSCrypto_MAC_KMAC_256:{
	    _outputLengthMAC = _BIT_LENGTH_512;
	    break;
	}
	case NBSCrypto_MAC_KMAC_256_XOF: {
	    _outputLengthMAC = _BIT_LENGTH_512;
	    break;
	}
	case NBSCrypto_MAC_OMAC:{
	    break;
	}
	case NBSCrypto_MAC_PELICAN: {
	    _outputLengthMAC = _BIT_LENGTH_128;
	    break;
	}
	case NBSCrypto_MAC_PMAC:{
	    break;
	}
	case NBSCrypto_MAC_POLY1305: {
	    _outputLengthMAC = _BIT_LENGTH_128;
	    break;
	}
	case NBSCrypto_MAC_XCBC: {
	    break;
	}
    }
}

- (void)setIVForMAC:(NSString*)IV{
    _iv = IV;
}

- (void)setKeyForMAC:(NSString*)KEY{
    _key = KEY;
}

- (void)setCustomizing:(NSString*)CUSTOMIZING{
    _customizing = CUSTOMIZING;
}

- (void)setOutputLengthMAC:(unsigned long)OUTPUTLENGTHMAC{
    _outputLengthMAC = OUTPUTLENGTHMAC / 8;
}

- (NSString*)hashData:(NSData*)d{
    return [self _hashData:d];
}

-(NSString*)hashString:(NSString*)s{
    NSData*d=[s dataUsingEncoding:NSUTF8StringEncoding allowLossyConversion:NO];
    return [self _hashData:d];
}




+(NSString*)hashString:(NSString*)s{
    NBSCryptoHash *r = [[self alloc] init];
    return [r hashString:s];
}

+(NSString*)hashString:(NSString*)s withAlgorithm:(NBSCrypto_HASH)a{
    NBSCryptoHash *r = [[self alloc] init];
    [r setHashAlgorithm:a];
    return [r hashString:s];
}

+ (NSString*)hashStringWithBLAKE2B:(NSString*)s andBLAKE2BAlgorithm:(NBSCrypto_BLAKE2BMAC)m setKeyForMAC:(NSString*)k
{
    NBSCryptoHash *r = [[self alloc] init];
    switch (m) {
	case NBSCrypto_BLAKE2BMAC_160:{
	    [r useMAC:NBSCrypto_MAC_BLAKE2B_160];
	    break;
	}
	case NBSCrypto_BLAKE2BMAC_256:{
	    [r useMAC:NBSCrypto_MAC_BLAKE2B_256];
	    break;
	}
	case NBSCrypto_BLAKE2BMAC_384:{
	    [r useMAC:NBSCrypto_MAC_BLAKE2B_384];
	    break;
	}
	case NBSCrypto_BLAKE2BMAC_512:{
	    [r useMAC:NBSCrypto_MAC_BLAKE2B_512];
	    break;
	}
    }
    [r setKeyForMAC:k];
    return [r hashString:s];
}

+ (NSString*)hashStringWithBLAKE2S:(NSString*)s andBLAKE2SAlgorithm:(NBSCrypto_BLAKE2SMAC)m setKeyForMAC:(NSString*)k
{
    NBSCryptoHash *r = [[self alloc] init];
    switch (m) {
	case NBSCrypto_BLAKE2SMAC_128:{
	    [r useMAC:NBSCrypto_MAC_BLAKE2S_128];
	    break;
	}
	case NBSCrypto_BLAKE2SMAC_160:{
	    [r useMAC:NBSCrypto_MAC_BLAKE2S_160];
	    break;
	}
	case NBSCrypto_BLAKE2SMAC_224:{
	    [r useMAC:NBSCrypto_MAC_BLAKE2S_224];
	    break;
	}
	case NBSCrypto_BLAKE2SMAC_256:{
	    [r useMAC:NBSCrypto_MAC_BLAKE2S_256];
	    break;
	}
    }
    [r setKeyForMAC:k];
    return [r hashString:s];
}

+ (NSString*)hashStringWithCMAC:(NSString*)s andCipherAlgorithm:(NBSCrypto_MAC_CIPHER)a setKeyForMAC:(NSString*)k
{
    NBSCryptoHash *r = [[self alloc] init];
    [r setCipherAlgorithm:a];
    [r useMAC:NBSCrypto_MAC_CMAC];
    [r setKeyForMAC:k];
    return [r hashString:s];
}

+ (NSString*)hashStringWithF9:(NSString*)s andCipherAlgorithm:(NBSCrypto_MAC_CIPHER)a setKeyForMAC:(NSString*)k
{
    NBSCryptoHash *r = [[self alloc] init];
    [r setCipherAlgorithm:a];
    [r useMAC:NBSCrypto_MAC_F9];
    [r setKeyForMAC:k];
    return [r hashString:s];
}

+ (NSString*)hashStringWithGMAC:(NSString*)s andCipherAlgorithm:(NBSCrypto_MAC_CIPHER)a setKeyForMAC:(NSString*)k setIVForMAC:(NSString*)iv
{
    NBSCryptoHash *r = [[self alloc] init];
    [r setCipherAlgorithm:a];
    [r useMAC:NBSCrypto_MAC_GMAC];
    [r setKeyForMAC:k];
    [r setIVForMAC:iv];
    return [r hashString:s];
}

+(NSString*)hashStringWithHMAC:(NSString*)s andHashAlgorithm:(NBSCrypto_HASH)a setKeyForMAC:(NSString*)k
{
    NBSCryptoHash *r = [[self alloc] init];
    [r setHashAlgorithm:a];
    [r useMAC:NBSCrypto_MAC_HMAC];
    [r setKeyForMAC:k];
    return [r hashString:s];
}

+(NSString*)hashStringWithKMAC:(NSString*)s andKMACAlgorithm:(NBSCrypto_KMAC)m setKeyForMAC:(NSString*)k setCustomizing:(NSString*)c setOutputLength:(unsigned long)oLM
{
    NBSCryptoHash *r = [[self alloc] init];
    switch (m) {
	case NBSCrypto_KMAC_128:{
	    [r useMAC:NBSCrypto_MAC_KMAC_128];
	    break;
	}
	case NBSCrypto_KMAC_128_XOF:{
	    [r useMAC:NBSCrypto_MAC_KMAC_128_XOF];
	    break;
	}
	case NBSCrypto_KMAC_256:{
	    [r useMAC:NBSCrypto_MAC_KMAC_256];
	    break;
	}
	case NBSCrypto_KMAC_256_XOF:{
	    [r useMAC:NBSCrypto_MAC_KMAC_256_XOF];
	    break;
	}
	default:{
	    [r useMAC:NBSCrypto_MAC_KMAC_128];
	    break;
	}
    }
    [r setKeyForMAC:k];
    [r setCustomizing:c];
    [r setOutputLengthMAC:oLM];
    return [r hashString:s];
}

+ (NSString*)hashStringWithOMAC:(NSString*)s andCipherAlgorithm:(NBSCrypto_MAC_CIPHER)a setKeyForMAC:(NSString*)k
{
    NBSCryptoHash *r = [[self alloc] init];
    [r setCipherAlgorithm:a];
    [r useMAC:NBSCrypto_MAC_OMAC];
    [r setKeyForMAC:k];
    return [r hashString:s];
}

+ (NSString*)hashStringWithPELICAN:(NSString*)s setKeyForMAC:(NSString*)k
{
    NBSCryptoHash *r = [[self alloc] init];
    [r useMAC:NBSCrypto_MAC_PELICAN];
    [r setKeyForMAC:k];
    return [r hashString:s];
}

+ (NSString*)hashStringWithPMAC:(NSString*)s andCipherAlgorithm:(NBSCrypto_MAC_CIPHER)a setKeyForMAC:(NSString*)k
{
    NBSCryptoHash *r = [[self alloc] init];
    [r setCipherAlgorithm:a];
    [r useMAC:NBSCrypto_MAC_PMAC];
    [r setKeyForMAC:k];
    return [r hashString:s];
}

+ (NSString*)hashStringWithPOLY1305:(NSString *)s setKeyForMAC:(NSString*)k
{
    NBSCryptoHash *r = [[self alloc] init];
    [r useMAC:NBSCrypto_MAC_POLY1305];
    [r setKeyForMAC:k];
    return [r hashString:s];
}

+ (NSString*)hashStringWithXCBC:(NSString*)s andCipherAlgorithm:(NBSCrypto_MAC_CIPHER)a setKeyForMAC:(NSString*)k
{
    NBSCryptoHash *r = [[self alloc] init];
    [r setCipherAlgorithm:a];
    [r useMAC:NBSCrypto_MAC_XCBC];
    [r setKeyForMAC:k];
    return [r hashString:s];
}

+ (NSString *)hashPasswordWithARGON2:(NSString *)s setARGON2Type:(NBSCrypto_ARGON2_TYPE)t setCost:(int)c setIterations:(int)i setParallelismFactor:(int)p setOutputLength:(unsigned long)oLM
{
    if (!s) return @"";

    if (i < 1) i = 1;
    if (i > 20) i = 20;
    if (p < 1) p = 1;
    if (c < 8 * p) c = 8 * p;
    if (oLM < 4) oLM = 32;
    if (oLM > 128) oLM = 128;

    NSString *r=@"";
    NSString *sKEY=[s stringByAppendingString:[_HEX_PADDING objectAtIndex:0]];

    char *key = (char*)[sKEY UTF8String];
    char *salt = (char*)generateSaltOrPassword(16, 2);

    if (!key || !salt) {
	free(salt);
	return @"";
    }

    unsigned int hashoutlen = (unsigned int)oLM;
    argon2_type type = (int)t;
    unsigned int version = ARGON2_VERSION_NUMBER;
    size_t keylen = strlen(key);
    size_t saltlen = 16;

    size_t encodedlen = argon2_encodedlen((unsigned int)i, (unsigned int)c, (unsigned int)p, (unsigned int)saltlen, hashoutlen, type);
    char *encoded = calloc(encodedlen + 1, 1);
    if (!encoded) {
	free(salt);
	return @"";
    }

    int status = argon2_hash_password((unsigned int)i, (unsigned int)c, (unsigned int)p, key, keylen, salt, saltlen, NULL, hashoutlen, encoded, encodedlen, type, version);
    if (status == NBSCrypto_OK) {
	r = [r stringByAppendingFormat:@"%s", encoded];
    } else {
	r = @"";
    }

    free(encoded);
    free(salt);

    return r;
}

+ (BOOL)validatePasswordWithARGON2:(NSString *)s setHASH:(NSString *)h
{
    if (h.length == 0) { return NO; }
    const unsigned char *pwd = (s != nil) ? (const unsigned char *)[s UTF8String] : (const unsigned char *)"";
    const unsigned char *hB  = (const unsigned char *)[h UTF8String];
    if (pwd == NULL || hB == NULL) { return NO; }
    return (argon2_verify_password(pwd, hB) == 0);
}

+ (NSString *)hashPasswordWithBCRYPT:(NSString *)s setCost:(int)c setVersion:(NBSCrypto_BCRYPT_VERSION)v
{
    if (!s) {return @"";}
    if (c < 4 || c > 31) {return @"";}

    const char *passwordBytes = [s UTF8String];
    if (!passwordBytes) { return @""; }

    unsigned long oL = 64;
    char out[64] = {0};

    int status = bcrypt_hash_password((const unsigned char *)passwordBytes, (int)v, c, out, &oL);
    if (status != 0 || oL == 0) {
	return @"";
    }

    size_t actualLength = strnlen(out, sizeof(out));
    NSString *result = [[NSString alloc] initWithBytes:out length:actualLength encoding:NSUTF8StringEncoding];

    memset_s(out, sizeof(out), 0, sizeof(out));

    return result;
}

+ (BOOL)validatePasswordWithBCRYPT:(NSString *)s setHASH:(NSString *)h
{
    if (h.length == 0) { return NO; }
    const unsigned char *pwd = (s != nil) ? (const unsigned char *)[s UTF8String] : (const unsigned char *)"";
    const unsigned char *hB  = (const unsigned char *)[h UTF8String];
    if (pwd == NULL || hB == NULL) { return NO; }
    return (bcrypt_verify_password(pwd, hB) == 0);
}

+ (NSString *)hashPasswordWithSCRYPT:(NSString *)s setCost:(int)c setParallelismFactor:(int)p setBlockSize:(int)r setOutputLength:(unsigned long)outputLength
{
    if (!s) { return @""; }
    if (c < 1 || c > 30) { return @""; }
    if (r < 1 || p < 1) { return @""; }

    if (outputLength > 64) { outputLength = 64; }
    if (outputLength == 0) { outputLength = 32; }

    NSMutableString *result = [NSMutableString stringWithFormat:@"$scrypt$ln=%i,r=%i,p=%i$", c, r, p];

    NBSCryptoHash *ch = [[self alloc] init];

    const char *passwordBytes = [s UTF8String];
    if (!passwordBytes) { return @""; }

    const size_t saltLength = 16;
    unsigned char *salt = generateSaltOrPassword(saltLength, 2);
    if (!salt) { return @""; }

    NSString *saltBase64 = [ch _base64FromChar:(const unsigned char *)salt withLength:saltLength];
    [result appendFormat:@"%@$", saltBase64];

    unsigned char out[outputLength];
    scrypt_hash_password((const unsigned char *)passwordBytes, (const unsigned char *)salt, (1 << c), r, p, out, outputLength);

    free(salt);

    NSString *hashBase64 = [ch _base64FromChar:out withLength:outputLength];
    [result appendString:hashBase64];

    return [result copy];
}

+ (BOOL)validatePasswordWithSCRYPT:(NSString *)s setHASH:(NSString *)h
{
    if(h.length == 0) {return NO;}
    const unsigned char *pwd = (s != nil) ? (const unsigned char *)[s UTF8String] : (const unsigned char *)"";
    const unsigned char *hB = (const unsigned char *)[h UTF8String];
    if(pwd == NULL || hB == NULL) {return NO;}
    return (scrypt_verify_password(pwd, hB) == 0);
}

@end
