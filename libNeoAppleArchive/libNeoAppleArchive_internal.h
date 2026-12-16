/*
 *  libNeoAppleArchive_internal.h
 *  libNeoAppleArchive
 *
 *  Created by Snoolie Keffaber on 2024/04/24.
 */

#ifndef libNeoAppleArchive_h
#error Include libNeoAppleArchive.h instead of this file
#endif

#ifndef libNeoAppleArchive_internal_h
#define libNeoAppleArchive_internal_h

#ifdef __cplusplus
extern "C" {
#endif

uint32_t internal_do_not_call_flip_edian_32(uint32_t num);
#define FLIP_32(x) internal_do_not_call_flip_edian_32(x)
uint64_t internal_do_not_call_flip_edian_64(uint64_t num);
#define FLIP_64(x) internal_do_not_call_flip_edian_64(x)

/*
 * WARNING: DO NOT USE NEO_AA_NullParamAssert()
 * UNLESS YOU HAVE A VERY, VERY GOOD REASON!
 *
 * For more info, check docs/code-quality/EndOfAssert.md
 */
#define NEO_AA_NullParamAssert(x) if (!x) {fprintf(stderr,"%s: invalid parameters.\n",__func__);exit(1);};

#define NEO_AA_LogError(msg) fprintf(stderr, "%s: %s", __func__, msg);
/* Logs to stderr. printf-like. */
#define NEO_AA_LogErrorF(fmt, ...) fprintf(stderr, "%s " fmt, __func__, __VA_ARGS__);

#define NEO_AA_UnsupportedKey(key) NEO_AA_LogErrorF("Unsupported field key for libNeoAppleArchive: %s\n",key)
#define NEO_AA_AssertUnsupportedKey(key, unsupported) if (key == NEO_AA_FIELD_C(unsupported)) {NEO_AA_UnsupportedKey(unsupported);exit(1);};
#define NEO_AA_ErrorHeapAlloc() NEO_AA_LogError("libNeoAppleArchive failed to malloc/realloc\n")

char *internal_do_not_call_memrchr(char *s, int c, size_t n);
void internal_do_not_call_apply_xattr_blob_to_fd(uint8_t *blob, size_t blobSize, int fd);
void internal_do_not_call_is_field_key_available(uint32_t key);
int internal_do_not_call_is_field_type_supported_size(NeoAAFieldType fieldType, size_t fieldSize);
char internal_do_not_call_neo_aa_header_subtype_for_field_type_and_size(uint32_t fieldType, size_t fieldSize);
uint64_t internal_do_not_call_neo_aa_archive_header_key_pos_in_encoded_data(NeoAAHeader header, int index);
size_t internal_do_not_call_neo_aa_archive_item_encoded_data_size_for_encoded_data(size_t maxSize, uint8_t *data);
int internal_do_not_call_inflate(const void *src, int srcLen, void *dst, int dstLen);
int internal_do_not_call_inflate_stream(FILE *src, FILE *dst, uint64_t compressedSize);
int internal_do_not_call_inflate_stream(FILE *src, FILE *dst, uint64_t compressedSize);
int internal_do_not_call_lzma_stream(FILE *src, FILE *dst, uint64_t archiveSize);
size_t internal_do_not_call_strnlen(const char *s, size_t maxlen);
int internal_do_not_call_decompress_blocks(FILE *src, FILE *dst, uint64_t archiveSize, int algorithm);

int neo_aa_archive_plain_compress_chunk(int algorithm, uint8_t *output, size_t outputCapacity, const uint8_t *input, size_t inputSize, size_t *outputSize);
int neo_aa_archive_decompress_chunk(int algorithm, uint8_t *output, size_t outputSize, const uint8_t *input, size_t inputSize);

int neo_aa_header_set_field_uint_err(NeoAAHeader header, uint32_t key, size_t fieldSize, uint64_t value); /* from neo_aa_header.c */
int neo_aa_header_set_field_blob_err(NeoAAHeader header, uint32_t key, size_t fieldSize, uint64_t blobSize); /* from neo_aa_header.c */
int neo_aa_header_set_field_string_err(NeoAAHeader header, uint32_t key, size_t stringSize, char *s); /* from neo_aa_header.c */

#define AAR_MAGIC 0x31304141 /* The AAR/AA01 Magic, raw. */
#define YAA_MAGIC 0x31414159 /* From tales of old, the YAA format; replaced by AA01 / AAR. */
#define PBZ__MAGIC 0x007A6270 /* For compressed Apple Archives */
#define PBZE_MAGIC 0x657A6270 /* LZFSE */
#define PBZB_MAGIC 0x627A6270 /* LZBITMAP */
#define PBZZ_MAGIC 0x7A7A6270 /* ZLIB */
#define PBZM_MAGIC 0x6D7A6270 /* LZRAVEN */
#define PBZX_MAGIC 0x787A6270 /* LZMA */

#if defined(__clang__)
    #define NEO_INTERNAL_API __attribute__((visibility("hidden")))
#else
    #define NEO_INTERNAL_API
#endif

#ifdef __cplusplus
}
#endif

#endif /* libNeoAppleArchive_internal_h */
