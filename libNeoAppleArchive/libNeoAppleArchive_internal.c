/*
 *  libNeoAppleArchive_internal.c
 *  libNeoAppleArchive
 *
 *  Created by Snoolie Keffaber on 2024/04/22.
 */

#include "libNeoAppleArchive.h"
#include "libNeoAppleArchive_internal.h"
#include "neo_aa_stream.h"
#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wstrict-prototypes"
#endif
#include <lzfse.h>
#if defined(__clang__)
#pragma clang diagnostic pop
#endif
#include <libzbitmap.h>
#include <zlib.h>
#include <lzma.h>
#include "compression/lzraven/lzraven.h"
#if defined(_WIN32) || defined(WIN32)
#include <windows.h>
#include <direct.h>
#include <io.h>
typedef __int64 neo_off_t;
#define neo_fseeko _fseeki64
#define neo_ftello _ftelli64
#else
typedef off_t neo_off_t;
#define neo_fseeko fseeko
#define neo_ftello ftello
#endif

#define PBZ_FILE_HEADER_SIZE 12
#define PBZ_BLOCK_HEADER_SIZE 16

static uint64_t neo_read_be64(const uint8_t *buffer) {
    uint64_t value = 0;
    for (int i = 0; i < 8; i++) {
        value = (value << 8) | buffer[i];
    }
    return value;
}

NEO_INTERNAL_API uint32_t internal_do_not_call_flip_edian_32(uint32_t num) {
    return ((num>>24)&0xff) | ((num<<8)&0xff0000) | ((num>>8)&0xff00) | ((num<<24)&0xff000000);
}

NEO_INTERNAL_API uint64_t internal_do_not_call_flip_edian_64(uint64_t num) {
    return ((num>>56)&0xff) | ((num>>40)&0xff00) | ((num>>24)&0xff0000) | ((num>>8)&0xff000000) | ((num<<8)&0xff00000000) | ((num<<24)&0xff0000000000) | ((num<<40)&0xff000000000000) | ((num<<56)&0xff00000000000000);
}


NEO_INTERNAL_API char *internal_do_not_call_memrchr(char *s, int c, size_t n) {
    if (!s || n == 0) {
        return NULL;
    }

    while (n > 0) {
        n--;

        if ((unsigned char)s[n] == (unsigned char)c) {
            return s + n;
        }
    }

    return NULL;
}

NEO_INTERNAL_API void internal_do_not_call_apply_xattr_blob_to_fd(uint8_t *blob, size_t blobSize, int fd) {
#if defined(__APPLE__) || defined(__linux__)
    uint32_t blobPosition = 0;
    while (blobPosition < blobSize) {
        size_t remaining = blobSize - blobPosition;
        if (remaining < sizeof(uint32_t)) {
            NEO_AA_LogError("Incomplete XAT item size\n");
            return;
        }
        uint8_t *currentXAT = blob + blobPosition;
        uint32_t xatItemSize;
        memcpy(&xatItemSize, currentXAT, sizeof(xatItemSize));

        if (xatItemSize < 5 || (size_t)xatItemSize > remaining) {
            NEO_AA_LogError("Invalid XAT item size\n");
            return;
        }
        if ((blobPosition + xatItemSize) > blobSize) {
            /* I'm not sure if libAppleArchive itself does this, but rather than erroring we attempt to fix it. */
            /* Some problems may arrive if XAT blob is over 4GB but that will probably never happen. */
            NEO_AA_LogErrorF("libNeoAppleArchive: xatItemSize (%d) reaches past size of XAT blob (%zu). Setting item size to blobSize and hoping for the best...\n",xatItemSize,blobSize);
            xatItemSize = (uint32_t)blobSize - blobPosition;
        }
        const char *xattrName = (const char *)currentXAT + 4;
        /* Name should be ended with NULL, so we can just use strnlen() for this */
        size_t xattrNameLen = strnlen(xattrName, xatItemSize - 4);
        if (xatItemSize < (4 + xattrNameLen + 1)) {
            /* Name + null byte reaches past xatItemSize, error :( */
            NEO_AA_LogErrorF("(%lu) reaches past xatItemSize (%d).\n",(4 + xattrNameLen + 1), xatItemSize);
            return;
        }
        void *xattrValue = (void *)(xattrName + xattrNameLen + 1);
        size_t xattrValueLen = xatItemSize - (4 + xattrNameLen + 1);
#if defined(__linux__)
        if (xattrValueLen) {
            fsetxattr(fd, xattrName, xattrValue, xattrValueLen, 0);
        } else {
            /* xattr has no value ???; use 0 for the value */
            fsetxattr(fd, xattrName, 0, 0, 0);
        }
#else
        /* macOS */
        if (xattrValueLen) {
            fsetxattr(fd, xattrName, xattrValue, xattrValueLen, 0, 0);
        } else {
            /* xattr has no value ???; use 0 for the value */
            fsetxattr(fd, xattrName, 0, 0, 0, 0);
        }
#endif
        blobPosition += xatItemSize;
    }
#else
    (void)blob;
    (void)blobSize;
    (void)fd;

    printf("libNeoAppleArchive does not support XAT parsing on non-macOS/Linux.\n");
#endif
}

NEO_INTERNAL_API void internal_do_not_call_is_field_key_available(uint32_t key) {
    /* These blobs have not yet been implemented */
    /*
     * TODO: This is bad. The library should not close the caller!
     * Instead, it should just return error. Do this later.
     */
    NEO_AA_AssertUnsupportedKey(key, "ACL");
    NEO_AA_AssertUnsupportedKey(key, "YAF");
}

NEO_INTERNAL_API int internal_do_not_call_is_field_type_supported_size(NeoAAFieldType fieldType, size_t fieldSize) {
    if (!fieldSize) {
        /* Only flags should be 0 in size */
        return (fieldType == NEO_AA_FIELD_TYPE_FLAG);
    }
    if (fieldSize == 1) {
        /* Only UINT can be 1 in size */
        return (fieldType == NEO_AA_FIELD_TYPE_UINT);
    }
    if (fieldSize == 2) {
        /* The size to store the string size in NEO_AA_FIELD_TYPE_STRING is 2 bytes btw */
        return ((fieldType == NEO_AA_FIELD_TYPE_UINT) || (fieldType == NEO_AA_FIELD_TYPE_BLOB) || (fieldType == NEO_AA_FIELD_TYPE_STRING));
    }
    if (fieldSize == 4) {
        return ((fieldType == NEO_AA_FIELD_TYPE_UINT) || (fieldType == NEO_AA_FIELD_TYPE_BLOB) || (fieldType == NEO_AA_FIELD_TYPE_HASH));
    }
    if (fieldSize == 8) {
        return ((fieldType == NEO_AA_FIELD_TYPE_UINT) || (fieldType == NEO_AA_FIELD_TYPE_BLOB) || (fieldType == NEO_AA_FIELD_TYPE_TIMESPEC));
    }
    if (fieldSize == 12) {
        return (fieldType == NEO_AA_FIELD_TYPE_TIMESPEC);
    }
    if (fieldType == NEO_AA_FIELD_TYPE_HASH) {
        return ((fieldSize == 20) || (fieldSize == 32) || (fieldSize == 48) || (fieldSize == 64));
    }
    return 0;
}

/* Unsafe since we are assuming that the type corresponds to size, and not taking future field types into account */
NEO_INTERNAL_API char internal_do_not_call_neo_aa_header_subtype_for_field_type_and_size(uint32_t fieldType, size_t fieldSize) {
    if (!fieldSize) {
        /* Assume NEO_AA_FIELD_TYPE_FLAG */
        return '*';
    }
    if (fieldType == NEO_AA_FIELD_TYPE_STRING) {
        /* Assume fieldSize is 2 */
        return 'P';
    }
    if (fieldType == NEO_AA_FIELD_TYPE_UINT) {
        /* Cool trick */
        return '0'+fieldSize;
    }
    if (fieldType == NEO_AA_FIELD_TYPE_BLOB) {
        /* Assume fieldSize is 2,4,8 */
        /* A,B,C evil hack */
        return 'A'+(fieldSize>>2);
    }
    if (fieldSize == 12) {
        /* Assume NEO_AA_FIELD_TYPE_TIMESPEC */
        return 'T';
    }
    if (fieldType == NEO_AA_FIELD_TYPE_TIMESPEC) {
        /* Since it wasn't 12, fieldSize must be 8 */
        return 'S';
    }
    /* Assume fieldType is NEO_AA_FIELD_TYPE_HASH */
    /* Evil hack */
    return 'F'+(fieldSize>>4);
}

NEO_INTERNAL_API uint64_t internal_do_not_call_neo_aa_archive_header_key_pos_in_encoded_data(NeoAAHeader header, int index) {
    if (!header) {
        NEO_AA_LogError("header is NULL\n");
        return 0;
    }
    if (index < 0) {
        NEO_AA_LogError("(index < 0) returned valid\n");
        return 0;
    }
    size_t headerSize = header->headerSize;
    uint32_t fieldCount = header->fieldCount;
    if (!fieldCount) {
        NEO_AA_LogError("header->fieldCount=0\n");
        return 0;
    }
    if (!index) {
        /* Index is 0; this is the first field key */
        return 6;
    }
    if (!(index < (int)fieldCount)) {
        NEO_AA_LogError("!(index < (int)fieldCount) returned valid\n");
        return 0;
    }
    size_t currentPos = 6;
    for (int i = 0; i < index; i++) {
        if (currentPos >= headerSize) {
            NEO_AA_LogError("reached past encodedData\n");
            return 0;
        }
        size_t fieldSize = neo_aa_header_get_field_size(header, i);
        NeoAAFieldType fieldType = neo_aa_header_get_field_type(header, i);
        /* Go past the fieldKey and subtype in encoded data */
        currentPos += 4;
        if (fieldType == NEO_AA_FIELD_TYPE_STRING) {
            /* NEO_AA_FIELD_TYPE_STRING */
            /* Go past string size, which is stored in 2 bytes, to the string itself */
            currentPos += 2;
        }
        /* Go past field value */
        if (fieldSize > headerSize - currentPos) {
          NEO_AA_LogError("field size exceeds remaining header size\n");
          return 0;
        }
        currentPos += fieldSize;
        if (currentPos > headerSize) {
            NEO_AA_LogError("reached past encodedData\n");
            return 0;
        }
    }
    return (uint64_t)currentPos;
}

NEO_INTERNAL_API size_t internal_do_not_call_neo_aa_archive_item_encoded_data_size_for_encoded_data(size_t maxSize, uint8_t *data) {
    if (data == NULL || maxSize < 6) {
        NEO_AA_LogError("encoded data too small\n");
        return 0;
    }

    uint32_t headerMagic;
    memcpy(&headerMagic, data, sizeof(headerMagic));
    if (headerMagic != AAR_MAGIC && headerMagic != YAA_MAGIC) { /* AA01/YAA1 */
        NEO_AA_LogError("data is not raw header (compression not yet supported)\n");
        return 0;
    }

    size_t encodedHeaderSize = (size_t)((uint32_t)data[4] | ((uint32_t)data[5]<<8)); /* [fuzz-triage] 2-byte read */
    size_t archiveItemSize = encodedHeaderSize;
    if (maxSize < encodedHeaderSize) {
        NEO_AA_LogError("header size is larger than maxSize\n");
        return 0;
    }
    NeoAAHeader header = neo_aa_header_create_with_encoded_data(encodedHeaderSize, data);
    if (!header) {
        NEO_AA_LogError("failed to create NeoAAHeader\n");
        return 0;
    }
    /* cycle all fields, add blobSize to item size */
    int fieldCount = header->fieldCount;
    for (int i = 0; i < fieldCount; i++) {
        if (neo_aa_header_get_field_type(header, i) == NEO_AA_FIELD_TYPE_BLOB) {
            size_t blobSize = neo_aa_header_get_field_key_uint(header, i);
            if (blobSize > maxSize - archiveItemSize) {
                NEO_AA_LogError("blob size is larger than the remaining data\n");
                neo_aa_header_destroy_nozero(header);
                return 0;
            }
            archiveItemSize += blobSize;
        }
    }
    neo_aa_header_destroy_nozero(header);
    return archiveItemSize;
}

/*
 * internal_do_not_call_inflate
 *
 * Function used for zlib decompression from buffers.
 * src: the source buffer containing the compressed (gzip or zlib) data
 * srcLen: the length of the source buffer
 * dst: the destination buffer, into which the output will be written
 * dstLen: the length of the destination buffer
 *
 * Return values:
 * Z_BUF_ERROR: if dstLen is not large enough to fit the inflated data
 * Z_MEM_ERROR: if there's insufficient memory to perform the decompression
 * Z_DATA_ERROR: if the input data was corrupt
 */
NEO_INTERNAL_API int internal_do_not_call_inflate(const void *src, int srcLen, void *dst, int dstLen) {
    z_stream strm  = {0};
    strm.total_in  = strm.avail_in  = srcLen;
    strm.total_out = strm.avail_out = dstLen;
    strm.next_in   = (Bytef *) src;
    strm.next_out  = (Bytef *) dst;

    strm.zalloc = Z_NULL;
    strm.zfree  = Z_NULL;
    strm.opaque = Z_NULL;

    int err = -1;
    int ret = -1;

    err = inflateInit2(&strm, (15 + 32)); //15 window bits, and the +32 tells zlib to to detect if using gzip or zlib
    if (err == Z_OK) {
        err = inflate(&strm, Z_FINISH);
        if (err == Z_STREAM_END) {
            ret = (int)strm.total_out;
        }
        else {
             inflateEnd(&strm);
             return err;
        }
    }
    else {
        inflateEnd(&strm);
        return err;
    }

    inflateEnd(&strm);
    return ret;
}

#define NEO_AA_STREAM_BUFFER_SIZE (1024 * 1024)

NEO_INTERNAL_API int internal_do_not_call_inflate_stream(FILE *src, FILE *dst, uint64_t compressedSize) {
    z_stream strm = {0};
    uint8_t *inBuffer = malloc(NEO_AA_STREAM_BUFFER_SIZE);
    uint8_t *outBuffer = malloc(NEO_AA_STREAM_BUFFER_SIZE);

    if (!inBuffer || !outBuffer) {
        free(inBuffer);
        free(outBuffer);
        return -1;
    }

    if (inflateInit2(&strm, 15 + 32) != Z_OK) {
        free(inBuffer);
        free(outBuffer);
        return -1;
    }

    uint64_t remaining = compressedSize;
    int result = -1;
    int status = Z_OK;

    while (remaining > 0 && status != Z_STREAM_END) {
        size_t amount; 
        if (remaining > NEO_AA_STREAM_BUFFER_SIZE) {
            amount = NEO_AA_STREAM_BUFFER_SIZE;
        } else {
            amount = (size_t)remaining;
        }

        if (neo_aa_read_exact(src, inBuffer, amount)) {
            goto cleanup;
        }

        remaining -= amount;

        strm.next_in = inBuffer;
        strm.avail_in = (uInt)amount;

        while (strm.avail_in > 0 && status != Z_STREAM_END) {
            strm.next_out = outBuffer;
            strm.avail_out = NEO_AA_STREAM_BUFFER_SIZE;

            status = inflate(&strm, Z_NO_FLUSH);

            if (status != Z_OK && status != Z_STREAM_END) {
                goto cleanup;
            }

            size_t produced = NEO_AA_STREAM_BUFFER_SIZE - strm.avail_out;

            if (produced && fwrite(outBuffer, 1, produced, dst) != produced) {
                goto cleanup;
            }
        }
    }

    if (status == Z_STREAM_END) {
        result = 0;
    }

cleanup:
    inflateEnd(&strm);
    free(inBuffer);
    free(outBuffer);
    return result;
}


#define NEO_AA_LZMA_BUFFER_SIZE (1024 * 1024)
#define NEO_AA_LZMA_MEMLIMIT (256ULL * 1024 * 1024)

/* Read an unsigned 64-bit big-endian integer. */
static uint64_t neo_aa_read_be64(const uint8_t *data) {
    return ((uint64_t)data[0] << 56) |
           ((uint64_t)data[1] << 48) |
           ((uint64_t)data[2] << 40) |
           ((uint64_t)data[3] << 32) |
           ((uint64_t)data[4] << 24) |
           ((uint64_t)data[5] << 16) |
           ((uint64_t)data[6] << 8)  |
           ((uint64_t)data[7]);
}

NEO_INTERNAL_API int internal_do_not_call_lzma_stream(FILE *src, FILE *dst, uint64_t archiveSize) {
    uint8_t header[12];
    uint8_t chunkHeader[16];

    uint8_t *inBuffer = NULL;
    uint8_t *outBuffer = NULL;

    int result = -1;

    if (!src || !dst || archiveSize < sizeof(header)) {
        return -1;
    }

    inBuffer = malloc(NEO_AA_LZMA_BUFFER_SIZE);
    outBuffer = malloc(NEO_AA_LZMA_BUFFER_SIZE);

    if (!inBuffer || !outBuffer) {
        goto cleanup;
    }

    /* PBZX file header. */
    if (neo_aa_read_exact(src, header, sizeof(header))) {
        goto cleanup;
    }

    if (memcmp(header, "pbzx", 4) != 0) {
        goto cleanup;
    }

    /* The block size is informational, not a chunk count. */
    uint64_t blockSize = neo_aa_read_be64(header + 4);

    if (!blockSize) {
        goto cleanup;
    }

    uint64_t remaining = archiveSize - sizeof(header);

    while (remaining > 0) {
        if (remaining < sizeof(chunkHeader)) {
            goto cleanup;
        }

        if (neo_aa_read_exact(src, chunkHeader, sizeof(chunkHeader))) {
            goto cleanup;
        }

        remaining -= sizeof(chunkHeader);

        uint64_t uncompressedSize = neo_aa_read_be64(chunkHeader);
        uint64_t compressedSize = neo_aa_read_be64(chunkHeader + 8);

        if (!uncompressedSize || !compressedSize || compressedSize > remaining) {
            goto cleanup;
        }

        /*
         * Uncompressed PBZX chunk.
         * A chunk is stored directly when both sizes are equal.
         */
        if (compressedSize == uncompressedSize) {
            uint64_t chunkRemaining = compressedSize;

            while (chunkRemaining > 0) {
                size_t amount;
                if (chunkRemaining > NEO_AA_LZMA_BUFFER_SIZE) {
                    amount = NEO_AA_LZMA_BUFFER_SIZE;
                } else {
                    amount = (size_t)chunkRemaining;
                }

                if (neo_aa_read_exact(src, inBuffer, amount)) {
                    goto cleanup;
                }

                if (fwrite(inBuffer, 1, amount, dst) != amount) {
                    goto cleanup;
                }

                chunkRemaining -= amount;
            }

            remaining -= compressedSize;
            continue;
        }

        /*
         * Compressed PBZX chunk.
         * Each chunk contains its own independent XZ stream.
         */
        lzma_stream strm = LZMA_STREAM_INIT;

        lzma_ret lzret = lzma_stream_decoder(&strm, NEO_AA_LZMA_MEMLIMIT, 0);

        if (lzret != LZMA_OK) {
            lzma_end(&strm);
            goto cleanup;
        }

        uint64_t compressedRemaining = compressedSize;
        uint64_t decompressedTotal = 0;

        int chunkFailed = 0;
        int streamEnded = 0;

        while (!streamEnded) {
            if (strm.avail_in == 0 && compressedRemaining > 0) {
                size_t amount;
                if (compressedRemaining > NEO_AA_LZMA_BUFFER_SIZE) {
                    amount = NEO_AA_LZMA_BUFFER_SIZE;
                } else {
                    amount = (size_t)compressedRemaining;
                }

                if (neo_aa_read_exact(src, inBuffer, amount)) {
                    chunkFailed = 1;
                    break;
                }

                compressedRemaining -= amount;

                strm.next_in = inBuffer;
                strm.avail_in = (size_t)amount;
            }

            strm.next_out = outBuffer;
            strm.avail_out = NEO_AA_LZMA_BUFFER_SIZE;

            lzma_action action;
            if (compressedRemaining == 0 && strm.avail_in == 0) {
                action = LZMA_FINISH;
            } else {
                action = LZMA_RUN;
            }

            lzret = lzma_code(&strm, action);

            size_t produced = NEO_AA_LZMA_BUFFER_SIZE - strm.avail_out;

            if ((uint64_t)produced > uncompressedSize - decompressedTotal) {
                chunkFailed = 1;
                break;
            }

            if (produced && fwrite(outBuffer, 1, produced, dst) != produced) {
                chunkFailed = 1;
                break;
            }

            decompressedTotal += produced;

            if (lzret == LZMA_STREAM_END) {
                streamEnded = 1;
            } else if (lzret != LZMA_OK) {
                chunkFailed = 1;
                break;
            } else if (action == LZMA_FINISH && produced == 0 && strm.avail_out != 0) {
                chunkFailed = 1;
                break;
            }
        }

        /*
         * Require exact input consumption and exact output size.
         * This also rejects trailing bytes after an XZ stream.
         */
        if (!chunkFailed && (decompressedTotal != uncompressedSize || compressedRemaining != 0 || strm.avail_in != 0)) {
            chunkFailed = 1;
        }

        lzma_end(&strm);

        if (chunkFailed) {
            goto cleanup;
        }

        remaining -= compressedSize;
    }

    result = 0;

cleanup:
    free(inBuffer);
    free(outBuffer);

    return result;
}

/* 
 * As strnlen is not part of ISO C, I've decided it's best to
 * have the implementation be in the library itself.
 */
NEO_INTERNAL_API size_t internal_do_not_call_strnlen(const char *s, size_t maxlen) {
    size_t len = 0;

    while (len < maxlen && s[len] != '\0') {
        len++;
    }

    return len;
}


NEO_INTERNAL_API int internal_do_not_call_decompress_blocks(FILE *src, FILE *dst, uint64_t archiveSize, int algorithm) {

    if (archiveSize < PBZ_FILE_HEADER_SIZE) {
        NEO_AA_LogError("PBZ archive too short\n");
        return -1;
    }

    if (neo_fseeko(src, 0, SEEK_SET) != 0) {
        return -1;
    }

    uint8_t fileHeader[PBZ_FILE_HEADER_SIZE];

    if (neo_aa_read_exact(src, fileHeader, sizeof(fileHeader))) {
        NEO_AA_LogError("failed to read PBZ header\n");
        return -1;
    }

    uint64_t blockSize = neo_read_be64(fileHeader + 4);

    if (!blockSize || blockSize > SIZE_MAX || blockSize > NEO_PBZE_CHUNK_SIZE) {
        NEO_AA_LogError("invalid PBZ block size\n");
        return -1;
    }

    uint64_t remaining = archiveSize - PBZ_FILE_HEADER_SIZE;
    uint64_t totalUncompressedSize = 0;

    while (remaining > 0) {
        if (remaining < PBZ_BLOCK_HEADER_SIZE) {
            NEO_AA_LogError("corrupted data: incomplete block header\n");
            return -1;
        }

        uint8_t blockHeader[PBZ_BLOCK_HEADER_SIZE];

        if (neo_aa_read_exact(src, blockHeader, sizeof(blockHeader))) {
            NEO_AA_LogError("failed to read block header\n");
            return -1;
        }

        remaining -= PBZ_BLOCK_HEADER_SIZE;

        uint64_t uncompressedSize64 = neo_read_be64(blockHeader);
        uint64_t compressedSize64 = neo_read_be64(blockHeader + 8);

        if (!uncompressedSize64 || !compressedSize64 ||
            uncompressedSize64 > blockSize ||
            compressedSize64 > blockSize ||
            uncompressedSize64 > SIZE_MAX ||
            compressedSize64 > SIZE_MAX ||
            compressedSize64 > remaining) {
            NEO_AA_LogError("invalid or out-of-bounds block sizes\n");
            return -1;
        }

        size_t uncompressedSize = (size_t)uncompressedSize64;
        size_t compressedSize = (size_t)compressedSize64;

        if (uncompressedSize64 > UINT64_MAX - totalUncompressedSize) {
            NEO_AA_LogError("uncompressed size overflow\n");
            return -1;
        }

        uint8_t *compressed = malloc(compressedSize);
        uint8_t *uncompressed = malloc(uncompressedSize);

        if (!compressed || !uncompressed) {
            free(compressed);
            free(uncompressed);
            NEO_AA_ErrorHeapAlloc();
            return -1;
        }

        if (neo_aa_read_exact(src, compressed, compressedSize)) {
            free(compressed);
            free(uncompressed);
            NEO_AA_LogError("failed to read compressed block\n");
            return -1;
        }

        remaining -= compressedSize;

        if (neo_aa_archive_decompress_chunk(algorithm, uncompressed, uncompressedSize, compressed, compressedSize)) {
            free(compressed);
            free(uncompressed);
            NEO_AA_LogError("failed to decompress archive block\n");
            return -1;
        }

        if (fwrite(uncompressed, 1, uncompressedSize, dst) != uncompressedSize) {
            free(compressed);
            free(uncompressed);
            NEO_AA_LogError("failed to write decompressed block\n");
            return -1;
        }

        totalUncompressedSize += uncompressedSize;

        free(compressed);
        free(uncompressed);
    }

    return 0;
}

NEO_INTERNAL_API int neo_aa_archive_plain_compress_chunk(int algorithm, uint8_t *output, size_t outputCapacity, const uint8_t *input, size_t inputSize, size_t *outputSize) {
    *outputSize = 0;

    if (algorithm == NEO_AA_COMPRESSION_LZFSE) {
        size_t size = lzfse_encode_buffer(output, outputCapacity, input, inputSize, NULL);

        if (!size || size > outputCapacity) {
            NEO_AA_LogError("lzfse compression failed\n");
            return 1;
        }

        *outputSize = size;
        return 0;
    }

    if (algorithm == NEO_AA_COMPRESSION_ZLIB) {
        uLongf size = (uLongf)outputCapacity;
        int ret = compress2(output, &size, input, (uLong)inputSize, Z_BEST_COMPRESSION);
        if (ret != Z_OK) {
            NEO_AA_LogErrorF("zlib compression failed with error code %d\n", ret);
            return 1;
        }
        *outputSize = (size_t)size;
        return 0;
    }

    if (algorithm == NEO_AA_COMPRESSION_LZBITMAP) {
        size_t size = 0;
        int ret = zbm_compress(output, outputCapacity, (uint8_t *)input, inputSize, &size);
        if (ret) {
            NEO_AA_LogErrorF("lzbitmap compression failed with error code %d\n", ret);
            return 1;
        }
        *outputSize = size;
        return 0;
    }

    if (algorithm == NEO_AA_COMPRESSION_LZMA) {
        size_t size = 0;
        lzma_ret ret = lzma_easy_buffer_encode(6, LZMA_CHECK_CRC64, NULL, input, inputSize, output, &size, outputCapacity);
        if (ret != LZMA_OK) {
            NEO_AA_LogErrorF("lzma compression failed with error code %d\n", (int)ret);
            return 1;
        }
        *outputSize = size;
        return 0;
    }

    if (algorithm == NEO_AA_COMPRESSION_LZRAVEN) {
        size_t size = lzraven_encode_buffer(output, outputCapacity, input, inputSize);
        if (!size || size > outputCapacity) {
            NEO_AA_LogError("lzraven compression failed\n");
            return 1;
        }
        *outputSize = size;
        return 0;
    }

    return 1;
}

NEO_INTERNAL_API int neo_aa_archive_decompress_chunk(int algorithm, uint8_t *output, size_t outputSize, const uint8_t *input, size_t inputSize) {
    if (inputSize == outputSize) {
        memcpy(output, input, outputSize);
        return 0;
    }

    if (algorithm == NEO_AA_COMPRESSION_LZFSE) {
        size_t totalOut = lzfse_decode_buffer(output, outputSize, input, inputSize, NULL);
        return totalOut == outputSize ? 0 : 1;
    }

    if (algorithm == NEO_AA_COMPRESSION_ZLIB) {
        if (inputSize > INT_MAX || outputSize > INT_MAX) {
            return 1;
        }
        int totalOut = internal_do_not_call_inflate(input, (int)inputSize, output, (int)outputSize);
        return totalOut >= 0 && (size_t)totalOut == outputSize ? 0 : 1;
    }

    if (algorithm == NEO_AA_COMPRESSION_LZBITMAP) {
        size_t totalOut = 0;
        int ret = zbm_decompress(output, outputSize, input, inputSize, &totalOut);
        return !ret && totalOut == outputSize ? 0 : 1;
    }

    if (algorithm == NEO_AA_COMPRESSION_LZRAVEN) {
        size_t totalOut = lzraven_decode_buffer(output, outputSize, input, inputSize);
        return totalOut == outputSize ? 0 : 1;
    }

    if (algorithm == NEO_AA_COMPRESSION_LZMA) {
        uint64_t memlimit = UINT64_MAX;
        size_t inputOffset = 0;
        size_t outputOffset = 0;
        lzma_ret ret = lzma_stream_buffer_decode(&memlimit, 0, NULL, input, &inputOffset, inputSize, output, &outputOffset, outputSize);
        return ret == LZMA_OK && inputOffset == inputSize && outputOffset == outputSize ? 0 : 1;
    }

    return 1;
}

__attribute__((used)) void internal_do_not_call_neo_aa_thanks(void) {
    printf("libNeoAppleArchive is a creation of Snoolie K and is a work of love from years of reversing, dating back to 2023. Thank you for using, and I hope you like this library. :')\n");
}
