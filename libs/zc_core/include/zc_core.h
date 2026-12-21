#ifndef ZC_CORE_H
#define ZC_CORE_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
    ZC_OK = 0,
    ZC_INVALID_ARGUMENT,
    ZC_INPUT_ERROR,
    ZC_WRONG_PASSWORD,
    ZC_INVALID_ARCHIVE,
    ZC_UNSUPPORTED,
    ZC_OUTPUT_EXISTS,
    ZC_OUTPUT_ERROR,
    ZC_EXTRACTION_ERROR,
};

typedef struct {
    const char *archive_path;
    const char *password;
    size_t password_length;
    const char *output_directory;
} zc_extract_request;

/* Extract one root-level file to an existing directory without replacing output.
 * Paths are NUL-terminated and use UTF-8 on Windows. Password bytes are UTF-8
 * and need no terminator. All inputs are borrowed for the duration of the call.
 */
int zc_extract(zc_extract_request request);

#ifdef __cplusplus
}
#endif

#endif
