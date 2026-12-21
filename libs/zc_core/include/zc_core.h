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

/* Extract all files and directories without replacing existing output files.
 * The destination directory is created when missing.
 * Paths are NUL-terminated and use UTF-8 on Windows. Password bytes are UTF-8
 * and need no terminator. All inputs are borrowed for the duration of the call.
 */
int zc_extract(zc_extract_request request);

typedef struct {
    const char *archive_path;
    const char *password;
    size_t password_length;
    int redact;
} zc_info_request;

/* Read archive properties with the recipient's password. Path and password
 * use the same conventions as zc_extract. A nonzero redact hides labels and
 * timestamps. On success, report points to UTF-8 text to release with free().
 * On error, report is set to NULL when supplied.
 */
int zc_info(zc_info_request request, char **report);

#ifdef __cplusplus
}
#endif

#endif
