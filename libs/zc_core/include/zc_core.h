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
    ZC_INVALID_KEYFILE,
    ZC_NO_MATCHING_ACCESS,
    ZC_ZONE_AUTHENTICATION_ERROR,
    ZC_ZONE_OUTPUT_OVERLAP,
    ZC_ZONE_SHORT_CHUNK, /* Retained for source compatibility. */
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
/* A nonzero overwrite permits replacing existing regular output files. */
int zc_extract_with_options(zc_extract_request request, int overwrite);

typedef struct {
    const char *archive_path;
    const char *password;
    size_t password_length;
    int redact;
} zc_info_request;

/* Read archive properties with the recipient's password, or inspect the public
 * metadata of a zone directory without a password. Path and password use the
 * same conventions as zc_extract. A nonzero redact hides identifying details.
 * On success, report points to UTF-8 text to release with free(). On error,
 * report is set to NULL when supplied.
 */
int zc_info(zc_info_request request, char **report);

enum { ZC_ZAF_SCOPE_SIZE = 32 };

typedef struct {
    const char *archive_path;
    const char *zaf_path;
    const char *password;
    size_t password_length;
    const unsigned char *scope;
    const char *output_directory;
} zc_zaf_request;

/* Read the ZAF identity and optionally match it to an archive or zone before prompting.
 * scope must point to ZC_ZAF_SCOPE_SIZE writable bytes. archive_path may be NULL.
 */
int zc_zaf_prepare(zc_zaf_request request, unsigned char *scope);

/* The password is for the ZAF. A supplied scope must come from zc_zaf_prepare
 * and is checked again before using the password. For a zone directory, the
 * destination must be outside the source. Inputs are borrowed.
 */
int zc_extract_with_zaf(zc_zaf_request request);
/* A nonzero overwrite permits replacing existing regular output files. */
int zc_extract_with_zaf_options(zc_zaf_request request, int overwrite);
/* For a zone directory, match the public identity and report public metadata. */
int zc_info_with_zaf(zc_zaf_request request, int redact, char **report);
int zc_zaf_verify(zc_zaf_request request);
int zc_zaf_info(zc_zaf_request request, int redact, char **report);

#ifdef __cplusplus
}
#endif

#endif
