#ifndef ZC_CORE_H
#define ZC_CORE_H

#include <stddef.h>
#include <stdint.h>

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
    ZC_ZONE_NOT_FOUND,
    ZC_ZONE_NOT_DIRECTORY,
    ZC_ZONE_IS_DIRECTORY,
    ZC_ZONE_END,
    ZC_ZONE_STALE,
    ZC_ZONE_BAD_HANDLE,
    ZC_ZONE_NAME_TOO_LONG,
    ZC_ZONE_ACCESS_DENIED,
    ZC_ZONE_READ_ONLY,
    ZC_ZONE_EXISTS,
    ZC_ZONE_NOT_EMPTY,
    ZC_ZONE_NO_SPACE,
    ZC_ZONE_CONFLICT,
    ZC_ZONE_CROSS_EXCLUSION,
    ZC_ZONE_PROTECTED,
};

enum {
    ZC_ZONE_OPEN_READ_ONLY = 0,
    ZC_ZONE_OPEN_READ_WRITE = 1,
};

enum {
    ZC_ZONE_FILE_READ = 1,
    ZC_ZONE_FILE_WRITE = 2,
    ZC_ZONE_FILE_CREATE = 4,
    ZC_ZONE_FILE_TRUNCATE = 8,
    ZC_ZONE_FILE_EXCL = 16,
};

enum {
    ZC_ZONE_RENAME_NOREPLACE = 1,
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

/* Inspect public archive or zone metadata with password NULL and length zero.
 * A supplied archive password requests authenticated archive inspection.
 * Path and password follow zc_extract. A nonzero redact hides identifying details.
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
/* Match the public identity and report archive or zone metadata without a
 * password. A supplied ZAF password requests authenticated archive inspection.
 */
int zc_info_with_zaf(zc_zaf_request request, int redact, char **report);
int zc_zaf_verify(zc_zaf_request request);
int zc_zaf_info(zc_zaf_request request, int redact, char **report);

typedef uint64_t zc_zone_handle;
typedef uint64_t zc_zone_file;
typedef uint64_t zc_zone_dir;
typedef const char *zc_zone_path;
typedef const void *zc_zone_input;

typedef struct {
    int64_t size;
    int64_t modified_seconds;
    uint64_t link_count;
    int32_t modified_nanoseconds;
    int is_directory;
} zc_zone_entry;

/* Open a ZoneCentral directory for read-only access, using the ZAF request's
 * source, identity and password. output_directory is unused. The view uses the
 * entries present at open time. Keep the source stable until zc_zone_close.
 * Paths within the view are relative, use '/' separators, and use '.' for root.
 * Handles are process-local. Zero is invalid. Open functions zero their out
 * handle on failure; closing a zone also closes its remaining files.
 */
int zc_zone_open(zc_zaf_request request, zc_zone_handle *zone);
int zc_zone_close(zc_zone_handle zone);
int zc_zone_stat(zc_zone_handle zone, zc_zone_path path, zc_zone_entry *entry);

/* Get one child at a zero-based index. The NUL-terminated basename is written
 * into the caller's buffer. Returns ZC_ZONE_END after the final child.
 */
int zc_zone_readdir(zc_zone_handle zone, zc_zone_path directory, size_t index,
                    char *name, size_t capacity, zc_zone_entry *entry);
int zc_zone_file_open(zc_zone_handle zone, zc_zone_path path, zc_zone_file *file);
int zc_zone_file_close(zc_zone_handle zone, zc_zone_file file);

/* Read up to capacity bytes into the caller's buffer. A successful short read
 * denotes EOF. On error bytes_read is zero and the buffer must be discarded.
 * Concurrent positional reads, including on the same file, are supported.
 */
int zc_zone_read(zc_zone_handle zone, zc_zone_file file, int64_t offset,
                void *output, size_t capacity, size_t *bytes_read);

/* Additive zone API for mode selection, stable directory snapshots, and
 * bounded file/namespace mutations. Existing read-only entry points remain
 * source- and behavior-compatible.
 */
int zc_zone_open_mode(zc_zaf_request request, int mode, zc_zone_handle *zone);
int zc_zone_is_writable(zc_zone_handle zone, int *writable);

int zc_zone_dir_open(zc_zone_handle zone, zc_zone_path directory, zc_zone_dir *dir);
int zc_zone_dir_read(zc_zone_handle zone, zc_zone_dir dir, size_t index,
                     char *name, size_t capacity, zc_zone_entry *entry);
int zc_zone_dir_close(zc_zone_handle zone, zc_zone_dir dir);

int zc_zone_file_open_flags(zc_zone_handle zone, zc_zone_path path, int flags, zc_zone_file *file);
int zc_zone_file_stat(zc_zone_handle zone, zc_zone_file file, zc_zone_entry *entry);
int zc_zone_write(zc_zone_handle zone, zc_zone_file file, int64_t offset,
                  zc_zone_input input, size_t length, size_t *bytes_written);
int zc_zone_file_truncate(zc_zone_handle zone, zc_zone_file file, int64_t size);
int zc_zone_truncate(zc_zone_handle zone, zc_zone_path path, int64_t size);
int zc_zone_file_flush(zc_zone_handle zone, zc_zone_file file);
int zc_zone_file_sync(zc_zone_handle zone, zc_zone_file file);
int zc_zone_mkdir(zc_zone_handle zone, zc_zone_path path);
int zc_zone_unlink(zc_zone_handle zone, zc_zone_path path);
int zc_zone_rmdir(zc_zone_handle zone, zc_zone_path path);
int zc_zone_rename(zc_zone_handle zone, zc_zone_path old_path, zc_zone_path new_path, int flags);
int zc_zone_set_times(zc_zone_handle zone, zc_zone_path path,
                      int64_t modified_seconds, int32_t modified_nanoseconds);
int zc_zone_sync(zc_zone_handle zone);

#ifdef __cplusplus
}
#endif

#endif
