// object.c — Content-addressable object store
//
// Every piece of data (file contents, directory listings, commits) is stored
// as an "object" named by its SHA-256 hash. Objects are stored under
// .pes/objects/XX/YYYYYY... where XX is the first two hex characters of the
// hash (directory sharding).
//
// PROVIDED functions: compute_hash, object_path, object_exists, hash_to_hex, hex_to_hash
// TODO functions:     object_write, object_read

#include "pes.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <openssl/evp.h>

// ─── PROVIDED ────────────────────────────────────────────────────────────────

void hash_to_hex(const ObjectID *id, char *hex_out) {
    for (int i = 0; i < HASH_SIZE; i++) {
        sprintf(hex_out + i * 2, "%02x", id->hash[i]);
    }
    hex_out[HASH_HEX_SIZE] = '\0';
}

int hex_to_hash(const char *hex, ObjectID *id_out) {
    if (strlen(hex) < HASH_HEX_SIZE) return -1;
    for (int i = 0; i < HASH_SIZE; i++) {
        unsigned int byte;
        if (sscanf(hex + i * 2, "%2x", &byte) != 1) return -1;
        id_out->hash[i] = (uint8_t)byte;
    }
    return 0;
}

void compute_hash(const void *data, size_t len, ObjectID *id_out) {
    unsigned int hash_len;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, EVP_sha256(), NULL);
    EVP_DigestUpdate(ctx, data, len);
    EVP_DigestFinal_ex(ctx, id_out->hash, &hash_len);
    EVP_MD_CTX_free(ctx);
}

// Get the filesystem path where an object should be stored.
// Format: .pes/objects/XX/YYYYYYYY...
// The first 2 hex chars form the shard directory; the rest is the filename.
void object_path(const ObjectID *id, char *path_out, size_t path_size) {
    char hex[HASH_HEX_SIZE + 1];
    hash_to_hex(id, hex);
    snprintf(path_out, path_size, "%s/%.2s/%s", OBJECTS_DIR, hex, hex + 2);
}

int object_exists(const ObjectID *id) {
    char path[512];
    object_path(id, path, sizeof(path));
    return access(path, F_OK) == 0;
}

// ─── TODO: Implement these ──────────────────────────────────────────────────

// Write an object to the store.
//
// Object format on disk:
//   "<type> <size>\0<data>"
//   where <type> is "blob", "tree", or "commit"
//   and <size> is the decimal string of the data length
//
// Steps:
//   1. Build the full object: header ("blob 16\0") + data
//   2. Compute SHA-256 hash of the FULL object (header + data)
//   3. Check if object already exists (deduplication) — if so, just return success
//   4. Create shard directory (.pes/objects/XX/) if it doesn't exist
//   5. Write to a temporary file in the same shard directory
//   6. fsync() the temporary file to ensure data reaches disk
//   7. rename() the temp file to the final path (atomic on POSIX)
//   8. Open and fsync() the shard directory to persist the rename
//   9. Store the computed hash in *id_out

// HINTS - Useful syscalls and functions for this phase:
//   - sprintf / snprintf : formatting the header string
//   - compute_hash       : hashing the combined header + data
//   - object_exists      : checking for deduplication
//   - mkdir              : creating the shard directory (use mode 0755)
//   - open, write, close : creating and writing to the temp file
//                          (Use O_CREAT | O_WRONLY | O_TRUNC, mode 0644)
//   - fsync              : flushing the file descriptor to disk
//   - rename             : atomically moving the temp file to the final path
//

//
// Returns 0 on success, -1 on error.
int object_write(ObjectType type, const void *data, size_t len, ObjectID *id_out) {
    char header[64];
    char *full_data;
    size_t full_len;
    char path[512];
    int fd;

    /* Create header like "blob 10\0" */
    sprintf(header, "%s %zu",
            type == OBJ_BLOB ? "blob" :
            type == OBJ_TREE ? "tree" : "commit",
            len);

    /* Total size = header + '\0' + data */
    full_len = strlen(header) + 1 + len;

    /* Allocate memory */
    full_data = malloc(full_len);
    if (!full_data) return -1;

    /* Copy header + null + data */
    memcpy(full_data, header, strlen(header) + 1);
    memcpy(full_data + strlen(header) + 1, data, len);

    /* Compute hash */
    compute_hash(full_data, full_len, id_out);

    /* Get object file path */
    object_path(id_out, path, sizeof(path));

    /* Create directory (.pes/objects/xx) */
    char dir[512];
    strncpy(dir, path, sizeof(dir));
    char *slash = strrchr(dir, '/');
    if (slash) {
        *slash = '\0';
        mkdir(dir, 0755);
    }

    /* Open file */
    fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        free(full_data);
        return -1;
    }

    /* Write data */
    if (write(fd, full_data, full_len) != (ssize_t)full_len) {
        close(fd);
        free(full_data);
        return -1;
    }

    close(fd);
    free(full_data);

    return 0;
}

// Read an object from the store.
//
// Steps:
//   1. Build the file path from the hash using object_path()
//   2. Open and read the entire file
//   3. Parse the header to extract the type string and size
//   4. Verify integrity: recompute the SHA-256 of the file contents
//      and compare to the expected hash (from *id). Return -1 if mismatch.
//   5. Set *type_out to the parsed ObjectType
//   6. Allocate a buffer, copy the data portion (after the \0), set *data_out and *len_out
//
// HINTS - Useful syscalls and functions for this phase:
//   - object_path        : getting the target file path
//   - fopen, fread, fseek: reading the file into memory
//   - memchr             : safely finding the '\0' separating header and data
//   - strncmp            : parsing the type string ("blob", "tree", "commit")
//   - compute_hash       : re-hashing the read data for integrity verification
//   - memcmp             : comparing the computed hash against the requested hash
//   - malloc, memcpy     : allocating and returning the extracted data
//
// The caller is responsible for calling free(*data_out).
// Returns 0 on success, -1 on error (file not found, corrupt, etc.).
int object_read(const ObjectID *id, ObjectType *type_out, void **data_out, size_t *len_out) {
    char path[512];
    int fd;
    struct stat st;
    char *buffer;
    char *data_start;

    /* Get file path */
    object_path(id, path, sizeof(path));

    /* Open file */
    fd = open(path, O_RDONLY);
    if (fd < 0) return -1;

    /* Get file size */
    if (fstat(fd, &st) < 0) {
        close(fd);
        return -1;
    }

    /* Allocate buffer */
    buffer = malloc(st.st_size);
    if (!buffer) {
        close(fd);
        return -1;
    }

    /* Read file */
    if (read(fd, buffer, st.st_size) != st.st_size) {
        free(buffer);
        close(fd);
        return -1;
    }

    /* Close file AFTER reading */
    close(fd);

    /* 🔥 INTEGRITY CHECK */
    ObjectID new_hash;
    compute_hash(buffer, st.st_size, &new_hash);

    if (memcmp(&new_hash, id, sizeof(ObjectID)) != 0) {
        free(buffer);
        return -1;
    }

    /* Find end of header */
    data_start = strchr(buffer, '\0');
    if (!data_start) {
        free(buffer);
        return -1;
    }

    data_start++;

    /* Set output length */
    *len_out = st.st_size - (data_start - buffer);

    /* Allocate output buffer */
    *data_out = malloc(*len_out);
    if (!(*data_out)) {
        free(buffer);
        return -1;
    }

    /* Copy actual data */
    memcpy(*data_out, data_start, *len_out);

    /* Set object type */
    if (type_out) {
        if (strncmp(buffer, "blob", 4) == 0)
            *type_out = OBJ_BLOB;
        else if (strncmp(buffer, "tree", 4) == 0)
            *type_out = OBJ_TREE;
        else
            *type_out = OBJ_COMMIT;
    }

    /* Free temp buffer */
    free(buffer);

    return 0;
}
