#include "blocklist.h"
#include "helpers.h"

#include <assert.h>
#include <ctype.h>
#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// Returns the slot index (by hashing the name), which is where probing for it starts
static size_t index_key(const char *name, const blocklist *l) {
    uint64_t h = FNV_OFFSET;
    for (const char *c = name; *c; c++) {
        uint8_t lower = (uint8_t)tolower((unsigned char)*c);
        h = fnv1a(h, &lower, 1);
    }
    return h % l->capacity;
}

// Adds name to the table using linear probing, growing the table if it's too full
// Stores the pointer rather than a copy, so name must outlive l. Does nothing if name is already listed
static void insert_name(char *name, blocklist *l) {
    size_t index = index_key(name, l);
    size_t distance = 0;
    while (l->names[index]) {
        if (strcasecmp(l->names[index], name) == 0) return; // Already listed
        index = (index + 1) % l->capacity;
        distance += 1;
        assert(distance < l->capacity); // The load factor should always leave an empty slot
    }
    l->names[index] = name;
    l->entry_count++;

    const double load_factor = (double)l->entry_count / (double)l->capacity;
    if (load_factor >= MAX_LOAD_FACTOR) {
        const size_t new_size = l->capacity * 2;
        blocklist_resize(l, new_size);
    }
}

// Returns true if the table contains exactly this name, ignoring case
static bool contains_exact(const char *name, const blocklist *l) {
    size_t index = index_key(name, l);
    size_t distance = 0;
    while (l->names[index]) {
        if (strcasecmp(l->names[index], name) == 0) return true;
        index = (index + 1) % l->capacity;
        distance += 1;
        if (distance >= l->capacity) return false;
    }
    return false;
}

// Returns a newly allocated, null-terminated copy of the file and writes its size to out_size
// Returns NULL on failure
static char *read_file(const char *path, size_t *out_size) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;

    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return NULL;
    }
    const long size = ftell(f);
    if (size < 0) {
        fclose(f);
        return NULL;
    }
    rewind(f);

    char *buf = malloc((size_t)size + 1);
    if (!buf) {
        fclose(f);
        return NULL;
    }

    const size_t read = fread(buf, 1, (size_t)size, f);
    fclose(f);
    if (read != (size_t)size) {
        free(buf);
        return NULL;
    }

    buf[size] = '\0';
    *out_size = (size_t)size;
    return buf;
}

// Returns an empty blocklist with `size` slots, or NULL if allocation fails
blocklist *blocklist_create(const size_t size) {
    blocklist *l = malloc(sizeof *l);
    if (!l) return NULL;

    l->names = calloc(size, sizeof *l->names);
    if (!l->names) {
        free(l);
        return NULL;
    }
    l->bufs = NULL;
    l->buf_count = 0;
    l->entry_count = 0;
    l->capacity = size;
    return l;
}

// Frees the blocklist, its table and the file contents its names point into
void blocklist_free(blocklist *l) {
    if (!l) return;
    free(l->names);
    for (size_t i = 0; i < l->buf_count; i++)
        free(l->bufs[i]);
    free(l->bufs);
    free(l);
}

// Returns true if name or any of its parent domains is listed
bool blocklist_contains(const char *name, const blocklist *l) {
    for (const char *p = name; p; p = strchr(p, '.'), p = p ? p + 1 : NULL) {
        if (contains_exact(p, l)) return true;
    }
    return false;
}

// Moves every name into a new table with `new_size` slots
// Leaves the list unchanged if allocation fails
void blocklist_resize(blocklist *l, const size_t new_size) {
    char **new_names = calloc(new_size, sizeof *new_names);
    if (!new_names) return;

    char **old_names = l->names;
    const size_t old_capacity = l->capacity;

    l->names = new_names;
    l->capacity = new_size;
    l->entry_count = 0;
    for (size_t i = 0; i < old_capacity; i++) {
        if (!old_names[i]) continue;
        insert_name(old_names[i], l);
    }
    free(old_names);
}

// Adds each domain in the file to l, skipping blank lines and # comments
// l keeps the file's contents, as its names point into them. Returns 0 on success, or -1 on failure
int blocklist_load(const char *filename, blocklist *l) {
    size_t file_size;
    char *buf = read_file(filename, &file_size);
    if (!buf) {
        perror(filename);
        return -1;
    }

    char **bufs = realloc(l->bufs, (l->buf_count + 1) * sizeof *bufs);
    if (!bufs) {
        free(buf);
        return -1;
    }
    bufs[l->buf_count++] = buf;
    l->bufs = bufs;

    char *p = buf;
    char *end = buf + file_size;

    while (p < end) {
        char *line = p;
        char *nl = memchr(p, '\n', end - p);
        if (!nl) nl = end;

        *nl = '\0';
        p = nl + 1;

        size_t len = nl - line;
        if (len > 0 && line[len - 1] == '\r') line[--len] = '\0';
        if (len == 0 || line[0] == '#') continue;

        insert_name(line, l);
    }

    return 0;
}
