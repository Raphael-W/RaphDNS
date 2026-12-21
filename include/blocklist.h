#ifndef DNS_BLOCKLIST_H
#define DNS_BLOCKLIST_H
#include <stdbool.h>
#include <stddef.h>

#define MAX_LOAD_FACTOR 0.5

typedef struct blocklist {
    char **names;
    char **bufs; // File contents that names point into
    size_t buf_count;
    size_t capacity;
    int entry_count;
} blocklist;

blocklist *blocklist_create(size_t size);
void blocklist_free(blocklist *l);
int blocklist_load(const char *filename, blocklist *l);
bool blocklist_contains(const char *name, const blocklist *l);
void blocklist_resize(blocklist *l, size_t new_size);

#endif // DNS_BLOCKLIST_H
