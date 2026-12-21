#include "pending.h"
#include <stdlib.h>
#include <string.h>

static pending_query *table[PENDING_SIZE];
static size_t used = 0;

// Copies q into the pending table under a random ID, which also decides its slot
// Returns the ID, or -1 if the table is full or the query couldn't be allocated
int pending_add(const pending_query *q) {
    if (used == PENDING_SIZE) return -1;

    uint16_t id;
    do {
        id = (uint16_t)arc4random_uniform(65536);
    } while (table[id % PENDING_SIZE]);

    table[id % PENDING_SIZE] = malloc(sizeof (pending_query));
    pending_query *slot = table[id % PENDING_SIZE];
    if (!slot) {
        return -1;
    }
    *slot = *q;
    slot->id = id;
    used++;
    return id;
}

// Returns the pending query with the given ID, or NULL if there isn't one
pending_query *pending_find(const uint16_t id) {
    pending_query *slot = table[id % PENDING_SIZE];
    return (slot && slot->id == id) ? slot : NULL;
}

// Returns the client's in-progress lookup with the given client ID, or NULL if there isn't one
pending_query *pending_find_client(const struct sockaddr_in *client, const uint16_t client_id) {
    for (int i = 0; i < PENDING_SIZE; i++) {
        pending_query *q = table[i];
        if (q && !q->parent && q->client_id == client_id &&
            q->client.sin_addr.s_addr == client->sin_addr.s_addr &&
            q->client.sin_port == client->sin_port) {
            return q;
        }
    }
    return NULL;
}

// Returns the in-progress client lookup for the same question, or NULL if there isn't one
pending_query *pending_find_question(const dns_question *question) {
    for (int i = 0; i < PENDING_SIZE; i++) {
        pending_query *q = table[i];
        if (q && !q->parent && strcasecmp(q->original.name, question->name) == 0 &&
            q->original.class == question->class && q->original.type == question->type) {
            return q;
        }
    }
    return NULL;
}

// Frees up a slot in the pending table
void pending_remove(pending_query *q) {
    if (!q) return;
    table[q->id % PENDING_SIZE] = NULL;
    free(q);
    used--;
}

// Returns the first expired query that isn't waiting on a child lookup, or NULL if there are none
pending_query *pending_next_expired(const time_t now) {
    for (int i = 0; i < PENDING_SIZE; i++) {
        if (table[i] && !table[i]->waiting && table[i]->expires_at <= now) {
            return table[i];
        }
    }
    return NULL;
}

// Returns when the next query not waiting on a child lookup will expire, or 0 if there are none
time_t pending_earliest(void) {
    time_t earliest = 0;
    for (int i = 0; i < PENDING_SIZE; i++) {
        if (table[i] && !table[i]->waiting && (earliest == 0 || table[i]->expires_at < earliest)) {
            earliest = table[i]->expires_at;
        }
    }
    return earliest;
}
