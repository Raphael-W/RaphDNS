#include "popular.h"
#include "cache.h"
#include "helpers.h"
#include "packet.h"
#include "db.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define MAX_LOAD_FACTOR 0.75
#define DECAY_THRESHOLD 0.25
#define PREFETCH_MIN_TTL 30

static sqlite3 *db;
static sqlite3_stmt *insert_stmt;

// Returns true if a and b have the same name (ignoring case), type and class
static bool question_equal(const dns_question *a, const dns_question *b) {
    return strcasecmp(a->name, b->name) == 0 && (a->type == b->type) && (a->class == b->class);
}

// === DB ===

// Stops using the database, without closing it. Does nothing if it was never opened
void popular_close(void) {
    sqlite3_finalize(insert_stmt);
    insert_stmt = NULL;
    db = NULL;
}

// Creates the popular table if it doesn't exist yet, then gets ready to save counts to conn
// Returns SQLITE_OK on success, otherwise the SQLite error code. Never closes conn, as the caller owns it
int popular_init(sqlite3 *conn) {
    db = conn;
    int exec_status = SQLITE_OK;

    exec_status = db_begin();
    if (exec_status != SQLITE_OK) {
        popular_close();
        return exec_status;
    }
    const char* sql =
        "CREATE TABLE IF NOT EXISTS popular ("
            "domain     TEXT    NOT NULL,"
            "type       INTEGER NOT NULL,"
            "class      INTEGER NOT NULL,"
            "count      REAL    NOT NULL,"
            "saved_at   INTEGER NOT NULL,"
            "PRIMARY KEY (domain, type, class));";

    exec_status = sqlite3_exec(db, sql, NULL, NULL, NULL);
    if (exec_status != SQLITE_OK) {
        log_db_error();
        db_rollback();
        popular_close();
        return exec_status;
    }

    exec_status = db_commit();
    if (exec_status != SQLITE_OK) {
        db_rollback();
        popular_close();
        return exec_status;
    }

    const char* insert_statement_sql =
        "INSERT INTO popular (domain, type, class, count, saved_at)"
        "VALUES (?, ?, ?, ?, ?);";
    int prep_status = sqlite3_prepare_v2(db, insert_statement_sql, -1, &insert_stmt, NULL);
    if (prep_status != SQLITE_OK) {
        log_db_error();
        popular_close();
    }
    return prep_status;
}

// === HASHMAP ===

// Returns the hash of a DNS question (case-insensitive name + type + class)
static uint64_t key_hash(const dns_question *q) {
    uint64_t h = FNV_OFFSET;
    // Hash hostname
    for (const char *c = q->name; *c; c++) {
        uint8_t lower = (uint8_t)tolower((unsigned char)*c);
        h = fnv1a(h, &lower, 1);
    }

    // Hash type + class
    const uint8_t rest[4] = {q->type >> 8, q->type & 0xFF, q->class >> 8, q->class & 0xFF};
    return fnv1a(h, rest, sizeof rest);
}

// Returns an empty table with bucket_count buckets, or one with 0 buckets if they couldn't be allocated
popular_counts popular_counts_create(size_t bucket_count) {
    popular_counts new_query_counts = {0};
    new_query_counts.buckets = calloc(bucket_count, sizeof *new_query_counts.buckets);
    new_query_counts.bucket_count = bucket_count;

    if (!new_query_counts.buckets) { new_query_counts.bucket_count = 0; }
    return new_query_counts;
}

// Moves every entry into a new array of new_count buckets. Leaves c unchanged if it can't be allocated
void popular_counts_resize(popular_counts *c, size_t new_count) {
    popular_question_entry **new_buckets = calloc(new_count, sizeof *new_buckets);
    if (!new_buckets) return;

    for (size_t i = 0; i < c->bucket_count; i++) {
        popular_question_entry *e = c->buckets[i];
        while (e) {
            popular_question_entry *next = e->next;
            popular_question_entry **head = &new_buckets[e->hash % new_count];
            e->next = *head;
            *head = e;
            e = next;
        }
    }
    free(c->buckets);
    c->buckets = new_buckets;
    c->bucket_count = new_count;
}

// Frees every entry and the buckets, leaving c empty
void popular_counts_free(popular_counts *c) {
    for (size_t i = 0; i < c->bucket_count; i++) {
        popular_question_entry *e = c->buckets[i];
        while (e) {
            popular_question_entry *next = e->next;
            free(e);
            e = next;
        }
    }
    free(c->buckets);
    c->buckets = NULL;
    c->bucket_count = 0;
    c->entry_count = 0;
}

// Returns the entry for q, adding one with a count of 0 if there isn't one yet
// Returns NULL if a new entry couldn't be allocated
static popular_question_entry *popular_counts_find_or_add(popular_counts *c, const dns_question *q) {
    const uint64_t hash = key_hash(q);
    popular_question_entry **head = &c->buckets[hash % c->bucket_count];

    // First check whether question is in bucket
    for (popular_question_entry *e = *head; e; e = e->next) {
        if (e->hash == hash && question_equal(&e->question, q)) return e;
    }

    // If not, add an entry
    popular_question_entry *e = malloc(sizeof *e);
    if (!e) return NULL; // Error allocating memory

    memcpy(&e->question, q, sizeof e->question);
    e->count = 0;
    e->refetched_expiry = 0; // Matches an uncached expiry, so names never cached aren't refetched
    e->hash = hash;

    e->next = *head;
    *head = e;
    c->entry_count++;

    // Resizing only relinks entries, so e stays valid
    double load_factor = (double)c->entry_count / (double)c->bucket_count;
    if (load_factor >= MAX_LOAD_FACTOR) {
        const size_t new_size = c->bucket_count * 2;
        popular_counts_resize(c, new_size);
    }
    return e;
}

// Adds 1 to q's count, adding it to the table if it's not there yet
void popular_counts_increment(popular_counts *c, const dns_question *q) {
    popular_question_entry *e = popular_counts_find_or_add(c, q);
    if (e) e->count++;
}

// Writes every count to path as "name type class count" lines, after a first line holding the time it was saved
// Writes to a temporary file first, so a crash part way through can't leave a half-written file behind
static bool popular_counts_save_txt(const popular_counts *c, const char *path) {
    char tmp_path[PATH_MAX];
    if (snprintf(tmp_path, sizeof tmp_path, "%s.tmp", path) >= (int)sizeof tmp_path) return false;

    FILE *f = fopen(tmp_path, "w");
    if (!f) return false;

    // Wall clock time, as monotonic time doesn't carry over between runs
    fprintf(f, "%lld\n", (long long)time(NULL));
    for (size_t i = 0; i < c->bucket_count; i++) {
        for (const popular_question_entry *e = c->buckets[i]; e; e = e->next) {
            if (e->count <= DECAY_THRESHOLD) continue;                       // Would be dropped on the next refresh anyway
            const char *name = e->question.name[0] ? e->question.name : "."; // The root is stored as an empty name
            if (strpbrk(name, " \t\r\n")) continue;                          // Would break the line format
            // %.17g keeps every digit of the double, so counts load back exactly
            fprintf(f, "%s %u %u %.17g\n", name, e->question.type, e->question.class, e->count);
        }
    }

    bool ok = !ferror(f);
    if (fclose(f) != 0) ok = false;
    if (!ok || rename(tmp_path, path) != 0) {
        remove(tmp_path);
        return false;
    }
    return true;
}

// Replaces every count in the database with the ones in c. Any open transaction must be committed first
// Done in one transaction, so if anything fails the old counts are kept. Returns whether it succeeded
static bool popular_counts_save_db(const popular_counts *c) {
    if (db_begin() != SQLITE_OK) return false;
    if (sqlite3_exec(db, "DELETE FROM popular;", NULL, NULL, NULL) != SQLITE_OK) {
        log_db_error();
        db_rollback();
        return false;
    }
    const time_t saved_at = time(NULL);
    for (size_t i = 0; i < c->bucket_count; i++) {
        for (const popular_question_entry *e = c->buckets[i]; e; e = e->next) {
            if (e->count <= DECAY_THRESHOLD) continue;
            sqlite3_bind_text(insert_stmt, 1, e->question.name, -1, SQLITE_STATIC);
            sqlite3_bind_int(insert_stmt, 2, e->question.type);
            sqlite3_bind_int(insert_stmt, 3, e->question.class);
            sqlite3_bind_double(insert_stmt, 4, e->count);
            sqlite3_bind_int64(insert_stmt, 5, saved_at);

            if (sqlite3_step(insert_stmt) != SQLITE_DONE) {
                sqlite3_reset(insert_stmt);
                log_db_error();
                db_rollback();
                return false;
            }
            sqlite3_reset(insert_stmt);
        }
    }
    if (db_commit() != SQLITE_OK) {
        db_rollback();
        return false;
    }
    return true;
}

// Saves every count to the text file at path, then to the database. Returns whether both succeeded
bool popular_counts_save(const popular_counts *c, const char *path) {
    if (!popular_counts_save_txt(c, path)) return false;
    if (!popular_counts_save_db(c)) return false;
    return true;
}

// Adds the counts saved in path, decayed by however long ago they were saved
// Returns how many entries were loaded, 0 if the file doesn't exist, or -1 if it can't be read
int popular_counts_load(popular_counts *c, const char *path, const double half_life) {
    FILE *f = fopen(path, "r");
    if (!f) return errno == ENOENT ? 0 : -1;

    char line[512];
    long long saved_at;
    if (!fgets(line, sizeof line, f) || sscanf(line, "%lld", &saved_at) != 1) {
        fclose(f);
        return -1;
    }

    const double elapsed = difftime(time(NULL), (time_t)saved_at);
    const double decay = elapsed > 0 ? pow(0.5, elapsed / half_life) : 1;

    int loaded = 0;
    while (fgets(line, sizeof line, f)) {
        char name[256];
        unsigned type, class;
        double count;
        if (sscanf(line, "%255s %u %u %lf", name, &type, &class, &count) != 4) continue; // Skip malformed lines
        if (type > UINT16_MAX || class > UINT16_MAX) continue;

        count *= decay;
        if (count <= DECAY_THRESHOLD) continue;

        dns_question q = {.type = (uint16_t)type, .class = (uint16_t)class};
        if (strcmp(name, ".") != 0) strncpy(q.name, name, sizeof q.name - 1);

        popular_question_entry *e = popular_counts_find_or_add(c, &q);
        if (!e) break; // Out of memory
        e->count += count;
        loaded++;
    }

    fclose(f);
    return loaded;
}

// Adds the counts saved in the database, each decayed by however long ago it was saved
// Returns how many were loaded, or -1 if the database can't be read. If memory runs out, keeps those loaded so far
// Not used yet. It can replace popular_counts_load once the counts in popular_counts.txt have been moved over
int popular_counts_load_db(popular_counts *c, const double half_life) {
    int loaded = 0;
    int step_status = SQLITE_OK;
    sqlite3_stmt *select_stmt;
    if (sqlite3_prepare_v2(db, "SELECT domain, type, class, count, saved_at FROM popular;", -1, &select_stmt, NULL) != SQLITE_OK) {
        log_db_error();
        return -1;
    }

    for (;;) {
        step_status = sqlite3_step(select_stmt);
        if (step_status != SQLITE_ROW) break;

        const char *domain = (char *)sqlite3_column_text(select_stmt, 0);
        uint16_t type = sqlite3_column_int(select_stmt, 1);
        uint16_t class = sqlite3_column_int(select_stmt, 2);
        double count = sqlite3_column_double(select_stmt, 3);
        time_t saved_at = sqlite3_column_int64(select_stmt, 4);

        const double elapsed = difftime(time(NULL), saved_at);
        const double decay = elapsed > 0 ? pow(0.5, elapsed / half_life) : 1;

        count *= decay;
        if (count <= DECAY_THRESHOLD) continue;

        dns_question q = {.type = type, .class = class};
        strncpy(q.name, domain, sizeof q.name - 1);

        popular_question_entry *e = popular_counts_find_or_add(c, &q);
        if (!e) break; // Out of memory
        e->count += count;
        loaded++;
    }

    sqlite3_finalize(select_stmt);
    if (step_status != SQLITE_DONE && step_status != SQLITE_ROW) {
        log_db_error();
        return -1;
    }
    return loaded;
}

// Returns q's count, or 0 if it isn't in the table
double popular_counts_lookup(popular_counts *c, const dns_question *q) {
    const uint64_t hash = key_hash(q);
    popular_question_entry **pp = &c->buckets[hash % c->bucket_count];

    // First check whether question is in bucket
    while (*pp) {
        popular_question_entry *e = *pp;
        if (e->hash == hash && question_equal(&e->question, q)) {
            return e->count;
        }
        pp = &e->next;
    }
    return 0;
}

// Decays every count, dropping ones that fall below DECAY_THRESHOLD
// Refills h with the most popular questions whose cached answers live long enough to be worth prefetching
void popular_refresh(cache *c, popular_counts *qc, popular_heap *h, const double decay_factor) {
    h->entry_count = 0;
    for (size_t i = 0; i < qc->bucket_count; i++) {
        popular_question_entry **pp = &qc->buckets[i];
        while (*pp) {
            popular_question_entry *e = *pp;
            e->count *= decay_factor;
            if (e->count <= DECAY_THRESHOLD) {
                *pp = e->next;
                free(e);
                qc->entry_count--;
            } else {
                if (cache_lookup_ttl(c, &e->question) >= PREFETCH_MIN_TTL) popular_heap_offer(h, e);
                pp = &e->next;
            }
        }
    }
}

// === MIN HEAP ===

// Adds q at the end of the heap and swaps it upwards until its parent is smaller
static void sift_up(popular_heap *h, popular_question_entry *q) {
    size_t i = h->entry_count;
    h->questions[i] = q;
    while (i > 0 && h->questions[(i - 1) / 2]->count > h->questions[i]->count) {
        popular_question_entry *swap = h->questions[(i - 1) / 2];
        h->questions[(i - 1) / 2] = h->questions[i];
        h->questions[i] = swap;
        i = (i - 1) / 2;
    }
    h->entry_count++;
}

// Replaces the smallest entry with q and swaps it downwards until its children are bigger
static void sift_down(popular_heap *h, popular_question_entry *q) {
    size_t i = 0;
    h->questions[i] = q;
    while (true) {
        size_t left = 2 * i + 1;
        size_t right = 2 * i + 2;
        size_t smallest = i;

        if (left < h->entry_count && h->questions[left]->count < h->questions[smallest]->count) smallest = left;
        if (right < h->entry_count && h->questions[right]->count < h->questions[smallest]->count) smallest = right;
        if (smallest == i) break;

        popular_question_entry *swap = h->questions[smallest];
        h->questions[smallest] = h->questions[i];
        h->questions[i] = swap;
        i = smallest;
    }
}

// Returns an empty heap that holds up to count entries, or one with capacity 0 if it couldn't be allocated
popular_heap popular_heap_create(size_t count) {
    popular_heap h = {0};
    h.questions = calloc(count + 1, sizeof(*h.questions));
    if (h.questions) h.capacity = count;
    else h.capacity = 0;
    return h;
}

// Adds q if the heap has room, or if it's bigger than the smallest entry, which it then replaces
// Returns true if q was added
bool popular_heap_offer(popular_heap *h, popular_question_entry *q) {
    if (h->capacity == 0) return false;
    if (h->entry_count >= h->capacity && h->questions[0]->count >= q->count) return false;

    if (h->entry_count < h->capacity) {
        sift_up(h, q);
    } else {
        sift_down(h, q);
    }
    return true;
}
