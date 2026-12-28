#include "cache.h"
#include "helpers.h"
#include "packet.h"
#include "db.h"

#include <ctype.h>
#include <string.h>
#include <sqlite3.h>

#define MAX_LOAD_FACTOR 0.75
#define MAX_ENTRY_COUNT 10000
#define MAX_CNAME_REFERRALS 12
#define TTL_MAX 86400

static sqlite3 *db;
static sqlite3_stmt *insert_stmt;

static void cache_free_records(cache_record *records, uint16_t count);
static const cache_entry *cache_entry_lookup(cache *c, const dns_question *q);
static void cache_entry_insert(cache *c, const dns_question *q, cache_record *r, size_t record_count, cache_trust_level trust, cache_record_kind kind, bool prefetched, const char *soa_name);
static int record_to_cache(cache_record *dest, const dns_record *src);

// === DB ===

// Stops using the database, without closing it. Does nothing if it was never opened
void cache_close(void) {
    sqlite3_finalize(insert_stmt);
    insert_stmt = NULL;
    db = NULL;
}

// Creates the cache table if it doesn't exist yet, then gets ready to save entries to conn
// Returns SQLITE_OK on success, otherwise the SQLite error code. Never closes conn, as the caller owns it
int cache_init(sqlite3 *conn) {
    db = conn;
    int exec_status = SQLITE_OK;

    exec_status = db_begin();
    if (exec_status != SQLITE_OK) {
        cache_close();
        return exec_status;
    }
    const char* sql =
        "CREATE TABLE IF NOT EXISTS cache (" // One row per record
            "id           INTEGER PRIMARY KEY,"
            "domain       TEXT    NOT NULL,"
            "type         INTEGER NOT NULL,"
            "class        INTEGER NOT NULL,"
            "ttl          INTEGER NOT NULL,"  // The entry's original TTL, not what's left of it
            "expires_at   INTEGER NOT NULL,"  // Unix time in seconds
            "soa_name     TEXT,"              // NULL for positive entries
            "trust        INTEGER NOT NULL,"
            "kind         INTEGER NOT NULL,"
            "prefetched   INTEGER NOT NULL,"
            "record_type  INTEGER NOT NULL,"  // Differs from type in negative entries, which hold an SOA
            "rdata        BLOB    NOT NULL);";

    exec_status = sqlite3_exec(db, sql, NULL, NULL, NULL);
    if (exec_status != SQLITE_OK) {
        log_db_error();
        db_rollback();
        cache_close();
        return exec_status;
    }

    exec_status = db_commit();
    if (exec_status != SQLITE_OK) {
        db_rollback();
        cache_close();
        return exec_status;
    }

    const char* insert_statement_sql =
        "INSERT INTO cache (domain, type, class, ttl, expires_at, soa_name, trust, kind, prefetched, record_type, rdata)"
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);";
    int prep_status = sqlite3_prepare_v2(db, insert_statement_sql, -1, &insert_stmt, NULL);
    if (prep_status != SQLITE_OK) {
        log_db_error();
        cache_close();
    }
    return prep_status;
}

// Replaces the entries saved in the database with those in c, skipping any that have expired
// Fails if a transaction is already open. Returns whether they were saved, leaving the old ones in place if not
bool cache_save(const cache *c) {
    if (db_begin() != SQLITE_OK) return false;
    if (sqlite3_exec(db, "DELETE FROM cache;", NULL, NULL, NULL) != SQLITE_OK) {
        log_db_error();
        db_rollback();
        return false;
    }
    const time_t saved_at = time(NULL);
    for (size_t i = 0; i < c->bucket_count; i++) {
        for (const cache_entry *e = c->buckets[i]; e; e = e->next) {
            if (e->expires_at < now_seconds()) continue;
            // Saved as Unix time, as the monotonic clock can reset on reboot
            const time_t expires_at = saved_at + (e->expires_at - now_seconds());

            for (size_t j = 0; j < e->record_count; j++) {
                const cache_record *r = &e->records[j];
                sqlite3_bind_text(insert_stmt, 1, e->name, -1, SQLITE_STATIC);
                sqlite3_bind_int(insert_stmt, 2, e->type);
                sqlite3_bind_int(insert_stmt, 3, e->class);
                sqlite3_bind_int64(insert_stmt, 4, e->ttl);
                sqlite3_bind_int64(insert_stmt, 5, expires_at);
                sqlite3_bind_text(insert_stmt, 6, e->soa_name, -1, SQLITE_STATIC);
                sqlite3_bind_int(insert_stmt, 7, e->trust);
                sqlite3_bind_int(insert_stmt, 8, e->kind);
                sqlite3_bind_int(insert_stmt, 9, e->prefetched);
                sqlite3_bind_int(insert_stmt, 10, r->type);
                sqlite3_bind_blob(insert_stmt, 11, r->rdata ? (const void *)r->rdata : "", r->rdlength, SQLITE_STATIC);

                if (sqlite3_step(insert_stmt) != SQLITE_DONE) {
                    sqlite3_reset(insert_stmt);
                    log_db_error();
                    db_rollback();
                    return false;
                }
                sqlite3_reset(insert_stmt);
            }
        }
    }
    if (db_commit() != SQLITE_OK) {
        db_rollback();
        return false;
    }
    return true;
}

// Adds the entries saved in the database to c, skipping any that have expired since
// Returns how many were loaded, or -1 if the database can't be read. If memory runs out, keeps those loaded so far
int cache_load(cache *c) {
    int loaded = 0;
    int step_status = SQLITE_OK;
    sqlite3_stmt *select_stmt;
    // Sorted so that each entry's records come out together, with the number of them on every row
    const char *sql =
        "SELECT domain, type, class, ttl, expires_at, soa_name, trust, kind, prefetched, record_type, rdata,"
        "       COUNT(*) OVER (PARTITION BY domain, type, class) "
        "FROM cache WHERE expires_at > ? ORDER BY domain, type, class;";
    if (sqlite3_prepare_v2(db, sql, -1, &select_stmt, NULL) != SQLITE_OK) {
        log_db_error();
        return -1;
    }
    const time_t now = time(NULL);
    sqlite3_bind_int64(select_stmt, 1, now);

    for (;;) {
        step_status = sqlite3_step(select_stmt);
        if (step_status != SQLITE_ROW) break;

        dns_question q = {.type = sqlite3_column_int(select_stmt, 1), .class = sqlite3_column_int(select_stmt, 2)};
        strncpy(q.name, (const char *)sqlite3_column_text(select_stmt, 0), sizeof q.name - 1);

        char soa_name[256] = {0};
        const char *soa_text = (const char *)sqlite3_column_text(select_stmt, 5);
        const bool has_soa = soa_text != NULL;
        if (has_soa) strncpy(soa_name, soa_text, sizeof soa_name - 1);

        const uint32_t ttl = sqlite3_column_int64(select_stmt, 3);
        const time_t time_left = sqlite3_column_int64(select_stmt, 4) - now;
        const uint32_t ttl_left = time_left < ttl ? time_left : ttl; // In case the clock has gone backwards
        const cache_trust_level trust = sqlite3_column_int(select_stmt, 6);
        const cache_record_kind kind = sqlite3_column_int(select_stmt, 7);
        const bool prefetched = sqlite3_column_int(select_stmt, 8);

        const size_t record_count = sqlite3_column_int64(select_stmt, 11);
        cache_record *records = calloc(record_count, sizeof *records);
        if (!records) break; // Out of memory

        // The first record is on the current row, and the rest are on the rows after it
        size_t n = 0;
        while (n < record_count) {
            if (n > 0) {
                step_status = sqlite3_step(select_stmt);
                if (step_status != SQLITE_ROW) break;
            }
            const dns_record record = {
                .type = sqlite3_column_int(select_stmt, 9),
                .class = q.class,
                .ttl = ttl_left,
                .rdata = (uint8_t *)sqlite3_column_blob(select_stmt, 10),
                .rdlength = sqlite3_column_bytes(select_stmt, 10),
            };
            if (record_to_cache(&records[n], &record) < 0) break; // Out of memory
            n++;
        }
        if (n < record_count) {
            cache_free_records(records, n);
            break;
        }

        cache_entry_insert(c, &q, records, record_count, trust, kind, prefetched, has_soa ? soa_name : NULL);

        // Inserting used the time left as the entry's TTL, so put the original back (if it was actually inserted)
        cache_entry *e = (cache_entry *)cache_entry_lookup(c, &q);
        if (e && e->records == records) {
            e->ttl = ttl;
            loaded++;
        }
    }

    const bool failed = step_status != SQLITE_DONE && step_status != SQLITE_ROW;
    if (failed) log_db_error();
    sqlite3_finalize(select_stmt);
    return failed ? -1 : loaded;
}

// HASHING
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

// TTL HANDLING
// Returns the lower of the two values
static uint32_t min_u32(const uint32_t a, const uint32_t b) {
    return a < b ? a : b;
}

// Reads the MINIMUM field (the last 4 bytes) from an SOA record's rdata into out
// Returns false if the rdata is too short to be a valid SOA
static bool soa_minimum(const cache_record *rec, uint32_t *out) {
    if (rec->rdlength < 22) return false; // Two names (1 byte each) + 5 * 32-bit fields
    const uint8_t *m = rec->rdata + rec->rdlength - 4;
    *out = (uint32_t)m[0] << 24 | (uint32_t)m[1] << 16 | (uint32_t)m[2] << 8 | m[3];
    return true;
}

// Caps each SOA record's TTL in the authority section at its MINIMUM field, as RFC 2308 requires for negative caching
static void clamp_soa_ttls(cache_record *r, const size_t record_count) {
    for (size_t i = 0; i < record_count; i++) {
        cache_record *rec = &r[i];
        uint32_t minimum;
        if (rec->type == DNS_TYPE_SOA && soa_minimum(rec, &minimum)) {
            rec->ttl = min_u32(rec->ttl, minimum);
        }
    }
}

// Frees each record's rdata, then the array itself. Does nothing if records is NULL
static void cache_free_records(cache_record *records, uint16_t count) {
    if (!records) return;
    for (uint16_t i = 0; i < count; i++) {
        free(records[i].rdata);
    }
    free(records);
}

// Returns the smallest TTL in the packet (the record that will expire first), ignoring OPT records
// Capped at TTL_MAX, or 0 if there are no records to check
static uint32_t records_min_ttl(const cache_record *r, const size_t record_count) {
    uint32_t min_ttl = -1;
    for (size_t i = 0; i < record_count; i++) {
        if (r[i].type != DNS_TYPE_OPT) {
            min_ttl = min_u32(min_ttl, r[i].ttl);
        }
    }

    if (min_ttl == UINT32_MAX) {
        min_ttl = 0;
    } else if (min_ttl > TTL_MAX) {
        min_ttl = TTL_MAX;
    }
    return min_ttl;
}

// Reduces the TTL of all the entry's records by the time since this was last done
static void update_ttl(cache_entry *e) {
    const time_t now = now_seconds();
    const uint32_t age = (uint32_t)(now - e->updated_at);

    for (uint16_t i = 0; i < e->record_count; i++) {
        if (e->records[i].type == DNS_TYPE_OPT) continue;
        uint32_t *ttl = &e->records[i].ttl;
        *ttl = *ttl > age ? *ttl - age : 0;
    }

    e->updated_at = now;
}

// Iterate over all entries and remove any that have expired
// Returns how many records were removed
static int sweep_expired(cache *c) {
    int removed_count = 0;
    const time_t now = now_seconds();
    for (size_t i = 0; i < c->bucket_count; i++) {
        cache_entry **pp = &c->buckets[i];
        while (*pp) {
            cache_entry *e = *pp;
            if (e->expires_at < now) {
                *pp = e->next;
                cache_free_records(e->records, e->record_count);
                free(e->name);
                free(e->soa_name);
                free(e);
                c->entry_count--;
                removed_count++;
                continue;
            }
            pp = &e->next;
        }
    }
    return removed_count;
}

// Remove the `count` of entries that next about to expire
static void remove_next_expired(cache *c, const int count) {
    cache_entry *soon_to_expire[count];
    int arr_count = 0;
    for (size_t i = 0; i < c->bucket_count; i++) {
        cache_entry *e = c->buckets[i];
        while (e) {
            cache_entry *next = e->next;
            if (arr_count < count || e->expires_at < (soon_to_expire[arr_count - 1]->expires_at)) {
                int j = (arr_count < count) ? arr_count++ : count - 1;
                while (j > 0 && soon_to_expire[j - 1]->expires_at > e->expires_at) {
                    soon_to_expire[j] = soon_to_expire[j - 1];
                    j--;
                }
                soon_to_expire[j] = e;
            }
            e = next;
        }
    }

    for (int i = 0; i < arr_count; i++) {
        cache_entry **pp = &c->buckets[soon_to_expire[i]->hash % c->bucket_count];
        while (*pp) {
            cache_entry *e = *pp;
            if (e == soon_to_expire[i]) {
                *pp = e->next;
                cache_free_records(e->records, e->record_count);
                free(e->name);
                free(e->soa_name);
                free(e);
                c->entry_count--;
                break;
            }
            pp = &e->next;
        }
    }
}

// Returns the cached packet that answers the question, or NULL if there isn't one
// Removes any expired entries it finds along the way
static const cache_entry *cache_entry_lookup(cache *c, const dns_question *q) {
    const uint64_t hash = key_hash(q);
    cache_entry **pp = &c->buckets[hash % c->bucket_count];
    while (*pp) {
        cache_entry *e = *pp;
        if (e->expires_at < now_seconds()) {
            *pp = e->next;
            cache_free_records(e->records, e->record_count);
            free(e->name);
            free(e->soa_name);
            free(e);
            c->entry_count--;
            continue;
        }
        if (e->hash == hash && strcasecmp(q->name, e->name) == 0 && (q->type == e->type) && (q->class == e->class)) {
            update_ttl(e);
            return e;
        }
        pp = &e->next;
    }
    return NULL;
}

// Takes ownership of the records in r and caches them under q, growing the cache if it's too full
// soa_name is the SOA's own name for a negative entry, or NULL for a positive one
// r is freed instead if it can't be cached
static void cache_entry_insert(cache *c, const dns_question *q, cache_record *r, const size_t record_count, const cache_trust_level trust, const cache_record_kind kind, const bool prefetched, const char *soa_name) {
    const uint64_t hash = key_hash(q);
    const uint32_t ttl = records_min_ttl(r, record_count);

    if (ttl == 0) {
        cache_free_records(r, record_count);
        return;
    } // Not cacheable

    // If MAX ENTRY COUNT hit, first try sweeping expired records, then delete soon-to-expire records
    if (c->entry_count >= MAX_ENTRY_COUNT) {
        if (sweep_expired(c) < 100) { remove_next_expired(c, 100); }
    }

    cache_entry *e = malloc(sizeof *e);
    if (!e) { // Error allocating memory
        cache_free_records(r, record_count);
        return;
    }

    const time_t now = now_seconds();
    e->hash = hash;
    e->ttl = ttl;
    e->expires_at = now + ttl;
    e->updated_at = now;
    size_t name_len = strlen(q->name) + 1;
    e->name = malloc(name_len);
    if (!e->name) {
        cache_free_records(r, record_count);
        free(e);
        return;
    }
    strncpy(e->name, q->name, name_len);
    e->soa_name = soa_name ? strdup(soa_name) : NULL;
    if (soa_name && !e->soa_name) {
        cache_free_records(r, record_count);
        free(e->name);
        free(e);
        return;
    }
    e->type = q->type;
    e->class = q->class;
    e->records = r;
    e->record_count = record_count;

    e->trust = trust;
    e->kind = kind;
    e->prefetched = prefetched;

    cache_entry *lookup = (cache_entry *)cache_entry_lookup(c, q);
    if (lookup) {
        if (lookup->trust > trust) {
            cache_free_records(r, record_count);
            free(e->name);
            free(e->soa_name);
            free(e);
            return;
        }
        if (lookup->trust == trust && lookup->trust == TRUST_AUTHORITY && q->type == DNS_TYPE_NS) {
            cache_free_records(r, record_count);
            free(e->name);
            free(e->soa_name);
            free(e);
            return;
        }

        // Swap the new contents into the existing entry, keeping its place in the chain
        cache_free_records(lookup->records, lookup->record_count);
        free(lookup->name); // Replaced by e's copy of the name
        free(lookup->soa_name);
        e->next = lookup->next;
        *lookup = *e;
        free(e);
        return;
    }

    cache_entry **head = &c->buckets[hash % c->bucket_count];
    e->next = *head;
    *head = e;
    c->entry_count++;

    // Check whether an expired entry sweep is enough to lower the load factor first
    double load_factor = (double)c->entry_count / (double)c->bucket_count;
    if (load_factor >= MAX_LOAD_FACTOR) { sweep_expired(c); }

    load_factor = (double)c->entry_count / (double)c->bucket_count;
    if (load_factor >= MAX_LOAD_FACTOR) {
        const size_t new_size = c->bucket_count * 2;
        resize_cache(c, new_size);
    }
}

// Copies src into dest without its name (the entry holds it), giving dest its own copy of the rdata
// Returns 0 on success, or -1 if the rdata couldn't be allocated
static int record_to_cache(cache_record *dest, const dns_record *src) {
    dest->type = src->type;
    dest->class = src->class;
    dest->ttl = src->ttl;
    dest->rdlength = src->rdlength;

    if (src->rdlength == 0) {
        dest->rdata = NULL;
        return 0;
    }
    uint8_t *new_rdata = malloc(src->rdlength);
    if (!new_rdata) { return -1; }
    dest->rdata = new_rdata;
    memcpy(new_rdata, src->rdata, src->rdlength);
    return 0;
}

// Copies a cached record into dest, naming it entry_name and giving dest its own copy of the rdata
// Returns 0 on success, or -1 if the rdata couldn't be allocated
static int record_from_cache(dns_record *dest, const cache_record *src, const char* entry_name) {
    dest->type = src->type;
    dest->class = src->class;
    dest->ttl = src->ttl;
    dest->rdlength = src->rdlength;

    strcpy(dest->name, entry_name);

    if (src->rdlength == 0) {
        dest->rdata = NULL;
        return 0;
    }
    uint8_t *new_rdata = malloc(src->rdlength);
    if (!new_rdata) { return -1; }
    dest->rdata = new_rdata;
    memcpy(new_rdata, src->rdata, src->rdlength);
    return 0;
}

// Returns true if the record has the question's name (ignoring case), type and class
static bool record_matches_key(const dns_record *r, const dns_question *q) {
    return strcasecmp(r->name, q->name) == 0 && q->type == r->type && q->class == r->class;
}

// Groups a section's records into RRsets by name, type and class, and caches each one with the smallest TTL in it
// Records outside zone are skipped, as are additional records that aren't glue
static void insert_section(cache *c, const dns_packet *p, const dns_record *r, const size_t count, const cache_trust_level trust, const char *zone, const bool prefetched) {
    if (count == 0) return;
    bool used[count];
    memset(used, 0, sizeof used);
    for (;;) {
        // Find first unused record
        dns_question rrset_q = {0};
        size_t i;
        for (i = 0; i < count; i++) {
            if (used[i]) continue;
            if (trust == TRUST_ADDITIONAL && !is_glue(p, &r[i])) continue;
            if (!name_in_zone(r[i].name, zone)) continue;
            strncpy(rrset_q.name, r[i].name, sizeof r[i].name);
            rrset_q.type = r[i].type;
            rrset_q.class = r[i].class;
            break;
        }
        if (i == count) return;

        // Count records with same key
        uint32_t min_ttl = -1; // Unsigned -1 becomes biggest possible value
        size_t record_count = 0;
        for (size_t j = i; j < count; j++) {
            if (used[j]) continue;
            if (record_matches_key(&r[j], &rrset_q)) {
                min_ttl = min_u32(min_ttl, r[j].ttl);
                record_count++;
            }
        }

        cache_record *rrset = calloc(record_count, sizeof *rrset);
        if (!rrset) return;

        int n = 0;
        for (size_t j = i; j < count; j++) {
            if (used[j]) continue;
            if (record_matches_key(&r[j], &rrset_q)) {
                if (record_to_cache(rrset + n, &r[j]) < 0) {
                    cache_free_records(rrset, n);
                    return;
                }
                (rrset + n)->ttl = min_ttl;
                n++;
                used[j] = true;
            }
        }
        cache_entry_insert(c, &rrset_q, rrset, record_count, trust, KIND_POSITIVE, prefetched, NULL);
    }
}

// Follows the CNAME chain in the answers starting from name, writing the name at the end of it into out
static void follow_cname_chain(const char *name, const dns_record *a, const size_t an_count, char *out, const size_t out_size) {
    strncpy(out, name, out_size - 1);
    out[out_size - 1] = '\0';

    for (size_t steps = 0; steps < an_count; steps++) {
        bool new_name_found = false;
        for (size_t i = 0; i < an_count; i++) {
            if (a[i].type == DNS_TYPE_CNAME && strcasecmp(a[i].name, out) == 0) {
                new_name_found = record_rdata_name(&a[i], out, out_size);
                break;
            }
        }
        if (!new_name_found) return;
    }
}

// MAIN
// Returns an empty cache with `bucket_count` buckets, or with 0 buckets if allocation fails
cache cache_create(const size_t bucket_count) {
    cache new_cache = {0};
    new_cache.buckets = calloc(bucket_count, sizeof *new_cache.buckets);
    new_cache.bucket_count = bucket_count;

    if (!new_cache.buckets) { new_cache.bucket_count = 0; }
    return new_cache;
}

// Resizes the cache and moves all existing entries to their new buckets
// Leaves the cache unchanged if allocation fails
void resize_cache(cache *c, const size_t new_count) {
    cache_entry **new_buckets = calloc(new_count, sizeof *new_buckets);
    if (!new_buckets) return;

    for (size_t i = 0; i < c->bucket_count; i++) {
        cache_entry *e = c->buckets[i];
        while (e) {
            cache_entry *next = e->next;
            cache_entry **head = &new_buckets[e->hash % new_count];
            e->next = *head;
            *head = e;
            e = next;
        }
    }
    free(c->buckets);
    c->buckets = new_buckets;
    c->bucket_count = new_count;
}

// Frees every entry in the cache and its bucket array, leaving it empty
void cache_free(cache *c) {
    for (size_t i = 0; i < c->bucket_count; i++) {
        cache_entry *e = c->buckets[i];
        while (e) {
            cache_entry *next = e->next;
            cache_free_records(e->records, e->record_count);
            free(e->name);
            free(e->soa_name);
            free(e);
            e = next;
        }
    }
    free(c->buckets);
    c->buckets = NULL;
    c->bucket_count = 0;
    c->entry_count = 0;
}

// Caches every RRset in a response from a server for zone, following the CNAME chain to find the real answer
// A negative reply (NXDOMAIN or no data) is cached using its SOA, so it can be answered without asking again
void cache_insert(cache *c, const dns_packet *p, const char *zone, const bool prefetched) {
    char cache_under[256];
    follow_cname_chain(p->question.name, p->answers, p->an_count, cache_under, sizeof cache_under);

    size_t actual_an_count = 0;
    for (int i = 0; i < p->an_count; i++) {
        if (p->answers[i].type == p->question.type && strcasecmp(cache_under, p->answers[i].name) == 0) {
            actual_an_count++;
        }
    }

    const dns_record *soa = NULL;
    for (int i = 0; i < p->ns_count; i++) {
        // Out-of-zone SOAs are skipped, so a server can't make other zones' names look negative
        if (p->authority[i].type == DNS_TYPE_SOA && name_in_zone(p->authority[i].name, zone)) {
            soa = &p->authority[i];
            break;
        }
    }

    const bool nxdomain = p->rcode == DNS_RCODE_NXDOMAIN;
    const bool no_data = p->rcode == DNS_RCODE_NOERROR && actual_an_count == 0;

    // A negative reply needs an SOA, as its TTL is the only way to know how long to cache it for
    if ((nxdomain || no_data) && soa) {
        cache_record *soa_copy = malloc(sizeof *soa_copy);
        if (soa_copy && record_to_cache(soa_copy, soa) == 0) {
            clamp_soa_ttls(soa_copy, 1);

            dns_question key = {.type = nxdomain ? 0 : p->question.type, .class = p->question.class};
            strncpy(key.name, cache_under, sizeof key.name - 1);
            cache_entry_insert(c, &key, soa_copy, 1, p->aa ? TRUST_ANSWER_AUTHORITATIVE : TRUST_ANSWER_NON_AUTHORITATIVE, nxdomain ? KIND_NXDOMAIN : KIND_NO_DATA, prefetched, soa->name);
        } else free(soa_copy);
    }

    insert_section(c, p, p->answers, p->an_count, p->aa ? TRUST_ANSWER_AUTHORITATIVE : TRUST_ANSWER_NON_AUTHORITATIVE, zone, prefetched);
    insert_section(c, p, p->authority, p->ns_count, TRUST_AUTHORITY, zone, prefetched);
    insert_section(c, p, p->additional, p->ar_count, TRUST_ADDITIONAL, zone, prefetched);
}

// Follows the cached CNAME chain starting at q's name, writing the name at the end of it into end
// count gets how many CNAMEs were followed, expiry the earliest expiry along the chain, and ttl the smallest TTL along it
// expiry and ttl are 0 if there were no CNAMEs, and either can be NULL if it isn't needed
// Returns false if the chain is too long or loops
static bool walk_cname_chain(cache *c, const dns_question *q, char *end, const size_t end_size, size_t *count, time_t *expiry, time_t *ttl, double *min_ttl_fraction) {
    dns_question key = {.type = DNS_TYPE_CNAME, .class = q->class};
    strncpy(key.name, q->name, sizeof key.name - 1);
    *count = 0;
    if (expiry) *expiry = 0;
    if (ttl) *ttl = 0;
    if (min_ttl_fraction) *min_ttl_fraction = 1.0;

    const cache_entry *cname = cache_entry_lookup(c, &key);
    while (cname && cname->kind == KIND_POSITIVE) {
        if (*count == MAX_CNAME_REFERRALS) return false;
        if (expiry && (!*expiry || cname->expires_at < *expiry)) *expiry = cname->expires_at;
        if (ttl && (!*ttl || cname->ttl < *ttl)) *ttl = cname->ttl;
        double fraction = (double)(cname->expires_at - now_seconds()) / cname->ttl;
        if (min_ttl_fraction && fraction < *min_ttl_fraction) *min_ttl_fraction = fraction;

        rdata_name(cname->records->rdata, cname->records->rdlength, key.name, sizeof key.name);
        cname = cache_entry_lookup(c, &key);
        (*count)++;
    }

    strncpy(end, key.name, end_size - 1);
    end[end_size - 1] = '\0';
    return true;
}

// Returns the entry answering key, falling back to the NXDOMAIN entry for its name
static const cache_entry *answer_entry_lookup(cache *c, dns_question key) {
    const cache_entry *e = cache_entry_lookup(c, &key);
    if (e) return e;
    key.type = 0; // NXDOMAIN entries are stored under type 0, as they apply to every type
    return cache_entry_lookup(c, &key);
}

// Fills out with the cached answer to q, or its cached negative reply. Returns false if it isn't cached
// If follow_cname_chain, the cached CNAMEs leading to the answer come first. prefetched can be NULL
bool cache_lookup(cache *c, const dns_question *q, dns_packet *out, bool *prefetched, bool follow_cname_chain) {
    dns_question key = {.type = q->type, .class = q->class};
    strncpy(key.name, q->name, sizeof key.name - 1);
    size_t cname_count = 0;
    out->answers = NULL;

    if (follow_cname_chain && q->type != DNS_TYPE_CNAME) { // Follow CNAME chain
        // First pass only finds the end of the chain and counts it, so answers can be allocated at the right size
        time_t chain_expiry;
        if (!walk_cname_chain(c, q, key.name, sizeof key.name, &cname_count, &chain_expiry, NULL, NULL)) return false;

        if (cname_count > 0) { // calloc(0) may return NULL without failing
            out->answers = calloc(cname_count, sizeof *out->answers);
            if (!out->answers) return false;
        }

        // Second pass copies the CNAMEs into answers
        dns_question cname_q = {.type = DNS_TYPE_CNAME, .class = q->class};
        strncpy(cname_q.name, q->name, sizeof cname_q.name - 1);
        for (size_t n = 0; n < cname_count; n++) {
            const cache_entry *cname = cache_entry_lookup(c, &cname_q);
            if (!cname || record_from_cache(out->answers + n, cname->records, cname->name) < 0) { // cname is NULL if it expired since the first pass
                free_records(out->answers, n);
                out->answers = NULL;
                return false;
            }
            rdata_name(cname->records->rdata, cname->records->rdlength, cname_q.name, sizeof cname_q.name);
        }
    }

    const cache_entry *result = answer_entry_lookup(c, key);
    if (!result) {
        free_records(out->answers, cname_count);
        out->answers = NULL;
        return false;
    }

    if (result->kind == KIND_POSITIVE) { // Cache hit
        // Temporary pointer, so the CNAMEs can still be freed if realloc fails
        dns_record *answers = realloc(out->answers, sizeof *answers * (cname_count + result->record_count));
        if (!answers) {
            free_records(out->answers, cname_count);
            out->answers = NULL;
            return false;
        }
        out->answers = answers;

        for (size_t i = 0; i < result->record_count; i++) {
            if (record_from_cache(out->answers + cname_count + i, result->records + i, result->name) < 0) {
                free_records(out->answers, cname_count + i);
                out->answers = NULL;
                return false;
            }
        }
        out->an_count = result->record_count + cname_count;
        if (prefetched) *prefetched = result->prefetched;
        return true;
    }

    if (result->kind == KIND_NO_DATA || result->kind == KIND_NXDOMAIN) {
        out->rcode = result->kind == KIND_NO_DATA ? DNS_RCODE_NOERROR : DNS_RCODE_NXDOMAIN;

        out->authority = calloc(result->record_count, sizeof *out->authority);
        if (!out->authority) {
            free_records(out->answers, cname_count);
            out->answers = NULL;
            return false;
        }
        for (size_t i = 0; i < result->record_count; i++) {
            if (record_from_cache(out->authority + i, result->records + i, result->soa_name) < 0) {
                free_records(out->authority, i);
                free_records(out->answers, cname_count);
                out->authority = out->answers = NULL;
                return false;
            }
        }
        out->an_count = cname_count;
        out->ns_count = result->record_count;
        if (prefetched) *prefetched = result->prefetched;
        return true;
    }

    free_records(out->answers, cname_count);
    out->answers = NULL;
    return false;
}

// Returns when the cached answer to q stops being usable, or 0 if it isn't cached
// Follows the CNAME chain like cache_lookup, so the answer expires when any link in the chain does
time_t cache_lookup_expiry(cache *c, const dns_question *q) {
    dns_question key = {.type = q->type, .class = q->class};
    strncpy(key.name, q->name, sizeof key.name - 1);
    size_t cname_count = 0;
    time_t expiry = 0;

    if (q->type != DNS_TYPE_CNAME && !walk_cname_chain(c, q, key.name, sizeof key.name, &cname_count, &expiry, NULL, NULL)) return 0;

    const cache_entry *result = answer_entry_lookup(c, key);
    if (!result) return 0;

    if (!expiry || result->expires_at < expiry) expiry = result->expires_at;
    return expiry;
}

// Returns the TTL the cached answer to q was stored with, or 0 if it isn't cached
// Follows the CNAME chain like cache_lookup, giving the smallest TTL of any link in the chain
time_t cache_lookup_ttl(cache *c, const dns_question *q) {
    dns_question key = {.type = q->type, .class = q->class};
    strncpy(key.name, q->name, sizeof key.name - 1);
    size_t cname_count = 0;
    time_t ttl = 0;

    if (q->type != DNS_TYPE_CNAME && !walk_cname_chain(c, q, key.name, sizeof key.name, &cname_count, NULL, &ttl, NULL)) return 0;

    const cache_entry *result = answer_entry_lookup(c, key);
    if (!result) return 0;

    if (!ttl || result->ttl < ttl) ttl = result->ttl;
    return ttl;
}

// Returns the fraction (0 to 1) of its TTL the cached answer to q has left, or 0 if it isn't cached
// Follows the CNAME chain like cache_lookup, giving the smallest fraction of any link in the chain
double cache_lookup_ttl_fraction_remaining(cache *c, const dns_question *q) {
    dns_question key = {.type = q->type, .class = q->class};
    strncpy(key.name, q->name, sizeof key.name - 1);
    size_t cname_count = 0;
    double fraction = 1.0;

    if (q->type != DNS_TYPE_CNAME && !walk_cname_chain(c, q, key.name, sizeof key.name, &cname_count, NULL, NULL, &fraction)) return 0;

    const cache_entry *result = answer_entry_lookup(c, key);
    if (!result) return 0;
    double result_fraction = (double)(result->expires_at - now_seconds()) / result->ttl;

    if (result_fraction < fraction) fraction = result_fraction;
    return fraction;
}
