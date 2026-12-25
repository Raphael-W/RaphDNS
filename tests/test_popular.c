#include "popular.h"
#include "cache.h"
#include "db.h"
#include "harness.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define HALF_LIFE 86400.0

// FIXTURES
static dns_question make_question(const char *name, const uint16_t type) {
    dns_question q = {.type = type, .class = DNS_CLASS_IN};
    strncpy(q.name, name, sizeof q.name - 1);
    return q;
}

// Adds n to the count for name A
static void increment_n(popular_counts *c, const char *name, const int n) {
    const dns_question q = make_question(name, DNS_TYPE_A);
    for (int i = 0; i < n; i++) popular_counts_increment(c, &q);
}

static double count_of(popular_counts *c, const char *name) {
    const dns_question q = make_question(name, DNS_TYPE_A);
    return popular_counts_lookup(c, &q);
}

// Caches an A answer for name with the given TTL, so popular_refresh will consider it
static void cache_a(cache *c, const char *name, const uint32_t ttl) {
    static const uint8_t ip[] = {192, 0, 2, 1};
    dns_record answer = {.type = DNS_TYPE_A, .class = DNS_CLASS_IN, .ttl = ttl, .rdlength = 4, .rdata = (uint8_t *)ip};
    strncpy(answer.name, name, sizeof answer.name - 1);
    const dns_packet p = {.qr = 1, .aa = 1, .qd_count = 1, .an_count = 1, .answers = &answer,
                          .question = make_question(name, DNS_TYPE_A)};
    cache_insert(c, &p, "", false);
}

static popular_question_entry make_entry(const char *name, const double count) {
    popular_question_entry e = {.question = make_question(name, DNS_TYPE_A), .count = count};
    return e;
}

// Returns true if every parent's count is no bigger than its children's
static bool is_min_heap(const popular_heap *h) {
    for (size_t i = 1; i < h->entry_count; i++) {
        if (h->questions[(i - 1) / 2]->count > h->questions[i]->count) return false;
    }
    return true;
}

static bool heap_contains(const popular_heap *h, const char *name) {
    for (size_t i = 0; i < h->entry_count; i++) {
        if (strcmp(h->questions[i]->question.name, name) == 0) return true;
    }
    return false;
}

// Returns true if every entry is in the bucket its hash maps to
static bool entries_in_correct_buckets(const popular_counts *c) {
    for (size_t i = 0; i < c->bucket_count; i++) {
        for (const popular_question_entry *e = c->buckets[i]; e; e = e->next) {
            if (e->hash % c->bucket_count != i) return false;
        }
    }
    return true;
}

// Temporary directory holding the files written by the save and load tests
static char tmp_dir[] = "/tmp/dns_test_popular_XXXXXX";

// Writes path into out, inside the temporary directory
static void tmp_path(char *out, const size_t size, const char *name) {
    snprintf(out, size, "%s/%s", tmp_dir, name);
}

static bool write_file(const char *path, const char *contents) {
    FILE *f = fopen(path, "w");
    if (!f) return false;
    fputs(contents, f);
    return fclose(f) == 0;
}

// QUERY COUNTS
static void test_create_query_counts(void) {
    popular_counts c = popular_counts_create(8);
    CHECK(c.buckets != NULL);
    CHECK(c.bucket_count == 8);
    CHECK(c.entry_count == 0);
    popular_counts_free(&c);
}

static void test_free_empties_query_counts(void) {
    popular_counts c = popular_counts_create(8);
    increment_n(&c, "example.com", 1);
    popular_counts_free(&c);
    CHECK(c.buckets == NULL);
    CHECK(c.bucket_count == 0);
    CHECK(c.entry_count == 0);
}

static void test_unknown_question_counts_zero(void) {
    popular_counts c = popular_counts_create(8);
    CHECK(count_of(&c, "example.com") == 0);
    popular_counts_free(&c);
}

static void test_increment_adds_then_counts(void) {
    popular_counts c = popular_counts_create(8);
    increment_n(&c, "example.com", 1);
    CHECK(count_of(&c, "example.com") == 1);
    CHECK(c.entry_count == 1);

    increment_n(&c, "example.com", 2);
    CHECK(count_of(&c, "example.com") == 3);
    CHECK(c.entry_count == 1); // Same question, so no new entry
    popular_counts_free(&c);
}

static void test_counts_ignore_name_case(void) {
    popular_counts c = popular_counts_create(8);
    increment_n(&c, "Example.COM", 1);
    increment_n(&c, "example.com", 1);
    CHECK(count_of(&c, "EXAMPLE.com") == 2);
    CHECK(c.entry_count == 1);
    popular_counts_free(&c);
}

// Each type and class is counted on its own, since each is prefetched on its own
static void test_counts_separate_by_type_and_class(void) {
    popular_counts c = popular_counts_create(8);
    const dns_question a = make_question("example.com", DNS_TYPE_A);
    const dns_question aaaa = make_question("example.com", DNS_TYPE_AAAA);
    dns_question other_class = a;
    other_class.class = 3; // CH

    popular_counts_increment(&c, &a);
    popular_counts_increment(&c, &a);
    popular_counts_increment(&c, &aaaa);
    CHECK(popular_counts_lookup(&c, &a) == 2);
    CHECK(popular_counts_lookup(&c, &aaaa) == 1);
    CHECK(popular_counts_lookup(&c, &other_class) == 0);
    popular_counts_free(&c);
}

static void test_grows_when_load_factor_reached(void) {
    popular_counts c = popular_counts_create(8);
    char name[32];
    for (int i = 0; i < 6; i++) { // 6 / 8 = 0.75
        REQUIRE(FORMAT(name, "host%d.example.com", i));
        increment_n(&c, name, 1);
    }
    CHECK(c.bucket_count == 16);
    CHECK(c.entry_count == 6);
    popular_counts_free(&c);
}

static void test_counts_kept_after_resize(void) {
    popular_counts c = popular_counts_create(8);
    char name[32];
    for (int i = 0; i < 50; i++) {
        REQUIRE(FORMAT(name, "host%d.example.com", i));
        increment_n(&c, name, i + 1);
    }
    CHECK(c.bucket_count > 8);
    CHECK(entries_in_correct_buckets(&c));

    bool all_kept = true;
    for (int i = 0; i < 50; i++) {
        REQUIRE(FORMAT(name, "host%d.example.com", i));
        if (count_of(&c, name) != i + 1) all_kept = false;
    }
    CHECK(all_kept);
    popular_counts_free(&c);
}

// HEAP
static void test_create_heap(void) {
    popular_heap h = popular_heap_create(4);
    CHECK(h.questions != NULL);
    CHECK(h.capacity == 4);
    CHECK(h.entry_count == 0);
    free(h.questions);
}

static void test_zero_capacity_heap_rejects(void) {
    popular_heap h = {0};
    popular_question_entry e = make_entry("example.com", 5);
    CHECK(!popular_heap_offer(&h, &e));
}

static void test_offer_fills_heap(void) {
    popular_heap h = popular_heap_create(3);
    popular_question_entry a = make_entry("a.com", 5), b = make_entry("b.com", 1), c = make_entry("c.com", 3);
    CHECK(popular_heap_offer(&h, &a));
    CHECK(popular_heap_offer(&h, &b));
    CHECK(popular_heap_offer(&h, &c));
    CHECK(h.entry_count == 3);
    CHECK(h.questions[0] == &b); // Smallest count at the root
    CHECK(is_min_heap(&h));
    free(h.questions);
}

// Once full, the heap only takes entries that beat its smallest, which they replace
static void test_full_heap_keeps_largest(void) {
    popular_heap h = popular_heap_create(3);
    popular_question_entry entries[] = {make_entry("a.com", 5), make_entry("b.com", 1), make_entry("c.com", 3),
                                make_entry("d.com", 1), make_entry("e.com", 4), make_entry("f.com", 10)};
    for (size_t i = 0; i < 3; i++) popular_heap_offer(&h, &entries[i]);

    CHECK(!popular_heap_offer(&h, &entries[3])); // Ties the smallest, so it isn't worth the swap
    CHECK(popular_heap_offer(&h, &entries[4]));  // Replaces b.com (1)
    CHECK(popular_heap_offer(&h, &entries[5]));  // Replaces c.com (3)

    CHECK(h.entry_count == 3);
    CHECK(heap_contains(&h, "a.com"));
    CHECK(heap_contains(&h, "e.com"));
    CHECK(heap_contains(&h, "f.com"));
    CHECK(!heap_contains(&h, "b.com"));
    CHECK(!heap_contains(&h, "c.com"));
    CHECK(is_min_heap(&h));
    free(h.questions);
}

// Many offers in a random order still leave the top counts, in heap order
static void test_heap_keeps_top_counts(void) {
    popular_heap h = popular_heap_create(10);
    popular_question_entry entries[100];
    for (int i = 0; i < 100; i++) {
        const int count = (i * 37) % 100; // Every count from 0 to 99, shuffled
        entries[i] = make_entry("example.com", count);
        popular_heap_offer(&h, &entries[i]);
    }
    CHECK(h.entry_count == 10);
    CHECK(is_min_heap(&h));
    bool all_top = true;
    for (size_t i = 0; i < h.entry_count; i++) {
        if (h.questions[i]->count < 90) all_top = false;
    }
    CHECK(all_top);
    free(h.questions);
}

// REFRESH
static void test_refresh_decays_counts(void) {
    cache cc = cache_create(8);
    popular_counts c = popular_counts_create(8);
    popular_heap h = popular_heap_create(10);
    increment_n(&c, "example.com", 8);

    popular_refresh(&cc, &c, &h, 0.5);
    CHECK(count_of(&c, "example.com") == 4);
    popular_refresh(&cc, &c, &h, 0.5);
    CHECK(count_of(&c, "example.com") == 2);

    free(h.questions);
    popular_counts_free(&c);
    cache_free(&cc);
}

// Counts that decay to the threshold (0.25) are dropped, so one-off names don't stay forever
static void test_refresh_drops_faded_counts(void) {
    cache cc = cache_create(8);
    cache_a(&cc, "rare.com", 300);
    cache_a(&cc, "popular.com", 300);
    popular_counts c = popular_counts_create(8);
    popular_heap h = popular_heap_create(10);
    increment_n(&c, "rare.com", 1);
    increment_n(&c, "popular.com", 4);

    popular_refresh(&cc, &c, &h, 0.25);
    CHECK(c.entry_count == 1);
    CHECK(count_of(&c, "rare.com") == 0);
    CHECK(count_of(&c, "popular.com") == 1);
    CHECK(h.entry_count == 1);
    CHECK(heap_contains(&h, "popular.com"));

    free(h.questions);
    popular_counts_free(&c);
    cache_free(&cc);
}

// The heap is rebuilt from scratch, holding the most queried names
static void test_refresh_rebuilds_heap(void) {
    cache cc = cache_create(8);
    cache_a(&cc, "a.com", 300);
    cache_a(&cc, "b.com", 300);
    cache_a(&cc, "c.com", 300);
    popular_counts c = popular_counts_create(8);
    popular_heap h = popular_heap_create(2);
    increment_n(&c, "a.com", 5);
    increment_n(&c, "b.com", 1);
    increment_n(&c, "c.com", 3);

    popular_refresh(&cc, &c, &h, 1);
    CHECK(h.entry_count == 2);
    CHECK(heap_contains(&h, "a.com"));
    CHECK(heap_contains(&h, "c.com"));

    increment_n(&c, "b.com", 10);
    popular_refresh(&cc, &c, &h, 1);
    CHECK(h.entry_count == 2); // Not added on top of the last refresh
    CHECK(heap_contains(&h, "b.com"));
    CHECK(heap_contains(&h, "a.com"));
    CHECK(is_min_heap(&h));

    free(h.questions);
    popular_counts_free(&c);
    cache_free(&cc);
}

// Names whose answer expires too soon to be worth prefetching are kept out of the heap, but keep their counts
static void test_refresh_skips_short_ttls(void) {
    cache cc = cache_create(8);
    cache_a(&cc, "short.com", 29);
    cache_a(&cc, "edge.com", 30);
    cache_a(&cc, "long.com", 300);
    popular_counts c = popular_counts_create(8);
    popular_heap h = popular_heap_create(10);
    increment_n(&c, "short.com", 5);
    increment_n(&c, "edge.com", 5);
    increment_n(&c, "long.com", 5);

    popular_refresh(&cc, &c, &h, 1);
    CHECK(h.entry_count == 2);
    CHECK(!heap_contains(&h, "short.com"));
    CHECK(heap_contains(&h, "edge.com"));
    CHECK(heap_contains(&h, "long.com"));
    CHECK(count_of(&c, "short.com") == 5);

    free(h.questions);
    popular_counts_free(&c);
    cache_free(&cc);
}

// Names with nothing cached (failed, or not cacheable) are kept out, so they aren't refetched over and over
static void test_refresh_skips_uncached(void) {
    cache cc = cache_create(8);
    cache_a(&cc, "cached.com", 300);
    popular_counts c = popular_counts_create(8);
    popular_heap h = popular_heap_create(10);
    increment_n(&c, "cached.com", 5);
    increment_n(&c, "uncached.com", 5);

    popular_refresh(&cc, &c, &h, 1);
    CHECK(h.entry_count == 1);
    CHECK(heap_contains(&h, "cached.com"));
    CHECK(count_of(&c, "uncached.com") == 5);

    free(h.questions);
    popular_counts_free(&c);
    cache_free(&cc);
}

// SAVE AND LOAD
static void test_save_then_load_round_trips(void) {
    char path[256];
    tmp_path(path, sizeof path, "round_trip.txt");

    popular_counts saved = popular_counts_create(8);
    increment_n(&saved, "example.com", 3);
    increment_n(&saved, "www.example.org", 1);
    const dns_question aaaa = make_question("example.com", DNS_TYPE_AAAA);
    popular_counts_increment(&saved, &aaaa);

    // A count that isn't a whole number, to check it survives exactly
    cache cc = cache_create(8);
    popular_heap h = popular_heap_create(10);
    popular_refresh(&cc, &saved, &h, 0.2);
    free(h.questions);
    cache_free(&cc);
    REQUIRE(popular_counts_save(&saved, path));

    popular_counts loaded = popular_counts_create(8);
    CHECK(popular_counts_load(&loaded, path, HALF_LIFE) == 1); // Only example.com A stays above the threshold
    CHECK(loaded.entry_count == 1);

    // Saved and loaded within the same second or two, so barely any decay
    const double expected = count_of(&saved, "example.com");
    const double actual = count_of(&loaded, "example.com");
    CHECK(actual <= expected && actual > expected * 0.9999);

    popular_counts_free(&saved);
    popular_counts_free(&loaded);
    remove(path);
}

// The root is stored as an empty name, so it's written as "." to keep the line format
static void test_root_name_round_trips(void) {
    char path[256];
    tmp_path(path, sizeof path, "root.txt");

    popular_counts saved = popular_counts_create(8);
    const dns_question root = make_question("", DNS_TYPE_NS);
    popular_counts_increment(&saved, &root);
    popular_counts_increment(&saved, &root);
    REQUIRE(popular_counts_save(&saved, path));

    popular_counts loaded = popular_counts_create(8);
    CHECK(popular_counts_load(&loaded, path, HALF_LIFE) == 1);
    CHECK(popular_counts_lookup(&loaded, &root) > 1.99);

    popular_counts_free(&saved);
    popular_counts_free(&loaded);
    remove(path);
}

// Saving goes through a temporary file, which is renamed over the real one
static void test_save_leaves_no_temp_file(void) {
    char path[256], tmp[300];
    tmp_path(path, sizeof path, "no_temp.txt");
    REQUIRE(FORMAT(tmp, "%s.tmp", path));

    popular_counts c = popular_counts_create(8);
    increment_n(&c, "example.com", 1);
    REQUIRE(popular_counts_save(&c, path));
    CHECK(access(path, F_OK) == 0);
    CHECK(access(tmp, F_OK) != 0);

    popular_counts_free(&c);
    remove(path);
}

static void test_save_to_missing_directory_fails(void) {
    popular_counts c = popular_counts_create(8);
    increment_n(&c, "example.com", 1);
    CHECK(!popular_counts_save(&c, "/nonexistent_dir_for_dns_tests/counts.txt"));
    popular_counts_free(&c);
}

// The first run has no saved counts, which isn't an error
static void test_load_missing_file_loads_nothing(void) {
    char path[256];
    tmp_path(path, sizeof path, "missing.txt");

    popular_counts c = popular_counts_create(8);
    CHECK(popular_counts_load(&c, path, HALF_LIFE) == 0);
    CHECK(c.entry_count == 0);
    popular_counts_free(&c);
}

static void test_load_rejects_missing_header(void) {
    char path[256];
    tmp_path(path, sizeof path, "no_header.txt");
    REQUIRE(write_file(path, "example.com 1 1 5\n"));

    popular_counts c = popular_counts_create(8);
    CHECK(popular_counts_load(&c, path, HALF_LIFE) == -1);
    CHECK(c.entry_count == 0);
    popular_counts_free(&c);
    remove(path);
}

static void test_load_skips_malformed_lines(void) {
    char path[256], contents[256];
    tmp_path(path, sizeof path, "malformed.txt");
    REQUIRE(FORMAT(contents,
                   "%lld\n"
                   "good.com 1 1 5\n"
                   "missing-count.com 1 1\n"
                   "not-a-number.com 1 1 lots\n"
                   "\n"
                   "big-type.com 70000 1 5\n"
                   "also-good.com 28 1 2\n",
                   (long long)time(NULL)));
    REQUIRE(write_file(path, contents));

    popular_counts c = popular_counts_create(8);
    CHECK(popular_counts_load(&c, path, HALF_LIFE) == 2);
    CHECK(count_of(&c, "good.com") > 4.99);
    const dns_question aaaa = make_question("also-good.com", DNS_TYPE_AAAA);
    CHECK(popular_counts_lookup(&c, &aaaa) > 1.99);
    popular_counts_free(&c);
    remove(path);
}

// Counts lose half their value for every half-life the server was stopped
static void test_load_decays_by_time_away(void) {
    char path[256], contents[256];
    tmp_path(path, sizeof path, "decay.txt");
    REQUIRE(FORMAT(contents, "%lld\nexample.com 1 1 8\nfaded.com 1 1 1\n", (long long)(time(NULL) - 2 * (time_t)HALF_LIFE)));
    REQUIRE(write_file(path, contents));

    popular_counts c = popular_counts_create(8);
    CHECK(popular_counts_load(&c, path, HALF_LIFE) == 1); // faded.com decays to 0.25, the threshold
    CHECK(fabs(count_of(&c, "example.com") - 2) < 0.001);
    CHECK(count_of(&c, "faded.com") == 0);
    popular_counts_free(&c);
    remove(path);
}

// A save time in the future (the clock went backwards) mustn't grow the counts
static void test_load_future_save_time_not_grown(void) {
    char path[256], contents[256];
    tmp_path(path, sizeof path, "future.txt");
    REQUIRE(FORMAT(contents, "%lld\nexample.com 1 1 8\n", (long long)(time(NULL) + 3600)));
    REQUIRE(write_file(path, contents));

    popular_counts c = popular_counts_create(8);
    CHECK(popular_counts_load(&c, path, HALF_LIFE) == 1);
    CHECK(count_of(&c, "example.com") == 8);
    popular_counts_free(&c);
    remove(path);
}

// Loading adds to counts already in the table, rather than replacing them
static void test_load_adds_to_existing_counts(void) {
    char path[256], contents[256];
    tmp_path(path, sizeof path, "adds.txt");
    REQUIRE(FORMAT(contents, "%lld\nexample.com 1 1 5\n", (long long)time(NULL)));
    REQUIRE(write_file(path, contents));

    popular_counts c = popular_counts_create(8);
    increment_n(&c, "example.com", 2);
    CHECK(popular_counts_load(&c, path, HALF_LIFE) == 1);
    CHECK(count_of(&c, "example.com") > 6.99);
    CHECK(c.entry_count == 1);
    popular_counts_free(&c);
    remove(path);
}

int main(void) {
    if (!mkdtemp(tmp_dir)) {
        perror("mkdtemp");
        return 1;
    }

    // Saving writes to the database as well as the file. Kept in memory, so there's nothing to clean up
    sqlite3 *conn = open_db(":memory:");
    if (!conn || popular_init(conn) != SQLITE_OK) return 1;

    RUN(test_create_query_counts);
    RUN(test_free_empties_query_counts);
    RUN(test_unknown_question_counts_zero);
    RUN(test_increment_adds_then_counts);
    RUN(test_counts_ignore_name_case);
    RUN(test_counts_separate_by_type_and_class);
    RUN(test_grows_when_load_factor_reached);
    RUN(test_counts_kept_after_resize);

    RUN(test_create_heap);
    RUN(test_zero_capacity_heap_rejects);
    RUN(test_offer_fills_heap);
    RUN(test_full_heap_keeps_largest);
    RUN(test_heap_keeps_top_counts);

    RUN(test_refresh_decays_counts);
    RUN(test_refresh_drops_faded_counts);
    RUN(test_refresh_rebuilds_heap);
    RUN(test_refresh_skips_short_ttls);
    RUN(test_refresh_skips_uncached);

    RUN(test_save_then_load_round_trips);
    RUN(test_root_name_round_trips);
    RUN(test_save_leaves_no_temp_file);
    RUN(test_save_to_missing_directory_fails);
    RUN(test_load_missing_file_loads_nothing);
    RUN(test_load_rejects_missing_header);
    RUN(test_load_skips_malformed_lines);
    RUN(test_load_decays_by_time_away);
    RUN(test_load_future_save_time_not_grown);
    RUN(test_load_adds_to_existing_counts);

    popular_close();
    close_db();
    rmdir(tmp_dir);
    printf("\n%d/%d checks passed\n", checks - failures, checks);
    return failures ? 1 : 0;
}
