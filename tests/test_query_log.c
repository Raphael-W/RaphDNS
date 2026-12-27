// The helpers and the database handle are static, so this includes the source to get access to them.
// dnscore's copy of query_log.o is never linked in, as nothing here needs a symbol from it
#include "../src/query_log.c"
#include "harness.h"
#include "query_log.h"

#include <limits.h>
#include <stdlib.h>
#include <unistd.h>

// FIXTURES
static char tmp_dir[PATH_MAX];

// Writes tmp_dir/name into path, after deleting any database (and its WAL files) left there
static bool fresh_db_path(char (*path)[PATH_MAX], const char *name) {
    if (!FORMAT(*path, "%s/%s", tmp_dir, name)) return false;
    const char *suffixes[] = {"", "-wal", "-shm"};
    for (size_t i = 0; i < sizeof suffixes / sizeof *suffixes; i++) {
        char file[PATH_MAX + 4];
        snprintf(file, sizeof file, "%s%s", *path, suffixes[i]);
        unlink(file);
    }
    return true;
}

// Returns how many rows another connection can see in path, so only committed rows count. -1 on error
static int committed_rows(const char *path) {
    sqlite3 *other;
    sqlite3_stmt *stmt;
    int rows = -1;
    if (sqlite3_open(path, &other) == SQLITE_OK &&
        sqlite3_prepare_v2(other, "SELECT COUNT(*) FROM queries;", -1, &stmt, NULL) == SQLITE_OK) {
        if (sqlite3_step(stmt) == SQLITE_ROW) rows = sqlite3_column_int(stmt, 0);
        sqlite3_finalize(stmt);
    }
    sqlite3_close(other);
    return rows;
}

// Opens the database at path and starts the query log on it, as main does
static bool open_log(const char *path) {
    sqlite3 *conn = open_db(path);
    if (!conn) return false;
    if (query_log_init(conn) == SQLITE_OK) return true;
    close_db();
    return false;
}

static void close_log(void) {
    query_log_close();
    close_db();
}

static struct sockaddr_in client(void) {
    struct sockaddr_in addr = {.sin_family = AF_INET};
    inet_pton(AF_INET, "192.168.1.5", &addr.sin_addr);
    return addr;
}

static void test_dns_type_name(void) {
    CHECK(strcmp(dns_type_name(DNS_TYPE_A), "A") == 0);
    CHECK(strcmp(dns_type_name(DNS_TYPE_AAAA), "AAAA") == 0);
    CHECK(strcmp(dns_type_name(DNS_TYPE_HTTPS), "HTTPS") == 0);
    CHECK(strcmp(dns_type_name(99), "TYPE99") == 0);
}

static void test_format_duration(void) {
    char buf[16];
    format_duration(999, buf, sizeof buf);
    CHECK(strcmp(buf, "999 ns") == 0);
    format_duration(1000, buf, sizeof buf);
    CHECK(strcmp(buf, "1 us") == 0);
    format_duration(28500, buf, sizeof buf);
    CHECK(strcmp(buf, "28 us") == 0);
    format_duration(142000000, buf, sizeof buf);
    CHECK(strcmp(buf, "142 ms") == 0);
    format_duration(2000000000, buf, sizeof buf);
    CHECK(strcmp(buf, "2 s") == 0);
}

// OPENING
static void test_open_creates_table(void) {
    char path[PATH_MAX];
    REQUIRE(fresh_db_path(&path, "open.db"));
    REQUIRE(open_log(path));
    CHECK(db != NULL && insert_stmt != NULL);
    close_log();
    CHECK(db == NULL && insert_stmt == NULL);
    CHECK(committed_rows(path) == 0);

    REQUIRE(open_log(path)); // Opening an existing database keeps working
    close_log();
}

static void test_open_invalid_fails(void) {
    CHECK(open_db("/nonexistent_dir/queries.db") == NULL);

    char path[PATH_MAX];
    REQUIRE(fresh_db_path(&path, "not_a_db.db"));
    FILE *f = fopen(path, "w");
    REQUIRE(f);
    fputs("this is not an SQLite database, just some text that is long enough\n", f);
    fclose(f);
    CHECK(open_db(path) == NULL);
}

// If the table can't be created, the log is left closed but the connection stays open for its owner to close
static void test_init_fails(void) {
    char path[PATH_MAX];
    REQUIRE(fresh_db_path(&path, "init_fails.db"));
    sqlite3 *conn = open_db(path);
    REQUIRE(conn);
    REQUIRE(sqlite3_exec(conn, "PRAGMA query_only=ON;", NULL, NULL, NULL) == SQLITE_OK);
    CHECK(query_log_init(conn) != SQLITE_OK);
    CHECK(db == NULL && insert_stmt == NULL);
    CHECK(sqlite3_get_autocommit(conn) != 0); // No transaction left open
    CHECK(sqlite3_exec(conn, "SELECT 1;", NULL, NULL, NULL) == SQLITE_OK);
    close_db();
}

// SAVING
static void test_save_query_values(void) {
    char path[PATH_MAX];
    REQUIRE(fresh_db_path(&path, "values.db"));
    REQUIRE(open_log(path));

    const struct sockaddr_in addr = client();
    const dns_question q = {.name = "it's.example.com", .type = DNS_TYPE_AAAA, .class = DNS_CLASS_IN}; // A quote can't break the SQL
    const int64_t before = wall_clock_ms();
    log_query(OUTCOME_RESOLVED, &q, "from cache", &addr, 5000000000ULL, false);
    const int64_t after = wall_clock_ms();
    commit_queries();

    sqlite3_stmt *stmt;
    REQUIRE(sqlite3_prepare_v2(db, "SELECT timestamp, client, domain, type, outcome, detail, duration_ns FROM queries;", -1, &stmt, NULL) == SQLITE_OK);
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        const int64_t timestamp = sqlite3_column_int64(stmt, 0);
        CHECK(timestamp >= before && timestamp <= after);
        CHECK(strcmp((const char *)sqlite3_column_text(stmt, 1), "192.168.1.5") == 0);
        CHECK(strcmp((const char *)sqlite3_column_text(stmt, 2), "it's.example.com") == 0);
        CHECK(sqlite3_column_int(stmt, 3) == DNS_TYPE_AAAA);
        CHECK(strcmp((const char *)sqlite3_column_text(stmt, 4), "Resolved") == 0);
        CHECK(strcmp((const char *)sqlite3_column_text(stmt, 5), "from cache") == 0);
        CHECK(sqlite3_column_int64(stmt, 6) == 5000000000LL);
    } else CHECK(!"no row saved");
    CHECK(sqlite3_step(stmt) == SQLITE_DONE); // Only the one row
    sqlite3_finalize(stmt);
    close_log();
}

// Rejected and malformed queries have no question, and many outcomes have no detail
static void test_save_query_nulls(void) {
    char path[PATH_MAX];
    REQUIRE(fresh_db_path(&path, "nulls.db"));
    REQUIRE(open_log(path));

    const struct sockaddr_in addr = client();
    log_query(OUTCOME_MALFORMED, NULL, NULL, &addr, 42, false);
    commit_queries();

    sqlite3_stmt *stmt;
    REQUIRE(sqlite3_prepare_v2(db, "SELECT domain, type, detail, outcome FROM queries;", -1, &stmt, NULL) == SQLITE_OK);
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        CHECK(sqlite3_column_type(stmt, 0) == SQLITE_NULL);
        CHECK(sqlite3_column_type(stmt, 1) == SQLITE_NULL);
        CHECK(sqlite3_column_type(stmt, 2) == SQLITE_NULL);
        CHECK(strcmp((const char *)sqlite3_column_text(stmt, 3), "Malformed") == 0);
    } else CHECK(!"no row saved");
    sqlite3_finalize(stmt);
    close_log();
}

// BATCHING
// Queries are held in a transaction until the commit is due, then all saved together
static void test_batch_commits_together(void) {
    char path[PATH_MAX];
    REQUIRE(fresh_db_path(&path, "batch.db"));
    REQUIRE(open_log(path));
    CHECK(query_log_commit_due() == 0); // Nothing to commit yet

    const struct sockaddr_in addr = client();
    const dns_question q = {.name = "example.com", .type = DNS_TYPE_A, .class = DNS_CLASS_IN};
    const time_t start = now_seconds();
    log_query(OUTCOME_RESOLVED, &q, NULL, &addr, 1, false);
    const time_t due = query_log_commit_due();
    CHECK(due >= start + COMMIT_INTERVAL && due <= now_seconds() + COMMIT_INTERVAL);

    log_query(OUTCOME_ANSWERED, &q, "from cache", &addr, 1, false);
    CHECK(query_log_commit_due() == due); // Joining a batch doesn't push its commit back
    CHECK(committed_rows(path) == 0);

    commit_queries();
    CHECK(committed_rows(path) == 2);
    CHECK(query_log_commit_due() == 0);
    close_log();
}

// Closing commits the batch, so the last queries before shutdown aren't lost
static void test_close_commits(void) {
    char path[PATH_MAX];
    REQUIRE(fresh_db_path(&path, "close.db"));
    REQUIRE(open_log(path));
    const struct sockaddr_in addr = client();
    log_query(OUTCOME_BLOCKED, NULL, NULL, &addr, 1, false);
    close_log();
    CHECK(committed_rows(path) == 1);
    CHECK(query_log_commit_due() == 0);
}

// If SQLite rolls a batch back itself, the commit is no longer due, or the event loop would spin
static void test_commit_after_rollback(void) {
    char path[PATH_MAX];
    REQUIRE(fresh_db_path(&path, "rollback.db"));
    REQUIRE(open_log(path));
    const struct sockaddr_in addr = client();
    log_query(OUTCOME_BLOCKED, NULL, NULL, &addr, 1, false);
    REQUIRE(query_log_commit_due() != 0);

    REQUIRE(sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL) == SQLITE_OK); // Stands in for SQLite's own rollback
    commit_queries();
    CHECK(query_log_commit_due() == 0);
    close_log();
    CHECK(committed_rows(path) == 0);
}

// Without -q the log is never started, so logging and committing do nothing
static void test_no_db(void) {
    const struct sockaddr_in addr = client();
    log_query(OUTCOME_BLOCKED, NULL, NULL, &addr, 1, false);
    commit_queries();
    CHECK(query_log_commit_due() == 0);
    close_log();
}

// STATS
// Each outcome adds to the query count and only its own stats, even without a database
static void test_outcome_stats(void) {
    const struct {
        query_outcome outcome;
        size_t resolved, cached, prefetched, blocked, local;
    } cases[] = {
        {.outcome = OUTCOME_RESOLVED, .resolved = 1},
        {.outcome = OUTCOME_ANSWERED, .cached = 1},
        {.outcome = OUTCOME_PREFETCHED, .cached = 1, .prefetched = 1}, // Prefetched answers also come from the cache
        {.outcome = OUTCOME_BLOCKED, .blocked = 1},
        {.outcome = OUTCOME_LOCAL, .local = 1},
        {.outcome = OUTCOME_FAILED},
        {.outcome = OUTCOME_REJECTED},
        {.outcome = OUTCOME_MALFORMED},
        {.outcome = OUTCOME_CHAOS},
        {.outcome = OUTCOME_REFUSED},
        {.outcome = OUTCOME_DUPLICATE},
    };

    const struct sockaddr_in addr = client();
    for (size_t i = 0; i < sizeof cases / sizeof *cases; i++) {
        const size_t queries = get_query_count();
        const size_t resolved = get_resolve_count();
        const size_t cached = get_cache_count();
        const size_t prefetched = get_prefetch_count();
        const size_t blocked = get_block_count();
        const size_t local = get_local_count();

        const int failures_before = failures;
        log_query(cases[i].outcome, NULL, NULL, &addr, 1, false);
        CHECK(get_query_count() - queries == 1);
        CHECK(get_resolve_count() - resolved == cases[i].resolved);
        CHECK(get_cache_count() - cached == cases[i].cached);
        CHECK(get_prefetch_count() - prefetched == cases[i].prefetched);
        CHECK(get_block_count() - blocked == cases[i].blocked);
        CHECK(get_local_count() - local == cases[i].local);
        if (failures > failures_before) fprintf(stderr, "  with outcome %d\n", cases[i].outcome);
    }
}

// Only resolved and cached queries add to the average response times
// The averages cover every query so far, so this has to run before any other test logs one
static void test_response_time_stats(void) {
    REQUIRE(get_query_count() == 0);

    const struct sockaddr_in addr = client();
    log_query(OUTCOME_RESOLVED, NULL, NULL, &addr, 40000000, false);
    log_query(OUTCOME_ANSWERED, NULL, NULL, &addr, 1000000, false);
    log_query(OUTCOME_PREFETCHED, NULL, NULL, &addr, 3000000, false);
    log_query(OUTCOME_BLOCKED, NULL, NULL, &addr, 500, false);
    log_query(OUTCOME_LOCAL, NULL, NULL, &addr, 500, false);
    log_query(OUTCOME_FAILED, NULL, NULL, &addr, 500, false);

    CHECK(get_avg_resolve_response_time() == 40000000);
    CHECK(get_avg_cache_response_time() == 2000000);
}

int main(void) {
    const char *base = getenv("TMPDIR");
    snprintf(tmp_dir, sizeof tmp_dir, "%s/dns_query_log_XXXXXX", base && *base ? base : "/tmp");
    if (!mkdtemp(tmp_dir)) { perror("mkdtemp"); return 1; }

    RUN(test_response_time_stats); // Has to be first
    RUN(test_outcome_stats);

    RUN(test_dns_type_name);
    RUN(test_format_duration);

    RUN(test_open_creates_table);
    RUN(test_open_invalid_fails);
    RUN(test_init_fails);

    RUN(test_save_query_values);
    RUN(test_save_query_nulls);

    RUN(test_batch_commits_together);
    RUN(test_close_commits);
    RUN(test_commit_after_rollback);
    RUN(test_no_db);

    const char *names[] = {"open.db", "not_a_db.db", "init_fails.db", "values.db", "nulls.db", "batch.db", "close.db", "rollback.db"};
    for (size_t i = 0; i < sizeof names / sizeof *names; i++) {
        char path[PATH_MAX];
        fresh_db_path(&path, names[i]);
    }
    rmdir(tmp_dir);

    printf("\n%d/%d checks passed\n", checks - failures, checks);
    return failures ? 1 : 0;
}
