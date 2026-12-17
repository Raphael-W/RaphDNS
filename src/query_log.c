#include "query_log.h"
#include "helpers.h"
#include "packet.h"

#include <stdio.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <string.h>
#include <sqlite3.h>
#include <time.h>
#include <unistd.h>

#define COMMIT_INTERVAL 5

static sqlite3 *db;
static sqlite3_stmt *insert_stmt;
static time_t commit_due_time = 0;

// Logs SQLite's most recent error message
static void log_db_error(void) {
    if (!db) return;
    log_message("SQLITE ERROR: ", LOG_RED, "%s", sqlite3_errmsg(db));
}

// Commits any pending queries, then closes the database
void close_db(void) {
    commit_queries();

    sqlite3_finalize(insert_stmt);
    insert_stmt = NULL;

    sqlite3_close(db);
    db = NULL;
}

// Creates the queries table and its index if they don't exist yet
// Returns SQLITE_OK on success, otherwise closes the database and returns the error
static int init_db(void) {
    const char* sql =
        "PRAGMA journal_mode=WAL;"
        "PRAGMA synchronous=NORMAL;"

        "BEGIN;"

        "CREATE TABLE IF NOT EXISTS queries ("
            "id          INTEGER PRIMARY KEY,"
            "timestamp   INTEGER NOT NULL,"   // Unix time in ms
            "client      TEXT    NOT NULL,"
            "domain      TEXT,"               // NULL if there was no usable question
            "type        INTEGER,"            // NULL if there was no usable question
            "outcome     TEXT    NOT NULL,"   // "Resolved", "Blocked" etc.
            "detail      TEXT,"               // NULL if there's nothing to add
            "duration_ns INTEGER NOT NULL );"
        "CREATE INDEX IF NOT EXISTS queries_timestamp ON queries (timestamp);"

        "COMMIT;";

    int exec_status = sqlite3_exec(db, sql, NULL, NULL, NULL);
    if (exec_status != SQLITE_OK) {
        log_db_error();
        sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
        close_db();
    }
    return exec_status;
}

// Opens (or creates) the query log at filename, ready for queries to be saved
// Returns SQLITE_OK on success, otherwise the SQLite error code
int open_db(const char *filename) {
    int open_status = sqlite3_open(filename, &db);
    if (open_status != SQLITE_OK) {
        log_db_error();
        close_db();
        return open_status;
    }
    sqlite3_busy_timeout(db, 50); // wait up to 50 ms for another connection's lock
    int init_status = init_db();
    if (init_status != SQLITE_OK) return init_status;

    const char* insert_statement_sql =
        "INSERT INTO queries (timestamp, client, domain, type, outcome, detail, duration_ns)"
        "VALUES (?, ?, ?, ?, ?, ?, ?);";
    int prep_status = sqlite3_prepare_v2(db, insert_statement_sql, -1, &insert_stmt, NULL);
    if (prep_status != SQLITE_OK) {
        log_db_error();
        close_db();
    }
    return prep_status;
}

// Inserts a query into the log, starting a transaction if one isn't open so inserts are batched
// question and detail can be NULL
static void save_query(const char *status, const dns_question *question, const char *detail, const struct sockaddr_in *addr, const uint64_t elapsed) {
    if (!db) return;

    if (sqlite3_get_autocommit(db) != 0) {
        int begin_status = sqlite3_exec(db, "BEGIN;", NULL, NULL, NULL);
        if (begin_status != SQLITE_OK) log_db_error();
        else commit_due_time = now_seconds() + COMMIT_INTERVAL;
    }

    char client_address[INET_ADDRSTRLEN];
    const char* success = inet_ntop(AF_INET, &addr->sin_addr, client_address, INET_ADDRSTRLEN);
    if (!success) strcpy(client_address, "");

    sqlite3_bind_int64(insert_stmt, 1, wall_clock_ms());                        //timestamp
    sqlite3_bind_text(insert_stmt, 2, client_address, -1, SQLITE_STATIC);       //client
    if (question) {
        sqlite3_bind_text(insert_stmt, 3, question->name, -1, SQLITE_STATIC);   //domain
        sqlite3_bind_int(insert_stmt, 4, question->type);                       //type
    }
    else {
        sqlite3_bind_null(insert_stmt, 3);                                      //domain (null)
        sqlite3_bind_null(insert_stmt, 4);                                      //type (null)
    }
    sqlite3_bind_text(insert_stmt, 5, status, -1, SQLITE_STATIC);               //outcome
    sqlite3_bind_text(insert_stmt, 6, detail, -1, SQLITE_STATIC);               //detail
    sqlite3_bind_int64(insert_stmt, 7, elapsed);                                //duration_ns

    int insert_status = sqlite3_step(insert_stmt);
    if (insert_status != SQLITE_DONE) {
        log_db_error();
    }
    sqlite3_reset(insert_stmt);
}

// Commits the open transaction, if there is one, so the saved queries are written to disk
void commit_queries(void) {
    if (!db) return;
    if (sqlite3_get_autocommit(db) == 0) {
        if (sqlite3_exec(db, "COMMIT;", NULL, NULL, NULL) != SQLITE_OK) log_db_error();
    }
    if (sqlite3_get_autocommit(db) != 0) commit_due_time = 0;
    else commit_due_time = now_seconds() + COMMIT_INTERVAL;
}

// Returns when the open transaction should be committed, or 0 if there isn't one
time_t query_log_commit_due(void) {
    return commit_due_time;
}

// Returns the name of a DNS type, for logging
static const char *dns_type_name(const uint16_t type) {
    switch (type) {
    case DNS_TYPE_A:
        return "A";
    case DNS_TYPE_NS:
        return "NS";
    case DNS_TYPE_CNAME:
        return "CNAME";
    case DNS_TYPE_SOA:
        return "SOA";
    case DNS_TYPE_PTR:
        return "PTR";
    case DNS_TYPE_MX:
        return "MX";
    case DNS_TYPE_TXT:
        return "TXT";
    case DNS_TYPE_AAAA:
        return "AAAA";
    case DNS_TYPE_SRV:
        return "SRV";
    case DNS_TYPE_OPT:
        return "OPT";
    case DNS_TYPE_SVCB:
        return "SVCB";
    case DNS_TYPE_HTTPS:
        return "HTTPS";
    case DNS_TYPE_ANY:
        return "ANY";
    default: {
        static char buf[12];
        snprintf(buf, sizeof buf, "TYPE%u", type);
        return buf;
    }
    }
}

// Formats a duration in nanoseconds into out, e.g. "28 us" or "142 ms"
// ASCII units only, as printf width counts bytes and a multi-byte char would misalign the column
static void format_duration(const uint64_t ns, char *out, const size_t len) {
    if (ns < 1000) snprintf(out, len, "%llu ns", (unsigned long long)ns);
    else if (ns < 1000000) snprintf(out, len, "%llu us", (unsigned long long)(ns / 1000));
    else if (ns < 1000000000) snprintf(out, len, "%llu ms", (unsigned long long)(ns / 1000000));
    else snprintf(out, len, "%llu s", (unsigned long long)(ns / 1000000000));
}

// Logs the outcome of a query, if verbose, with how long it took in a fixed-width column after the timestamp
// Nothing depends on the terminal width, so lines stay aligned when the window is resized or output is redirected
// question can be NULL if there isn't a usable one, and detail can be NULL if there's nothing to add
static void print_query(const char *colour, const char *status, const dns_question *question, const char *detail, const struct sockaddr_in *addr, const uint64_t elapsed) {
    const char *type = question ? dns_type_name(question->type) : "-";
    const char *name = question ? question->name : "";
    // Details beside a question are bracketed, e.g. "example.com (from cache)"
    const bool bracket = question && detail;

    char timestamp[32];
    log_timestamp(timestamp, sizeof timestamp);

    // Right-aligned to the widest duration ("999 ms"), so the columns after it line up
    char dur[16];
    format_duration(elapsed, dur, sizeof dur);
    char client_address[INET_ADDRSTRLEN];
    const char* success = inet_ntop(AF_INET, &addr->sin_addr, client_address, INET_ADDRSTRLEN);
    if (!success) strcpy(client_address, "");

    // The duration is bold white so it stands out
    // The client is dimmed so it doesn't compete with the coloured status and name
    const bool use_colour = isatty(STDOUT_FILENO);
    const char *dur_style = use_colour ? LOG_BOLD LOG_WHITE : "";
    char prefix[128];
    snprintf(prefix, sizeof prefix, "%s%s%6s%s  %s%-15s%s  ", timestamp,
             dur_style, dur, use_colour ? LOG_RESET : "",
             use_colour ? LOG_DIM : "", client_address, use_colour ? LOG_RESET : "");

    log_message(prefix, colour, "%-9s %-7s %s%s%s%s", status, type, name,
                bracket ? " (" : "", detail ? detail : "", bracket ? ")" : "");
}

// Saves a query to the log, and prints it too if verbose
void log_query(const char *colour, const char *status, const dns_question *question, const char *detail, const struct sockaddr_in *addr, const uint64_t elapsed, const bool verbose) {
    if (verbose) print_query(colour, status, question, detail, addr, elapsed);

    save_query(status, question, detail, addr, elapsed);
}

// Fills *out with totals over the whole log, including queries not yet committed
// Returns 0 on success, or -1 if the log isn't open or the query fails
int query_log_stats(query_log_totals *out) {
    if (!db) return -1;

    const char *sql =
        "SELECT COUNT(*),"
        "       COALESCE(SUM(outcome = 'Answered' AND detail = 'from prefetch'), 0),"
        "       COALESCE(SUM(outcome = 'Answered'), 0),"
        "       COALESCE(SUM(outcome = 'Resolved'), 0),"
        "       COALESCE(SUM(outcome = 'Blocked'), 0),"
        "       COALESCE(SUM(outcome = 'Local'), 0),"
        "       COALESCE(AVG(CASE WHEN outcome = 'Answered' THEN duration_ns END), 0),"
        "       COALESCE(AVG(CASE WHEN outcome = 'Resolved' THEN duration_ns END), 0),"
        "       COALESCE(MIN(timestamp), 0) "
        "FROM queries;";

    sqlite3_stmt *stmt;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        log_db_error();
        return -1;
    }
    if (sqlite3_step(stmt) != SQLITE_ROW) {
        log_db_error();
        sqlite3_finalize(stmt);
        return -1;
    }

    out->total = sqlite3_column_int64(stmt, 0);
    out->prefetched = sqlite3_column_int64(stmt, 1);
    out->cached = sqlite3_column_int64(stmt, 2);
    out->resolved = sqlite3_column_int64(stmt, 3);
    out->blocked = sqlite3_column_int64(stmt, 4);
    out->local = sqlite3_column_int64(stmt, 5);
    out->avg_cache_ns = sqlite3_column_double(stmt, 6);
    out->avg_resolve_ns = sqlite3_column_double(stmt, 7);
    out->first_timestamp_ms = sqlite3_column_int64(stmt, 8);

    sqlite3_finalize(stmt);
    return 0;
}
