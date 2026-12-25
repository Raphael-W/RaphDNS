#include "db.h"
#include "helpers.h"

#include <sqlite3.h>

static sqlite3 *db;

// Logs SQLite's most recent error message
void log_db_error(void) {
    if (!db) return;
    log_message("SQLITE ERROR: ", LOG_RED, "%s", sqlite3_errmsg(db));
}

// Closes the database. Anything using it must finalise its statements first, or SQLite refuses to close it
void close_db(void) {
    if (sqlite3_close(db) != SQLITE_OK) log_db_error();
    db = NULL;
}

// Sets the pragmas for the connection
// Returns SQLITE_OK on success, otherwise closes the database and returns the SQLite error code (logging why)
static int init_db(void) {
    const char* sql =
        "PRAGMA journal_mode=WAL;"
        "PRAGMA synchronous=NORMAL;";

    int exec_status = sqlite3_exec(db, sql, NULL, NULL, NULL);
    if (exec_status != SQLITE_OK) {
        log_db_error();
        close_db();
    }
    return exec_status;
}

// Opens (or creates) the database at filename
// Returns the connection, or NULL on failure (logging why). It's still owned by this file, so close it with close_db
sqlite3 *open_db(const char *filename) {
    int open_status = sqlite3_open(filename, &db);
    if (open_status != SQLITE_OK) {
        log_db_error();
        close_db();
        return NULL;
    }
    sqlite3_busy_timeout(db, 50); // wait up to 50 ms for another connection's lock
    init_db();
    return db;
}

// Undoes everything since db_begin. Does nothing if no transaction is open, as SQLite sometimes rolls back by itself
// Returns SQLITE_OK on success, otherwise the SQLite error code (logging why)
int db_rollback(void) {
    int exec_status = SQLITE_OK;
    if (sqlite3_get_autocommit(db) == 0) {
        exec_status = sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
        if (exec_status != SQLITE_OK) log_db_error();
    }
    return exec_status;
}

// Starts a transaction. Fails if one is already open, leaving it as it was
// Returns SQLITE_OK on success, otherwise the SQLite error code (logging why)
int db_begin(void) {
    int exec_status = sqlite3_exec(db, "BEGIN;", NULL, NULL, NULL);
    if (exec_status != SQLITE_OK) log_db_error();
    return exec_status;
}

// Commits the open transaction, if there is one. A failed commit can leave it open, so the caller can retry or roll back
// Returns SQLITE_OK on success, otherwise the SQLite error code (logging why)
int db_commit(void) {
    int exec_status = SQLITE_OK;
    if (sqlite3_get_autocommit(db) == 0) {
        exec_status = sqlite3_exec(db, "COMMIT;", NULL, NULL, NULL);
        if (exec_status != SQLITE_OK) log_db_error();
    }
    return exec_status;
}
