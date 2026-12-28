#ifndef DNS_DB_H
#define DNS_DB_H

#include <sqlite3.h>
#include <stdbool.h>

void close_db(void);
void log_db_error(void);
sqlite3 *open_db(const char *filename);

int db_rollback(void);
int db_begin(void);
int db_commit(void);

bool db_register_module(int (*init)(sqlite3 *db), void (*close)(void));

#endif // DNS_DB_H
