#ifndef DNS_DB_H
#define DNS_DB_H

#include <sqlite3.h>

void close_db(void);
void log_db_error(void);
sqlite3 *open_db(const char *filename);

int db_rollback(void);
int db_begin(void);
int db_commit(void);

#endif // DNS_DB_H
