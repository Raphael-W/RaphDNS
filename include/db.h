#ifndef DNS_DB_H
#define DNS_DB_H

#include <sqlite3.h>

void close_db(void);
void log_db_error(void);
sqlite3 *open_db(const char *filename);

#endif // DNS_DB_H
