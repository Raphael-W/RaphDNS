#ifndef DNS_HELPERS_H
#define DNS_HELPERS_H
#include <stdint.h>
#include <time.h>

#define FNV_OFFSET 0xcbf29ce484222325ULL

// ANSI colours for log_message
#define LOG_RED "\033[31m"
#define LOG_GREEN "\033[32m"
#define LOG_YELLOW "\033[33m"
#define LOG_WHITE "\033[97m"
#define LOG_BOLD "\033[1m"
#define LOG_DIM "\033[90m"
#define LOG_RESET "\033[0m"

int strsuffcasecmp(const char* str, const char *suffix);
time_t now_seconds(void);
uint64_t now_nanos(void);
int64_t wall_clock_ms(void);
uint64_t fnv1a(uint64_t h, const uint8_t *data, size_t len);
int log_timestamp(char *out, size_t len);
void log_message(const char *prefix, const char *colour, const char *format, ...) __attribute__((format(printf, 3, 4)));

#endif // DNS_HELPERS_H
