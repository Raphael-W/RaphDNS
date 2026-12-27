#ifndef DNS_STATS_H
#define DNS_STATS_H

#include <stddef.h>
#include <time.h>

void set_start_time(void);
void inc_query_count(void);
void inc_resolve_count(void);
void inc_cache_count(void);
void inc_prefetch_count(void);
void inc_block_count(void);
void inc_local_count(void);
void add_cache_response_time(time_t time);
void add_resolve_response_time(time_t time);

time_t get_uptime(void);
size_t get_query_count(void);
size_t get_resolve_count(void);
size_t get_cache_count(void);
size_t get_prefetch_count(void);
size_t get_block_count(void);
size_t get_local_count(void);
time_t get_total_cache_response_time(void);
time_t get_total_resolve_response_time(void);
time_t get_avg_cache_response_time(void);
time_t get_avg_resolve_response_time(void);
size_t get_memory(void);

double get_resolve_percent(void);
double get_cache_percent(void);
double get_block_percent(void);
double get_local_percent(void);
double get_prefetch_percent(void);
double get_cache_hit_percent(void);

int format_uptime(char *out, size_t out_size);

#endif // DNS_STATS_H
