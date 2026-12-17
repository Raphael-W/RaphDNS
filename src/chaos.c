#include "chaos.h"
#include "packet.h"
#include "stats.h"
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <sys/param.h>

typedef enum {
    NOT_EQUAL = -1,
    DIFFERENT_TYPE = 0,
    EQUAL = 1,
} question_compare;

static question_compare compare_questions(const dns_question *a, const dns_question *b) {
    const bool same_name = strcasecmp(a->name, b->name) == 0;
    const bool same_type = a->type == b->type;
    if (same_name && !same_type) return DIFFERENT_TYPE;
    if (same_name && same_type) return EQUAL;
    return NOT_EQUAL;
}

__attribute__((format(printf, 3, 4)))
static int add_txt_answer_record(dns_question *q, dns_packet *p, const char *fmt, ...) {
    char txt[256];
    va_list args;
    va_start(args, fmt);
    const int n = vsnprintf(txt, sizeof txt, fmt, args);
    va_end(args);
    if (n < 0 || n > 255) return -1;
    const size_t txt_len = (size_t)n;

    dns_record *new_records = realloc(p->answers, (p->an_count + 1) * sizeof (dns_record));
    if (!new_records) return -1;
    p->answers = new_records;

    dns_record *r = &p->answers[p->an_count];
    strcpy(r->name, q->name);
    r->class = q->class;
    r->type = DNS_TYPE_TXT;
    r->ttl = 0;

    r->rdlength = txt_len + 1;
    r->rdata = malloc(txt_len + 1);
    if (!r->rdata) return -1;
    r->rdata[0] = txt_len;
    memcpy(r->rdata + 1, txt, txt_len);
    p->an_count++;
    return 0;
}

chaos_status chaos_get_reply(dns_packet *packet, dns_packet *reply) {
    reply->question = packet->question;
    reply->qr = 1;
    reply->id = packet->id;
    reply->qd_count = 1;
    reply->rd = packet->rd;
    reply->ra = 1;
    reply->aa = 1;
    reply->rcode = 0;

    question_compare comp;

    comp = compare_questions(&packet->question, &(dns_question){.name = "version.server", .type = DNS_TYPE_TXT});
    if (comp == EQUAL) {
        if (add_txt_answer_record(&packet->question, reply, "raphdns %s", VERSION) == -1) return CHAOS_ERROR;
        return CHAOS_ANSWER;
    }
    else if (comp == DIFFERENT_TYPE) return CHAOS_NO_DATA;

    comp = compare_questions(&packet->question, &(dns_question){.name = "id.server", .type = DNS_TYPE_TXT});
    if (comp == EQUAL) {
        char hostname[MAXHOSTNAMELEN] = {0};
        if (gethostname(hostname, MAXHOSTNAMELEN) != 0 || hostname[MAXHOSTNAMELEN - 1] != '\0') return CHAOS_ERROR;
        if (add_txt_answer_record(&packet->question, reply, "%s", hostname) == -1) return CHAOS_ERROR;
        return CHAOS_ANSWER;
    }
    else if (comp == DIFFERENT_TYPE) return CHAOS_NO_DATA;

    comp = compare_questions(&packet->question, &(dns_question){.name = "stats.server", .type = DNS_TYPE_TXT});
    if (comp == EQUAL) {
        char uptime[64];
        format_uptime(uptime, sizeof uptime);
        dns_question *q = &packet->question;

        if (add_txt_answer_record(q, reply, "Uptime: %s", uptime) == -1) return CHAOS_ERROR;
        if (add_txt_answer_record(q, reply, "Queries: %zu", get_query_count()) == -1) return CHAOS_ERROR;
        if (add_txt_answer_record(q, reply, "Resolved: %zu (%.1f%%)", get_resolve_count(), get_resolve_percent()) == -1) return CHAOS_ERROR;
        if (add_txt_answer_record(q, reply, "Cached: %zu (%.1f%%)", get_cache_count(), get_cache_percent()) == -1) return CHAOS_ERROR;
        if (add_txt_answer_record(q, reply, "Prefetched: %zu (%.1f%% of cached)", get_prefetch_count(), get_prefetch_percent()) == -1) return CHAOS_ERROR;
        if (add_txt_answer_record(q, reply, "Blocked: %zu (%.1f%%)", get_block_count(), get_block_percent()) == -1) return CHAOS_ERROR;
        if (add_txt_answer_record(q, reply, "Local: %zu (%.1f%%)", get_local_count(), get_local_percent()) == -1) return CHAOS_ERROR;
        if (add_txt_answer_record(q, reply, "Avg cached response: %.2fms", (double)get_avg_cache_response_time() / 1e6) == -1) return CHAOS_ERROR;
        if (add_txt_answer_record(q, reply, "Avg resolved response: %.2fms", (double)get_avg_resolve_response_time() / 1e6) == -1) return CHAOS_ERROR;
        return CHAOS_ANSWER;
    }
    else if (comp == DIFFERENT_TYPE) return CHAOS_NO_DATA;

    reply->rcode = DNS_RCODE_REFUSED;
    return CHAOS_REFUSED;
}
