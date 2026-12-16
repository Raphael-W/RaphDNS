// The type name and duration helpers are static, so this includes the source to get access to them.
// dnscore's copy of query_log.o is never linked in, as nothing here needs a symbol from it
#include "../src/query_log.c"
#include "harness.h"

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

int main(void) {
    RUN(test_dns_type_name);
    RUN(test_format_duration);

    printf("\n%d/%d checks passed\n", checks - failures, checks);
    return failures ? 1 : 0;
}
