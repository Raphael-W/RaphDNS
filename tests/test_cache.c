#include "cache.h"
#include "db.h"
#include "harness.h"
#include "helpers.h"

#include <string.h>
#include <time.h>

// FIXTURES
// cache_insert copies what it keeps, so packets and records can live on the stack
// Names in rdata are in wire format
static const uint8_t NS1_EXAMPLE_COM[] = {3, 'n', 's', '1', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0};
static const uint8_t CDN_EXAMPLE_NET[] = {3, 'c', 'd', 'n', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'n', 'e', 't', 0};
static const uint8_t IP_1[] = {93, 184, 215, 14};
static const uint8_t IP_2[] = {192, 0, 2, 1};
static const uint8_t IP_3[] = {192, 0, 2, 2};

// mname "." + rname "." + serial, refresh, retry, expire, minimum (60)
static const uint8_t SOA[] = {
    0, 0,
    0, 0, 0, 1,  0, 0, 0x0E, 0x10,  0, 0, 0x02, 0x58,  0, 0x09, 0x3A, 0x80,
    0, 0, 0, 60
};

static dns_record record(const char *name, const uint16_t type, const uint32_t ttl,
                         const uint8_t *rdata, const uint16_t rdlength) {
    dns_record r = {.type = type, .class = DNS_CLASS_IN, .ttl = ttl, .rdlength = rdlength, .rdata = (uint8_t *)rdata};
    strncpy(r.name, name, sizeof r.name - 1);
    return r;
}

static dns_question make_question(const char *name, const uint16_t type, const uint16_t class) {
    dns_question q = {.type = type, .class = class};
    strncpy(q.name, name, sizeof q.name - 1);
    return q;
}

// Inserts a reply to name A with one A record answer, from a server for zone
static void insert_a(cache *c, const char *name, const uint32_t ttl, const bool aa, const uint8_t *ip, const char *zone) {
    dns_record answer = record(name, DNS_TYPE_A, ttl, ip, 4);
    const dns_packet p = {.qr = 1, .aa = aa, .qd_count = 1, .an_count = 1, .answers = &answer,
                          .question = make_question(name, DNS_TYPE_A, DNS_CLASS_IN)};
    cache_insert(c, &p, zone, false);
}

// Returns true if the cache answers name A with exactly one record holding ip
static bool lookup_a_is(cache *c, const char *name, const uint8_t *ip) {
    const dns_question q = make_question(name, DNS_TYPE_A, DNS_CLASS_IN);
    dns_packet out = {0};
    if (!cache_lookup(c, &q, &out, NULL, true)) return false;
    const bool match = out.an_count == 1 && out.answers[0].rdlength == 4 && memcmp(out.answers[0].rdata, ip, 4) == 0;
    free_dns_packet(&out);
    return match;
}

// Returns true if the cache has anything for the question
static bool lookup_hits(cache *c, const char *name, const uint16_t type) {
    const dns_question q = make_question(name, type, DNS_CLASS_IN);
    dns_packet out = {0};
    const bool hit = cache_lookup(c, &q, &out, NULL, true);
    if (hit) free_dns_packet(&out);
    return hit;
}

// Returns true if every entry is in the bucket its hash maps to
static bool entries_in_correct_buckets(const cache *c) {
    for (size_t i = 0; i < c->bucket_count; i++) {
        for (const cache_entry *e = c->buckets[i]; e; e = e->next) {
            if (e->hash % c->bucket_count != i) return false;
        }
    }
    return true;
}

// CREATING
static void test_create_cache(void) {
    cache c = cache_create(8);
    CHECK(c.buckets != NULL);
    CHECK(c.bucket_count == 8);
    CHECK(c.entry_count == 0);
    bool all_empty = true;
    for (size_t i = 0; i < c.bucket_count; i++) {
        if (c.buckets[i]) all_empty = false;
    }
    CHECK(all_empty);
    cache_free(&c);
}

static void test_free_empties_cache(void) {
    cache c = cache_create(8);
    insert_a(&c, "example.com", 300, true, IP_1, "");
    cache_free(&c);
    CHECK(c.buckets == NULL);
    CHECK(c.bucket_count == 0);
    CHECK(c.entry_count == 0);
}

// LOOKUP
static void test_lookup_empty_cache_misses(void) {
    cache c = cache_create(8);
    CHECK(!lookup_hits(&c, "example.com", DNS_TYPE_A));
    cache_free(&c);
}

static void test_insert_then_lookup_hits(void) {
    cache c = cache_create(8);
    insert_a(&c, "example.com", 300, true, IP_1, "");
    CHECK(c.entry_count == 1);

    const dns_question q = make_question("example.com", DNS_TYPE_A, DNS_CLASS_IN);
    dns_packet out = {0};
    REQUIRE(cache_lookup(&c, &q, &out, NULL, true));
    CHECK(out.an_count == 1);
    if (out.an_count == 1) {
        CHECK(strcmp(out.answers[0].name, "example.com") == 0);
        CHECK(out.answers[0].ttl <= 300);
        CHECK(out.answers[0].rdlength == 4 && memcmp(out.answers[0].rdata, IP_1, 4) == 0);
    }
    free_dns_packet(&out);
    cache_free(&c);
}

static void test_lookup_ignores_name_case(void) {
    cache c = cache_create(8);
    insert_a(&c, "Example.COM", 300, true, IP_1, "");
    CHECK(lookup_hits(&c, "eXAMPLE.com", DNS_TYPE_A));
    cache_free(&c);
}

// Each part of the key (name, type, class) has to match
static void test_lookup_mismatch_misses(void) {
    cache c = cache_create(8);
    insert_a(&c, "example.com", 300, true, IP_1, "");

    CHECK(!lookup_hits(&c, "example.org", DNS_TYPE_A));
    CHECK(!lookup_hits(&c, "example.com", DNS_TYPE_AAAA));

    const dns_question other_class = make_question("example.com", DNS_TYPE_A, DNS_CLASS_CH);
    dns_packet out = {0};
    CHECK(!cache_lookup(&c, &other_class, &out, NULL, true));
    cache_free(&c);
}

// Each RRset in a reply gets its own entry
static void test_each_rrset_cached_separately(void) {
    cache c = cache_create(8);
    dns_record answers[] = {record("example.com", DNS_TYPE_A, 300, IP_1, 4),
                            record("example.com", DNS_TYPE_A, 300, IP_2, 4)};
    dns_record ns = record("example.com", DNS_TYPE_NS, 300, NS1_EXAMPLE_COM, sizeof NS1_EXAMPLE_COM);
    const dns_packet p = {.qr = 1, .aa = 1, .qd_count = 1, .an_count = 2, .answers = answers,
                          .ns_count = 1, .authority = &ns,
                          .question = make_question("example.com", DNS_TYPE_A, DNS_CLASS_IN)};
    cache_insert(&c, &p, "", false);
    CHECK(c.entry_count == 2);

    const dns_question q = make_question("example.com", DNS_TYPE_A, DNS_CLASS_IN);
    dns_packet out = {0};
    REQUIRE(cache_lookup(&c, &q, &out, NULL, true));
    CHECK(out.an_count == 2);
    free_dns_packet(&out);
    CHECK(lookup_hits(&c, "example.com", DNS_TYPE_NS));
    cache_free(&c);
}

// A lookup for an alias follows the cached CNAME chain to the target's records
static void test_lookup_follows_cname_chain(void) {
    cache c = cache_create(8);
    dns_record answers[] = {record("www.example.com", DNS_TYPE_CNAME, 300, CDN_EXAMPLE_NET, sizeof CDN_EXAMPLE_NET),
                            record("cdn.example.net", DNS_TYPE_A, 300, IP_1, 4)};
    const dns_packet p = {.qr = 1, .aa = 1, .qd_count = 1, .an_count = 2, .answers = answers,
                          .question = make_question("www.example.com", DNS_TYPE_A, DNS_CLASS_IN)};
    cache_insert(&c, &p, "", false);

    const dns_question q = make_question("www.example.com", DNS_TYPE_A, DNS_CLASS_IN);
    dns_packet out = {0};
    REQUIRE(cache_lookup(&c, &q, &out, NULL, true));
    CHECK(out.an_count == 2);
    if (out.an_count == 2) {
        CHECK(out.answers[0].type == DNS_TYPE_CNAME);
        CHECK(out.answers[1].type == DNS_TYPE_A && strcmp(out.answers[1].name, "cdn.example.net") == 0);
    }
    free_dns_packet(&out);
    cache_free(&c);
}

// TTL HANDLING
static void test_zero_ttl_not_cached(void) {
    cache c = cache_create(8);
    insert_a(&c, "example.com", 0, true, IP_1, "");
    CHECK(c.entry_count == 0);
    cache_free(&c);
}

static void test_packet_without_records_not_cached(void) {
    cache c = cache_create(8);
    const dns_packet p = {.qr = 1, .qd_count = 1, .question = make_question("example.com", DNS_TYPE_A, DNS_CLASS_IN)};
    cache_insert(&c, &p, "", false);
    CHECK(c.entry_count == 0);
    cache_free(&c);
}

// An OPT record's TTL field holds EDNS flags rather than a TTL, so a 0 there mustn't stop the answer being cached
static void test_opt_ttl_ignored(void) {
    cache c = cache_create(8);
    dns_record answer = record("example.com", DNS_TYPE_A, 300, IP_1, 4);
    dns_record opt = record("", DNS_TYPE_OPT, 0, NULL, 0);
    const dns_packet p = {.qr = 1, .aa = 1, .qd_count = 1, .an_count = 1, .answers = &answer,
                          .ar_count = 1, .additional = &opt,
                          .question = make_question("example.com", DNS_TYPE_A, DNS_CLASS_IN)};
    cache_insert(&c, &p, "", false);
    CHECK(c.entry_count == 1);
    cache_free(&c);
}

static void test_ttl_capped_at_one_day(void) {
    cache c = cache_create(8);
    insert_a(&c, "example.com", 1000000, true, IP_1, "");
    CHECK(c.entry_count == 1);
    for (size_t i = 0; i < c.bucket_count; i++) {
        for (const cache_entry *e = c.buckets[i]; e; e = e->next) {
            CHECK(e->expires_at - e->updated_at == 86400);
        }
    }
    cache_free(&c);
}

// NEGATIVE CACHING
// RFC 2308: a negative answer is cached for no longer than the SOA's MINIMUM field
static void test_soa_ttl_clamped_to_minimum(void) {
    cache c = cache_create(8);
    dns_record soa = record("example.com", DNS_TYPE_SOA, 3600, SOA, sizeof SOA);
    const dns_packet p = {.qr = 1, .aa = 1, .rcode = DNS_RCODE_NXDOMAIN, .qd_count = 1, .ns_count = 1,
                          .authority = &soa,
                          .question = make_question("missing.example.com", DNS_TYPE_A, DNS_CLASS_IN)};
    cache_insert(&c, &p, "example.com", false);

    const dns_question q = make_question("missing.example.com", DNS_TYPE_A, DNS_CLASS_IN);
    dns_packet out = {0};
    REQUIRE(cache_lookup(&c, &q, &out, NULL, true));
    CHECK(out.rcode == DNS_RCODE_NXDOMAIN);
    CHECK(out.an_count == 0);
    CHECK(out.ns_count == 1 && out.authority[0].ttl <= 60);
    free_dns_packet(&out);
    cache_free(&c);
}

// NXDOMAIN means the name has no records of any type, so it answers every type
static void test_nxdomain_answers_every_type(void) {
    cache c = cache_create(8);
    dns_record soa = record("example.com", DNS_TYPE_SOA, 3600, SOA, sizeof SOA);
    const dns_packet p = {.qr = 1, .aa = 1, .rcode = DNS_RCODE_NXDOMAIN, .qd_count = 1, .ns_count = 1,
                          .authority = &soa,
                          .question = make_question("missing.example.com", DNS_TYPE_A, DNS_CLASS_IN)};
    cache_insert(&c, &p, "example.com", false);
    CHECK(lookup_hits(&c, "missing.example.com", DNS_TYPE_AAAA));
    cache_free(&c);
}

// NODATA only applies to the type that was asked for
static void test_nodata_only_answers_its_type(void) {
    cache c = cache_create(8);
    dns_record soa = record("example.com", DNS_TYPE_SOA, 3600, SOA, sizeof SOA);
    const dns_packet p = {.qr = 1, .aa = 1, .rcode = DNS_RCODE_NOERROR, .qd_count = 1, .ns_count = 1,
                          .authority = &soa,
                          .question = make_question("example.com", DNS_TYPE_AAAA, DNS_CLASS_IN)};
    cache_insert(&c, &p, "example.com", false);

    const dns_question q = make_question("example.com", DNS_TYPE_AAAA, DNS_CLASS_IN);
    dns_packet out = {0};
    REQUIRE(cache_lookup(&c, &q, &out, NULL, true));
    CHECK(out.rcode == DNS_RCODE_NOERROR && out.an_count == 0);
    free_dns_packet(&out);
    CHECK(!lookup_hits(&c, "example.com", DNS_TYPE_MX));
    cache_free(&c);
}

// BAILIWICK
// Records outside the zone of the server that sent them are dropped, in every section
static void test_out_of_zone_records_dropped(void) {
    cache c = cache_create(8);
    dns_record answers[] = {record("www.example.com", DNS_TYPE_A, 300, IP_1, 4),
                            record("www.victim.org", DNS_TYPE_A, 300, IP_2, 4)};
    dns_record ns = record("victim.org", DNS_TYPE_NS, 300, NS1_EXAMPLE_COM, sizeof NS1_EXAMPLE_COM);
    const dns_packet p = {.qr = 1, .aa = 1, .qd_count = 1, .an_count = 2, .answers = answers,
                          .ns_count = 1, .authority = &ns,
                          .question = make_question("www.example.com", DNS_TYPE_A, DNS_CLASS_IN)};
    cache_insert(&c, &p, "example.com", false);

    CHECK(lookup_a_is(&c, "www.example.com", IP_1));
    CHECK(!lookup_hits(&c, "www.victim.org", DNS_TYPE_A));
    CHECK(!lookup_hits(&c, "victim.org", DNS_TYPE_NS));
    CHECK(c.entry_count == 1);
    cache_free(&c);
}

// A name is inside its own zone
static void test_zone_apex_in_zone(void) {
    cache c = cache_create(8);
    insert_a(&c, "example.com", 300, true, IP_1, "example.com");
    CHECK(lookup_hits(&c, "example.com", DNS_TYPE_A));
    cache_free(&c);
}

// Matching labels, not text: notexample.com isn't inside example.com
static void test_zone_suffix_must_be_whole_labels(void) {
    cache c = cache_create(8);
    insert_a(&c, "notexample.com", 300, true, IP_1, "example.com");
    CHECK(!lookup_hits(&c, "notexample.com", DNS_TYPE_A));
    cache_free(&c);
}

// An SOA from another zone can't make a name look negative
static void test_out_of_zone_soa_not_cached_as_negative(void) {
    cache c = cache_create(8);
    dns_record soa = record("victim.org", DNS_TYPE_SOA, 3600, SOA, sizeof SOA);
    const dns_packet p = {.qr = 1, .aa = 1, .rcode = DNS_RCODE_NXDOMAIN, .qd_count = 1, .ns_count = 1,
                          .authority = &soa,
                          .question = make_question("www.victim.org", DNS_TYPE_A, DNS_CLASS_IN)};
    cache_insert(&c, &p, "example.com", false);
    CHECK(!lookup_hits(&c, "www.victim.org", DNS_TYPE_A));
    CHECK(c.entry_count == 0);
    cache_free(&c);
}

// Additional records are only kept as glue for the nameservers the authority section names
static void test_only_glue_additionals_cached(void) {
    cache c = cache_create(8);
    dns_record ns = record("example.com", DNS_TYPE_NS, 300, NS1_EXAMPLE_COM, sizeof NS1_EXAMPLE_COM);
    dns_record additional[] = {record("ns1.example.com", DNS_TYPE_A, 300, IP_1, 4),
                               record("other.example.com", DNS_TYPE_A, 300, IP_2, 4)};
    const dns_packet p = {.qr = 1, .qd_count = 1, .ns_count = 1, .authority = &ns,
                          .ar_count = 2, .additional = additional,
                          .question = make_question("www.example.com", DNS_TYPE_A, DNS_CLASS_IN)};
    cache_insert(&c, &p, "", false);
    CHECK(lookup_a_is(&c, "ns1.example.com", IP_1));
    CHECK(!lookup_hits(&c, "other.example.com", DNS_TYPE_A));
    cache_free(&c);
}

// TRUST
// An authoritative answer isn't replaced by a non-authoritative one
static void test_aa_answer_not_replaced_by_non_aa(void) {
    cache c = cache_create(8);
    insert_a(&c, "example.com", 300, true, IP_1, "");
    insert_a(&c, "example.com", 300, false, IP_2, "");
    CHECK(lookup_a_is(&c, "example.com", IP_1));
    cache_free(&c);
}

static void test_non_aa_answer_replaced_by_aa(void) {
    cache c = cache_create(8);
    insert_a(&c, "example.com", 300, false, IP_1, "");
    insert_a(&c, "example.com", 300, true, IP_2, "");
    CHECK(lookup_a_is(&c, "example.com", IP_2));
    CHECK(c.entry_count == 1);
    cache_free(&c);
}

// Equal trust replaces, so fresher data wins
static void test_equal_trust_answer_replaced(void) {
    cache c = cache_create(8);
    insert_a(&c, "example.com", 300, true, IP_1, "");
    insert_a(&c, "example.com", 300, true, IP_3, "");
    CHECK(lookup_a_is(&c, "example.com", IP_3));
    cache_free(&c);
}

// Glue from a referral mustn't replace an answer
static void test_glue_does_not_replace_answer(void) {
    cache c = cache_create(8);
    insert_a(&c, "ns1.example.com", 300, false, IP_1, "");

    dns_record ns = record("example.com", DNS_TYPE_NS, 300, NS1_EXAMPLE_COM, sizeof NS1_EXAMPLE_COM);
    dns_record glue = record("ns1.example.com", DNS_TYPE_A, 300, IP_2, 4);
    const dns_packet referral = {.qr = 1, .qd_count = 1, .ns_count = 1, .authority = &ns,
                                 .ar_count = 1, .additional = &glue,
                                 .question = make_question("www.example.com", DNS_TYPE_A, DNS_CLASS_IN)};
    cache_insert(&c, &referral, "", false);
    CHECK(lookup_a_is(&c, "ns1.example.com", IP_1));
    cache_free(&c);
}

// PREFETCHING
// Inserts a reply to www.example.com A that goes through a CNAME to cdn.example.net
static void insert_cname_chain(cache *c, const uint32_t cname_ttl, const uint32_t a_ttl) {
    dns_record answers[] = {record("www.example.com", DNS_TYPE_CNAME, cname_ttl, CDN_EXAMPLE_NET, sizeof CDN_EXAMPLE_NET),
                            record("cdn.example.net", DNS_TYPE_A, a_ttl, IP_1, 4)};
    const dns_packet p = {.qr = 1, .aa = 1, .qd_count = 1, .an_count = 2, .answers = answers,
                          .question = make_question("www.example.com", DNS_TYPE_A, DNS_CLASS_IN)};
    cache_insert(c, &p, "", false);
}

// Inserts an NXDOMAIN reply for name, whose SOA has a minimum of 60
static void insert_nxdomain(cache *c, const char *name, const bool prefetched) {
    dns_record soa = record("example.com", DNS_TYPE_SOA, 3600, SOA, sizeof SOA);
    const dns_packet p = {.qr = 1, .aa = 1, .rcode = DNS_RCODE_NXDOMAIN, .qd_count = 1, .ns_count = 1,
                          .authority = &soa, .question = make_question(name, DNS_TYPE_A, DNS_CLASS_IN)};
    cache_insert(c, &p, "example.com", prefetched);
}

// Returns whether the cached answer to name A came from a prefetch. Sets *hit to whether there was one
static bool lookup_prefetched(cache *c, const char *name, bool *hit) {
    const dns_question q = make_question(name, DNS_TYPE_A, DNS_CLASS_IN);
    dns_packet out = {0};
    bool prefetched = false;
    *hit = cache_lookup(c, &q, &out, &prefetched, true);
    if (*hit) free_dns_packet(&out);
    return prefetched;
}

static void test_lookup_reports_prefetched(void) {
    cache c = cache_create(8);
    insert_a(&c, "client.com", 300, true, IP_1, "");

    dns_record answer = record("prefetch.com", DNS_TYPE_A, 300, IP_2, 4);
    const dns_packet p = {.qr = 1, .aa = 1, .qd_count = 1, .an_count = 1, .answers = &answer,
                          .question = make_question("prefetch.com", DNS_TYPE_A, DNS_CLASS_IN)};
    cache_insert(&c, &p, "", true);

    bool hit;
    CHECK(!lookup_prefetched(&c, "client.com", &hit) && hit);
    CHECK(lookup_prefetched(&c, "prefetch.com", &hit) && hit);
    cache_free(&c);
}

static void test_negative_lookup_reports_prefetched(void) {
    cache c = cache_create(8);
    insert_nxdomain(&c, "client.example.com", false);
    insert_nxdomain(&c, "prefetch.example.com", true);

    bool hit;
    CHECK(!lookup_prefetched(&c, "client.example.com", &hit) && hit);
    CHECK(lookup_prefetched(&c, "prefetch.example.com", &hit) && hit);
    cache_free(&c);
}

// A refetch replaces the entry, so its flag follows whichever reply came last
static void test_replacing_entry_updates_prefetched(void) {
    cache c = cache_create(8);
    dns_record answer = record("example.com", DNS_TYPE_A, 300, IP_1, 4);
    const dns_packet p = {.qr = 1, .aa = 1, .qd_count = 1, .an_count = 1, .answers = &answer,
                          .question = make_question("example.com", DNS_TYPE_A, DNS_CLASS_IN)};

    bool hit;
    cache_insert(&c, &p, "", false);
    CHECK(!lookup_prefetched(&c, "example.com", &hit) && hit);
    cache_insert(&c, &p, "", true);
    CHECK(lookup_prefetched(&c, "example.com", &hit) && hit);
    cache_insert(&c, &p, "", false);
    CHECK(!lookup_prefetched(&c, "example.com", &hit) && hit);
    cache_free(&c);
}

// EXPIRY LOOKUP
static void test_expiry_of_uncached_is_zero(void) {
    cache c = cache_create(8);
    const dns_question q = make_question("example.com", DNS_TYPE_A, DNS_CLASS_IN);
    CHECK(cache_lookup_expiry(&c, &q) == 0);
    cache_free(&c);
}

// Times are compared with a little leeway, as a slow run could tick over a second
static bool expiry_near(const time_t expiry, const time_t expected) {
    return expiry >= expected - 2 && expiry <= expected + 2;
}

static void test_expiry_of_cached_answer(void) {
    cache c = cache_create(8);
    insert_a(&c, "example.com", 300, true, IP_1, "");
    const dns_question q = make_question("example.com", DNS_TYPE_A, DNS_CLASS_IN);
    CHECK(expiry_near(cache_lookup_expiry(&c, &q), now_seconds() + 300));
    cache_free(&c);
}

// An answer behind a CNAME is cached under the target, and stops being usable when any link expires
static void test_expiry_follows_cname_chain(void) {
    cache c = cache_create(8);
    insert_cname_chain(&c, 100, 300);
    const dns_question q = make_question("www.example.com", DNS_TYPE_A, DNS_CLASS_IN);
    CHECK(expiry_near(cache_lookup_expiry(&c, &q), now_seconds() + 100));
    cache_free(&c);

    c = cache_create(8);
    insert_cname_chain(&c, 300, 100);
    CHECK(expiry_near(cache_lookup_expiry(&c, &q), now_seconds() + 100));
    cache_free(&c);
}

// A CNAME whose target isn't cached has no usable answer yet
static void test_expiry_of_dangling_cname_is_zero(void) {
    cache c = cache_create(8);
    dns_record cname = record("www.example.com", DNS_TYPE_CNAME, 300, CDN_EXAMPLE_NET, sizeof CDN_EXAMPLE_NET);
    const dns_packet p = {.qr = 1, .aa = 1, .qd_count = 1, .an_count = 1, .answers = &cname,
                          .question = make_question("www.example.com", DNS_TYPE_CNAME, DNS_CLASS_IN)};
    cache_insert(&c, &p, "", false);

    const dns_question q = make_question("www.example.com", DNS_TYPE_A, DNS_CLASS_IN);
    CHECK(cache_lookup_expiry(&c, &q) == 0);
    cache_free(&c);
}

// NXDOMAIN is stored under type 0, but is still found when asking for a real type
static void test_expiry_finds_nxdomain(void) {
    cache c = cache_create(8);
    insert_nxdomain(&c, "missing.example.com", false);
    const dns_question q = make_question("missing.example.com", DNS_TYPE_AAAA, DNS_CLASS_IN);
    CHECK(expiry_near(cache_lookup_expiry(&c, &q), now_seconds() + 60)); // SOA minimum
    cache_free(&c);
}

// TTL LOOKUP
static void test_ttl_of_uncached_is_zero(void) {
    cache c = cache_create(8);
    const dns_question q = make_question("example.com", DNS_TYPE_A, DNS_CLASS_IN);
    CHECK(cache_lookup_ttl(&c, &q) == 0);
    cache_free(&c);
}

// The TTL stored with the answer, not the time left on it
static void test_ttl_of_cached_answer(void) {
    cache c = cache_create(8);
    insert_a(&c, "example.com", 300, true, IP_1, "");
    const dns_question q = make_question("example.com", DNS_TYPE_A, DNS_CLASS_IN);
    CHECK(cache_lookup_ttl(&c, &q) == 300);
    cache_free(&c);
}

// The smallest TTL of any link in the chain, wherever it is
static void test_ttl_follows_cname_chain(void) {
    cache c = cache_create(8);
    insert_cname_chain(&c, 100, 300);
    const dns_question q = make_question("www.example.com", DNS_TYPE_A, DNS_CLASS_IN);
    CHECK(cache_lookup_ttl(&c, &q) == 100);
    cache_free(&c);

    c = cache_create(8);
    insert_cname_chain(&c, 300, 100);
    CHECK(cache_lookup_ttl(&c, &q) == 100);
    cache_free(&c);
}

// A CNAME whose target isn't cached has no usable answer yet
static void test_ttl_of_dangling_cname_is_zero(void) {
    cache c = cache_create(8);
    dns_record cname = record("www.example.com", DNS_TYPE_CNAME, 300, CDN_EXAMPLE_NET, sizeof CDN_EXAMPLE_NET);
    const dns_packet p = {.qr = 1, .aa = 1, .qd_count = 1, .an_count = 1, .answers = &cname,
                          .question = make_question("www.example.com", DNS_TYPE_CNAME, DNS_CLASS_IN)};
    cache_insert(&c, &p, "", false);

    const dns_question q = make_question("www.example.com", DNS_TYPE_A, DNS_CLASS_IN);
    CHECK(cache_lookup_ttl(&c, &q) == 0);
    cache_free(&c);
}

// RESIZING
static void test_grows_when_load_factor_reached(void) {
    cache c = cache_create(4);
    insert_a(&c, "a.example.com", 300, true, IP_1, "");
    insert_a(&c, "b.example.com", 300, true, IP_1, "");
    CHECK(c.bucket_count == 4);
    insert_a(&c, "c.example.com", 300, true, IP_1, ""); // 3/4 = 0.75
    CHECK(c.bucket_count == 8);
    CHECK(c.entry_count == 3);
    CHECK(entries_in_correct_buckets(&c));
    cache_free(&c);
}

static void test_entries_found_after_resize(void) {
    cache c = cache_create(2);
    const char *names[] = {"a.example.com", "b.example.com", "c.example.com", "d.example.com", "e.example.com"};
    const size_t n = sizeof names / sizeof names[0];
    for (size_t i = 0; i < n; i++) {
        insert_a(&c, names[i], 300, true, IP_1, "");
    }
    CHECK(c.entry_count == n);
    CHECK(c.bucket_count > 2);
    for (size_t i = 0; i < n; i++) {
        CHECK(lookup_a_is(&c, names[i], IP_1));
    }
    cache_free(&c);
}

static void test_manual_resize_keeps_entries(void) {
    cache c = cache_create(8);
    insert_a(&c, "example.com", 300, true, IP_1, "");
    resize_cache(&c, 3);
    CHECK(c.bucket_count == 3);
    CHECK(c.entry_count == 1);
    CHECK(entries_in_correct_buckets(&c));
    CHECK(lookup_hits(&c, "example.com", DNS_TYPE_A));
    cache_free(&c);
}

// SAVE AND LOAD
static sqlite3 *conn; // Where entries are saved. Kept in memory, so there's nothing to clean up

static bool run_sql(const char *sql) {
    return sqlite3_exec(conn, sql, NULL, NULL, NULL) == SQLITE_OK;
}

// Moves every saved expiry by the given number of seconds, as if the clock had moved the other way since saving
static bool shift_expiries(const int seconds) {
    char sql[64];
    return FORMAT(sql, "UPDATE cache SET expires_at = expires_at + (%d);", seconds) && run_sql(sql);
}

// Returns the entry stored under exactly this name and type, or NULL
static const cache_entry *find_entry(const cache *c, const char *name, const uint16_t type) {
    for (size_t i = 0; i < c->bucket_count; i++) {
        for (const cache_entry *e = c->buckets[i]; e; e = e->next) {
            if (strcmp(e->name, name) == 0 && e->type == type) return e;
        }
    }
    return NULL;
}

// Returns whether actual is expected, or up to 2 below it, as the clock can tick during a test
static bool roughly(const time_t actual, const time_t expected) {
    return actual <= expected && actual >= expected - 2;
}

static void test_save_then_load_keeps_every_record(void) {
    cache saved = cache_create(8);
    dns_record answers[] = {record("example.com", DNS_TYPE_A, 300, IP_1, 4),
                            record("example.com", DNS_TYPE_A, 300, IP_2, 4),
                            record("example.com", DNS_TYPE_A, 300, IP_3, 4)};
    const dns_packet p = {.qr = 1, .aa = 1, .qd_count = 1, .an_count = 3, .answers = answers,
                          .question = make_question("example.com", DNS_TYPE_A, DNS_CLASS_IN)};
    cache_insert(&saved, &p, "", false);
    insert_a(&saved, "example.org", 300, true, IP_2, "");
    REQUIRE(cache_save(&saved));

    cache loaded = cache_create(8);
    CHECK(cache_load(&loaded) == 2);
    CHECK(loaded.entry_count == 2);
    CHECK(lookup_a_is(&loaded, "example.org", IP_2));

    // The records can come back in any order
    const cache_entry *e = find_entry(&loaded, "example.com", DNS_TYPE_A);
    CHECK(e && e->record_count == 3);
    const uint8_t *ips[] = {IP_1, IP_2, IP_3};
    for (size_t i = 0; i < 3; i++) {
        int found = 0;
        for (size_t j = 0; e && j < e->record_count; j++) {
            const cache_record *r = &e->records[j];
            if (r->type == DNS_TYPE_A && r->class == DNS_CLASS_IN && r->rdlength == 4 && memcmp(r->rdata, ips[i], 4) == 0) found++;
        }
        CHECK(found == 1);
    }
    cache_free(&saved);
    cache_free(&loaded);
}

static void test_negative_entry_round_trips(void) {
    cache saved = cache_create(8);
    insert_nxdomain(&saved, "nope.example.com", false);
    REQUIRE(cache_save(&saved));

    cache loaded = cache_create(8);
    CHECK(cache_load(&loaded) >= 1);
    const dns_question q = make_question("nope.example.com", DNS_TYPE_A, DNS_CLASS_IN);
    dns_packet out = {0};
    const bool hit = cache_lookup(&loaded, &q, &out, NULL, true);
    CHECK(hit);
    if (hit) {
        CHECK(out.rcode == DNS_RCODE_NXDOMAIN);
        CHECK(out.an_count == 0 && out.ns_count == 1);
        if (out.ns_count == 1) {
            CHECK(out.authority[0].type == DNS_TYPE_SOA);
            CHECK(strcmp(out.authority[0].name, "example.com") == 0); // From soa_name
            CHECK(out.authority[0].rdlength == sizeof SOA && memcmp(out.authority[0].rdata, SOA, sizeof SOA) == 0);
        }
        free_dns_packet(&out);
    }
    cache_free(&saved);
    cache_free(&loaded);
}

static void test_trust_and_prefetched_round_trip(void) {
    cache saved = cache_create(8);
    insert_a(&saved, "aa.com", 300, true, IP_1, "");
    insert_a(&saved, "non-aa.com", 300, false, IP_1, "");
    dns_record answer = record("prefetched.com", DNS_TYPE_A, 300, IP_1, 4);
    const dns_packet p = {.qr = 1, .aa = 1, .qd_count = 1, .an_count = 1, .answers = &answer,
                          .question = make_question("prefetched.com", DNS_TYPE_A, DNS_CLASS_IN)};
    cache_insert(&saved, &p, "", true);
    REQUIRE(cache_save(&saved));

    cache loaded = cache_create(8);
    CHECK(cache_load(&loaded) == 3);
    const cache_entry *aa = find_entry(&loaded, "aa.com", DNS_TYPE_A);
    const cache_entry *non_aa = find_entry(&loaded, "non-aa.com", DNS_TYPE_A);
    const cache_entry *prefetched = find_entry(&loaded, "prefetched.com", DNS_TYPE_A);
    CHECK(aa && aa->trust == TRUST_ANSWER_AUTHORITATIVE && !aa->prefetched);
    CHECK(non_aa && non_aa->trust == TRUST_ANSWER_NON_AUTHORITATIVE && !non_aa->prefetched);
    CHECK(prefetched && prefetched->prefetched);
    cache_free(&saved);
    cache_free(&loaded);
}

// Empty rdata is a NULL pointer in the cache, which mustn't be saved as NULL
static void test_empty_rdata_round_trips(void) {
    cache saved = cache_create(8);
    dns_record answer = record("example.com", DNS_TYPE_TXT, 300, NULL, 0);
    const dns_packet p = {.qr = 1, .aa = 1, .qd_count = 1, .an_count = 1, .answers = &answer,
                          .question = make_question("example.com", DNS_TYPE_TXT, DNS_CLASS_IN)};
    cache_insert(&saved, &p, "", false);
    REQUIRE(cache_save(&saved));

    cache loaded = cache_create(8);
    CHECK(cache_load(&loaded) == 1);
    const cache_entry *e = find_entry(&loaded, "example.com", DNS_TYPE_TXT);
    CHECK(e && e->record_count == 1 && e->records[0].rdlength == 0);
    cache_free(&saved);
    cache_free(&loaded);
}

static void test_load_skips_expired(void) {
    cache saved = cache_create(8);
    insert_a(&saved, "short.com", 60, true, IP_1, "");
    insert_a(&saved, "long.com", 3600, true, IP_2, "");
    REQUIRE(cache_save(&saved) && shift_expiries(-120));

    cache loaded = cache_create(8);
    CHECK(cache_load(&loaded) == 1);
    CHECK(!lookup_hits(&loaded, "short.com", DNS_TYPE_A));
    CHECK(lookup_a_is(&loaded, "long.com", IP_2));
    cache_free(&saved);
    cache_free(&loaded);
}

// Clients see the time left, but the entry keeps its original TTL, so prefetching knows how much of it has gone
static void test_load_keeps_original_ttl(void) {
    cache saved = cache_create(8);
    insert_a(&saved, "example.com", 300, true, IP_1, "");
    REQUIRE(cache_save(&saved) && shift_expiries(-200));

    cache loaded = cache_create(8);
    CHECK(cache_load(&loaded) == 1);
    const cache_entry *e = find_entry(&loaded, "example.com", DNS_TYPE_A);
    CHECK(e && e->ttl == 300);
    CHECK(e && roughly(e->records[0].ttl, 100));
    CHECK(e && roughly(e->expires_at - now_seconds(), 100));

    const dns_question q = make_question("example.com", DNS_TYPE_A, DNS_CLASS_IN);
    CHECK(cache_lookup_ttl_fraction_remaining(&loaded, &q) < 0.34);
    cache_free(&saved);
    cache_free(&loaded);
}

// If the clock went backwards, there would seem to be more time left than the entry ever had
static void test_load_caps_time_left_at_ttl(void) {
    cache saved = cache_create(8);
    insert_a(&saved, "example.com", 300, true, IP_1, "");
    REQUIRE(cache_save(&saved) && shift_expiries(5000));

    cache loaded = cache_create(8);
    CHECK(cache_load(&loaded) == 1);
    const cache_entry *e = find_entry(&loaded, "example.com", DNS_TYPE_A);
    CHECK(e && e->ttl == 300);
    CHECK(e && roughly(e->records[0].ttl, 300));
    CHECK(e && roughly(e->expires_at - now_seconds(), 300));
    cache_free(&saved);
    cache_free(&loaded);
}

// Entries no longer in the cache mustn't be left behind in the database
static void test_save_replaces_old_entries(void) {
    cache old = cache_create(8);
    insert_a(&old, "old.com", 300, true, IP_1, "");
    REQUIRE(cache_save(&old));

    cache new = cache_create(8);
    insert_a(&new, "new.com", 300, true, IP_2, "");
    REQUIRE(cache_save(&new));
    REQUIRE(cache_save(&new)); // Saving again mustn't duplicate anything

    cache loaded = cache_create(8);
    CHECK(cache_load(&loaded) == 1);
    CHECK(!lookup_hits(&loaded, "old.com", DNS_TYPE_A));
    CHECK(lookup_a_is(&loaded, "new.com", IP_2)); // Only matches exactly one record
    cache_free(&old);
    cache_free(&new);
    cache_free(&loaded);
}

// If an insert fails, the old entries are kept and the next save still works
static void test_failed_save_keeps_old_entries(void) {
    cache old = cache_create(8);
    insert_a(&old, "old.com", 300, true, IP_1, "");
    REQUIRE(cache_save(&old));

    REQUIRE(run_sql("CREATE TRIGGER fail BEFORE INSERT ON cache BEGIN SELECT RAISE(ABORT, 'test failure'); END;"));
    cache new = cache_create(8);
    insert_a(&new, "new.com", 300, true, IP_2, "");
    CHECK(!cache_save(&new));
    CHECK(sqlite3_get_autocommit(conn) != 0); // No transaction left open

    cache loaded = cache_create(8);
    CHECK(cache_load(&loaded) == 1);
    CHECK(lookup_a_is(&loaded, "old.com", IP_1));

    REQUIRE(run_sql("DROP TRIGGER fail;"));
    CHECK(cache_save(&new));
    cache_free(&old);
    cache_free(&new);
    cache_free(&loaded);
}

// The first run has nothing saved, which isn't an error
static void test_load_empty_loads_nothing(void) {
    REQUIRE(run_sql("DELETE FROM cache;"));
    cache c = cache_create(8);
    CHECK(cache_load(&c) == 0);
    CHECK(c.entry_count == 0);
    cache_free(&c);
}

int main(void) {
    conn = open_db(":memory:");
    if (!conn || cache_init(conn) != SQLITE_OK) return 1;

    RUN(test_create_cache);
    RUN(test_free_empties_cache);

    RUN(test_lookup_empty_cache_misses);
    RUN(test_insert_then_lookup_hits);
    RUN(test_lookup_ignores_name_case);
    RUN(test_lookup_mismatch_misses);
    RUN(test_each_rrset_cached_separately);
    RUN(test_lookup_follows_cname_chain);

    RUN(test_zero_ttl_not_cached);
    RUN(test_packet_without_records_not_cached);
    RUN(test_opt_ttl_ignored);
    RUN(test_ttl_capped_at_one_day);

    RUN(test_soa_ttl_clamped_to_minimum);
    RUN(test_nxdomain_answers_every_type);
    RUN(test_nodata_only_answers_its_type);

    RUN(test_out_of_zone_records_dropped);
    RUN(test_zone_apex_in_zone);
    RUN(test_zone_suffix_must_be_whole_labels);
    RUN(test_out_of_zone_soa_not_cached_as_negative);
    RUN(test_only_glue_additionals_cached);

    RUN(test_aa_answer_not_replaced_by_non_aa);
    RUN(test_non_aa_answer_replaced_by_aa);
    RUN(test_equal_trust_answer_replaced);
    RUN(test_glue_does_not_replace_answer);

    RUN(test_lookup_reports_prefetched);
    RUN(test_negative_lookup_reports_prefetched);
    RUN(test_replacing_entry_updates_prefetched);

    RUN(test_expiry_of_uncached_is_zero);
    RUN(test_expiry_of_cached_answer);
    RUN(test_expiry_follows_cname_chain);
    RUN(test_expiry_of_dangling_cname_is_zero);
    RUN(test_expiry_finds_nxdomain);

    RUN(test_ttl_of_uncached_is_zero);
    RUN(test_ttl_of_cached_answer);
    RUN(test_ttl_follows_cname_chain);
    RUN(test_ttl_of_dangling_cname_is_zero);

    RUN(test_grows_when_load_factor_reached);
    RUN(test_entries_found_after_resize);
    RUN(test_manual_resize_keeps_entries);

    RUN(test_save_then_load_keeps_every_record);
    RUN(test_negative_entry_round_trips);
    RUN(test_trust_and_prefetched_round_trip);
    RUN(test_empty_rdata_round_trips);
    RUN(test_load_skips_expired);
    RUN(test_load_keeps_original_ttl);
    RUN(test_load_caps_time_left_at_ttl);
    RUN(test_save_replaces_old_entries);
    RUN(test_failed_save_keeps_old_entries);
    RUN(test_load_empty_loads_nothing);

    cache_close();
    close_db();

    printf("\n%d/%d checks passed\n", checks - failures, checks);
    return failures ? 1 : 0;
}
