#include "rate.h"

#ifdef NDEBUG
#undef NDEBUG
#endif
#include <assert.h>
#include <stdio.h>

static rate_limit anonymous_limit, protected_limit, client_limit;
static rate_limit crawler_global_limit, crawler_client_limit;
static rate_limit tuned_limit;

static void check_crawler_budget(void) {
    const uint64_t now = UINT64_C(1000000000);
    const uint64_t half_second = UINT64_C(500000000);
    char peer[64];
    unsigned int i;

    /* Distinct callers exhaust the shared ten-request burst, even though
     * each caller still has capacity. Two tokens per second restore one
     * request after half a second. Rejections must not spend that refill. */
    for (i = 0; i < 10; ++i) {
        snprintf(peer, sizeof(peer), "crawler-%u", i);
        assert(ankah_rate_allow(&crawler_global_limit, peer, now, 10, 2, 10, 2) == 0);
    }
    assert(ankah_rate_allow(&crawler_global_limit, "next", now, 10, 2, 10, 2) == 2);
    assert(ankah_rate_allow(&crawler_global_limit, "next", now + half_second / 2,
                            10, 2, 10, 2) == 2);
    assert(ankah_rate_allow(&crawler_global_limit, "next", now + half_second,
                            10, 2, 10, 2) == 0);
    assert(ankah_rate_allow(&crawler_global_limit, "next", now + half_second,
                            10, 2, 10, 2) == 2);

    /* A single caller also has a ten-request burst and the same refill. */
    for (i = 0; i < 10; ++i)
        assert(ankah_rate_allow(&crawler_client_limit, "one", now, 10, 2, 10, 2) == 0);
    assert(ankah_rate_allow(&crawler_client_limit, "one", now, 10, 2, 10, 2) == 1);
    assert(ankah_rate_allow(&crawler_client_limit, "one", now + half_second / 2,
                            10, 2, 10, 2) == 1);
    assert(ankah_rate_allow(&crawler_client_limit, "one", now + half_second,
                            10, 2, 10, 2) == 0);
    assert(ankah_rate_allow(&crawler_client_limit, "one", now + half_second,
                            10, 2, 10, 2) == 1);

    /* Idle time cannot grow either burst beyond ten requests. */
    for (i = 0; i < 10; ++i)
        assert(ankah_rate_allow(&crawler_client_limit, "one", now + 100 * half_second,
                                10, 2, 10, 2) == 0);
    assert(ankah_rate_allow(&crawler_client_limit, "one", now + 100 * half_second,
                            10, 2, 10, 2) == 1);
    assert(ankah_rate_allow(&crawler_client_limit, "other", now + 100 * half_second,
                            10, 2, 10, 2) == 2);
}

int main(void) {
    const uint64_t now = UINT64_C(1000000000);
    char peer[64];
    unsigned int i;

    check_crawler_budget();

    /* A bounded increase restores a four-request burst, with IP isolation
     * and aggregate admission still enforced, at a fixed instant. */
    for (i = 0; i < 4; ++i)
        assert(ankah_rate_allow(&tuned_limit, "shared-ip", now, 6, 1, 4, 1) == 0);
    assert(ankah_rate_allow(&tuned_limit, "shared-ip", now, 6, 1, 4, 1) == 1);
    assert(ankah_rate_allow(&tuned_limit, "other-ip", now, 6, 1, 4, 1) == 0);
    assert(ankah_rate_allow(&tuned_limit, "other-ip", now, 6, 1, 4, 1) == 0);
    assert(ankah_rate_allow(&tuned_limit, "third-ip", now, 6, 1, 4, 1) == 2);
    assert(ankah_rate_allow(&tuned_limit, "shared-ip", now + 999999999, 6, 1, 4, 1) == 1);
    assert(ankah_rate_allow(&tuned_limit, "shared-ip", now + 1000000000, 6, 1, 4, 1) == 0);
    assert(ankah_rate_allow(&tuned_limit, "shared-ip", now + 1000000000, 6, 1, 4, 1) == 1);

    for (i = 0; i < 200; ++i) {
        snprintf(peer, sizeof(peer), "anonymous-%u", i / 40);
        assert(ankah_rate_allow(&anonymous_limit, peer, now, 200, 100, 40, 20) == 0);
    }
    assert(ankah_rate_allow(&anonymous_limit, "new", now, 200, 100, 40, 20) == 2);
    assert(ankah_rate_allow(&protected_limit, "proved", now,
                            1000, 500, 200, 100) == 0);
    assert(ankah_rate_allow(&anonymous_limit, "new", now + UINT64_C(10000000),
                            200, 100, 40, 20) == 0);
    assert(ankah_rate_allow(&anonymous_limit, "new", now + UINT64_C(10000000),
                            200, 100, 40, 20) == 2);

    for (i = 0; i < 40; ++i)
        assert(ankah_rate_allow(&client_limit, "one", now, 200, 100, 40, 20) == 0);
    assert(ankah_rate_allow(&client_limit, "one", now, 200, 100, 40, 20) == 1);
    assert(client_limit.global_tokens == 160.0);
    assert(ankah_rate_allow(&client_limit, "one", now + UINT64_C(50000000),
                            200, 100, 40, 20) == 0);
    assert(ankah_rate_allow(&client_limit, "one", now + UINT64_C(50000000),
                            200, 100, 40, 20) == 1);

    for (i = 0; i < 999; ++i) {
        snprintf(peer, sizeof(peer), "protected-%u", i / 200);
        assert(ankah_rate_allow(&protected_limit, peer, now,
                                1000, 500, 200, 100) == 0);
    }
    assert(ankah_rate_allow(&protected_limit, "extra", now,
                            1000, 500, 200, 100) == 2);
    assert(ankah_rate_allow(&protected_limit, "extra", now + UINT64_C(2000000),
                            1000, 500, 200, 100) == 0);
    return 0;
}
