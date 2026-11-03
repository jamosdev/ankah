#include "ankah/admission.h"
#ifdef NDEBUG
#undef NDEBUG
#endif
#include <assert.h>
#include <string.h>

int main(void) {
    unsigned int i;
    ankah_admission_result result = {0};
    result.reason = ANKAH_ADMISSION_CRAWLER_CONCURRENCY;
    strcpy(result.ip, "192.0.2.1");
    ankah_admission_reset(1, 123);
    ankah_admission_record(&result, 429, "h2");
    ankah_admission_record(&result, 429, "h2");
    assert(ankah_admissions.sequence == 1);
    assert(ankah_admissions.counters[result.reason] == 1);
    for (i = 0; i < 256; ++i) {
        result.recorded = 0;
        ankah_admission_record(&result, 0, "tls");
    }
    assert(ankah_admissions.count == 256 && ankah_admissions.overwritten == 1);
    assert(ankah_admissions.events[0].sequence == 257);
    assert(ankah_admissions.events[0].status == 0);
    assert(strcmp(ankah_admissions.events[0].result.ip, "192.0.2.1") == 0);
    assert(ankah_admissions.started == 123);
    for (i = 0; i < 3; ++i) {
        assert(ankah_admission_rate((int)i, 1) == (ankah_admission_reason)(1 + 2 * i));
        assert(ankah_admission_rate((int)i, 2) == (ankah_admission_reason)(2 + 2 * i));
    }
    ankah_admission_reset(0, 0);
    result.recorded = 0;
    ankah_admission_record(&result, 429, "h3");
    assert(ankah_admissions.count == 0 && ankah_admissions.sequence == 0);
    assert(ankah_admissions.started == 0 && ankah_admissions.counters[result.reason] == 0);
    ankah_admission_reset(1, 456);
    assert(ankah_admissions.started == 456 && ankah_admissions.overwritten == 0);
    return 0;
}
