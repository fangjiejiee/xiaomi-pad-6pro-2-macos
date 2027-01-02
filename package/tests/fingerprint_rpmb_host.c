// SPDX-License-Identifier: BSD-2-Clause-Patent
// Host test of package/FingerprintRpmb.h: which frames reach the RPMB, and when.
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "../FingerprintRpmb.h"

static uint8_t f[8][FP_RPMB_FRAME];
static void put(unsigned i, uint32_t type, uint32_t address, uint32_t blocks) {
    memset(f[i], 0, sizeof f[i]);
    f[i][504] = (uint8_t)(address >> 8); f[i][505] = (uint8_t)address;
    f[i][506] = (uint8_t)(blocks >> 8); f[i][507] = (uint8_t)blocks;
    f[i][510] = (uint8_t)(type >> 8); f[i][511] = (uint8_t)type;
}

int main(void) {
    const uint32_t sectors = 0x8000; /* 16 MiB: the address field reaches all of it */
    FpRpmbGate g = {FINGERPRINT_RPMB_ENROL, 0, 0, 0, 0, 0};

    /* Reads: the counter and data, whatever is running; nothing else may ride on a read. */
    put(0, FP_RPMB_REQ_COUNTER, 0, 0);
    assert(fp_rpmb_check_read(&g, f[0], 1, sectors) == FpRpmbPass);
    assert(fp_rpmb_check_read(&g, f[0], 2, sectors) == FpRpmbBadFrame);
    put(0, FP_RPMB_REQ_READ, 10, 0);
    assert(fp_rpmb_check_read(&g, f[0], 4, sectors) == FpRpmbPass);
    put(0, FP_RPMB_REQ_READ, 10, 3);
    assert(fp_rpmb_check_read(&g, f[0], 4, sectors) == FpRpmbBadFrame);
    put(0, FP_RPMB_REQ_READ, 2047, 2);
    assert(fp_rpmb_check_read(&g, f[0], 2, 1024) == FpRpmbBadFrame);
    for (uint32_t type = 0; type < 12; ++type) {
        put(0, type, 0, 1);
        assert((fp_rpmb_check_read(&g, f[0], 1, sectors) == FpRpmbPass) == (type == 2 || type == 4));
    }
    assert(g.writes == 0 && g.refused == 0);

    /* A write outside an enrolment is refused: starting, matching, unlocking. */
    put(0, FP_RPMB_REQ_WRITE, 10, 1);
    assert(fp_rpmb_check_write(&g, f[0], 1, 1, sectors) == FpRpmbRefused && g.refused == 1);
    g.enrolling = 1;
    assert(fp_rpmb_check_write(&g, f[0], 1, 1, sectors) == FpRpmbPass);

    /* The key is never programmed, not even by a frame behind a good one. */
    put(0, 1, 0, 0);
    assert(fp_rpmb_check_write(&g, f[0], 1, 1, sectors) == FpRpmbBadFrame);
    put(0, FP_RPMB_REQ_WRITE, 10, 2); put(1, 1, 10, 2);
    assert(fp_rpmb_check_write(&g, f[0], 2, 2, sectors) == FpRpmbBadFrame);

    /* Groups: five frames by two are 2, 2 and 1. */
    for (unsigned i = 0; i < 4; ++i) put(i, FP_RPMB_REQ_WRITE, 10 + i / 2 * 2, 2);
    put(4, FP_RPMB_REQ_WRITE, 14, 1);
    assert(fp_rpmb_check_write(&g, f[0], 5, 2, sectors) == FpRpmbPass);
    put(4, FP_RPMB_REQ_WRITE, 14, 2);
    assert(fp_rpmb_check_write(&g, f[0], 5, 2, sectors) == FpRpmbBadFrame);
    put(0, FP_RPMB_REQ_WRITE, 2048, 1);
    assert(fp_rpmb_check_write(&g, f[0], 1, 1, 1024) == FpRpmbBadFrame);
    assert(fp_rpmb_check_write(&g, f[0], 0, 1, sectors) == FpRpmbBadFrame);
    assert(fp_rpmb_check_write(&g, f[0], 1, 0, sectors) == FpRpmbBadFrame);

    /* A good answer lets the next group go; a bad one ends writing for this start. */
    put(7, FP_RPMB_RSP_WRITE, 10, 0);
    assert(fp_rpmb_wrote(&g, 0, f[7]) == 1 && !g.stopped);
    f[7][509] = 5;
    assert(fp_rpmb_wrote(&g, 0, f[7]) == 0 && g.stopped);
    put(0, FP_RPMB_REQ_WRITE, 10, 1);
    assert(fp_rpmb_check_write(&g, f[0], 1, 1, sectors) == FpRpmbStopped);
    g.stopped = 0; f[7][509] = 0;
    assert(fp_rpmb_wrote(&g, -1, f[7]) == 0 && g.stopped && g.writes == 3);

    /* fp-rpmb=0: not even an enrolment writes. */
    g = (FpRpmbGate){FINGERPRINT_RPMB_NEVER, 1, 0, 0, 0, 0};
    assert(fp_rpmb_check_write(&g, f[0], 1, 1, sectors) == FpRpmbRefused);

    /* Of the commands the daemon sends, only the two of Gatekeeper open the gate. */
    assert(fp_rpmb_km_may_write(0x21001u) && fp_rpmb_km_may_write(0x21002u));
    assert(!fp_rpmb_km_may_write(0x205u) && !fp_rpmb_km_may_write(0x200u) && !fp_rpmb_km_may_write(0x207u));
    puts("fingerprint rpmb gate: reads pass, writes only in an enrolment, no key programming");
    return 0;
}
