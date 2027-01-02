// SPDX-License-Identifier: BSD-2-Clause-Patent
// Host test of the RPMB listener in package/FingerprintProbe.cpp, which scripts/check-fingerprint-host.py cuts out of that file: what
// reaches the store for a request of the secure world.
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <vector>
extern "C" {
#include "QcomTeeWire.h"
#include "FingerprintRpmb.h"
}
#include "listener.inc"

static struct {
    struct { void *va; } rpmbBuf;
    uint8_t *rpmbScratch;
    uint32_t rpmbSectors, rpmbRelWr;
    FpRpmbGate rpmbGate;
    struct { uint32_t qsee_res; int32_t qsee_err; } state;
} gFp;
static void flushRange(const void *, size_t) {}
static void IOLog(const char *, ...) {}
static int fpRpmbInitDevice() { return 0; }

static std::vector<uint32_t> sent;  // request type of every frame that reached the store
static uint32_t storeResult;
static int native_ufs_rpmb_scsi(const uint8_t *, uint32_t, int direction, void *buf, uint32_t bytes, uint32_t *scsi) {
    auto *p = static_cast<uint8_t *>(buf);
    *scsi = 0;
    if (direction == 1) for (uint32_t i = 0; i < bytes; i += 512) sent.push_back(fp_rpmb_be16(p + i + 510));
    else { memset(p, 0, bytes); p[510] = 3; p[509] = static_cast<uint8_t>(storeResult); }
    return 0;
}
#include "dispatch.inc"

static uint8_t shared[kFpRpmbListenerBytes], scratch[kFpRpmbListenerBytes];
static int32_t ask(uint32_t cmd, uint32_t count, uint32_t type, uint32_t rel) {
    memset(shared, 0, sizeof shared);
    qtee_rpmb_rw_req q{};
    q.cmd_id = cmd; q.num_sectors = count; q.req_buff_len = count * 512u; q.req_buff_offset = sizeof q; q.version = 1; q.rel_wr_count = rel;
    memcpy(shared, &q, sizeof q);
    for (uint32_t i = 0; i < count && i < 60; ++i) {
        uint8_t *f = shared + sizeof q + i * 512u;
        const uint32_t left = count - i / rel * rel;
        f[507] = static_cast<uint8_t>(cmd == QTEE_RPMB_CMD_READ ? count : left < rel ? left : rel);
        f[511] = static_cast<uint8_t>(type);
    }
    sent.clear();
    assert(fpHandleRpmbDispatch() == 0);
    qtee_rpmb_rw_res r{};
    memcpy(&r, shared, sizeof r);
    return r.status;
}

int main() {
    gFp.rpmbBuf.va = shared; gFp.rpmbScratch = scratch;
    gFp.rpmbSectors = 0x8000; gFp.rpmbRelWr = 32; gFp.rpmbGate.policy = FINGERPRINT_RPMB_ENROL;
    using V = std::vector<uint32_t>;
    assert(ask(QTEE_RPMB_CMD_READ, 2, 4, 1) == 0 && sent == V({4}));
    assert(ask(QTEE_RPMB_CMD_READ, 1, 1, 1) != 0 && sent.empty());       // a key frame on a read
    assert(ask(QTEE_RPMB_CMD_WRITE, 2, 3, 2) != 0 && sent.empty());      // no enrolment
    gFp.rpmbGate.enrolling = 1;
    assert(ask(QTEE_RPMB_CMD_WRITE, 2, 3, 2) == 0 && sent == V({3, 3, 5}));
    assert(ask(QTEE_RPMB_CMD_WRITE, 3, 3, 2) == 0 && sent == V({3, 3, 5, 3, 5}));
    assert(ask(QTEE_RPMB_CMD_WRITE, 1, 1, 1) != 0 && sent.empty());      // the key
    assert(ask(QTEE_RPMB_CMD_WRITE, 0x800001u, 3, 1) != 0 && sent.empty());  // a count whose bytes overflow
    assert(ask(QTEE_RPMB_CMD_READ, 0x800001u, 4, 1) != 0 && sent.empty());
    storeResult = 2;                                                     // the store says no: the secure world sees its answer
    assert(ask(QTEE_RPMB_CMD_WRITE, 3, 3, 1) == 0 && sent == V({3, 5}));
    storeResult = 0;
    assert(ask(QTEE_RPMB_CMD_WRITE, 1, 3, 1) != 0 && sent.empty());
    gFp.rpmbGate.enrolling = 0;
    assert(ask(QTEE_RPMB_CMD_READ, 1, 4, 1) == 0);
    puts("fingerprint rpmb listener: nothing but an enrolment's data writes reaches the store");
}
