/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* What the fingerprint driver lets through to the UFS RPMB, the replay-protected store that Android's Gatekeeper and Keymaster use
 * as well. The secure world builds and signs every frame; the kernel only carries them, so it can refuse one but not change one.
 *
 * Reads pass. A write passes only while a Gatekeeper command of an enrolment is running (FINGERPRINT_RPMB_ENROL), and only as an
 * authenticated data write: a frame that programs the key is never sent. After a write that failed, none is sent until the next start.
 * The frame rules are those of the RPMB provider of yzddmr6/xiaomipad-6pro-mainline, which runs on this tablet under Linux.
 * Host test: package/tests/fingerprint_rpmb_host.c. */
#ifndef FINGERPRINT_RPMB_H
#define FINGERPRINT_RPMB_H
#include <stdint.h>

#define FP_RPMB_FRAME        512u
#define FP_RPMB_REQ_COUNTER  2u
#define FP_RPMB_REQ_WRITE    3u
#define FP_RPMB_REQ_READ     4u
#define FP_RPMB_RSP_WRITE    0x0300u

/* Boot argument fp-rpmb. */
enum { FINGERPRINT_RPMB_NEVER = 0, FINGERPRINT_RPMB_ENROL = 1 };

enum {
    FpRpmbPass = 0,
    FpRpmbBadFrame = -30,  /* not a frame that this kind of request may hold */
    FpRpmbRefused = -31,   /* a write outside an enrolment, or with fp-rpmb=0 */
    FpRpmbStopped = -32,   /* an earlier write failed in this start */
};

typedef struct {
    uint32_t policy;      /* FINGERPRINT_RPMB_* */
    uint32_t enrolling;   /* a Gatekeeper command is running */
    uint32_t stopped;     /* a write failed */
    uint32_t reads, writes, refused;
} FpRpmbGate;

static inline uint32_t fp_rpmb_be16(const uint8_t *p) { return (uint32_t)p[0] << 8 | p[1]; }

/* Keymaster commands that write: Gatekeeper enrol, and Gatekeeper verify, which keeps its count of failures there. */
static inline int fp_rpmb_km_may_write(uint32_t cmd) { return cmd == 0x21001u || cmd == 0x21002u; }

/* `blocks` (256 bytes each) from `frame`'s address on must lie inside the store. */
static inline int fp_rpmb_in_range(const uint8_t *frame, uint32_t blocks, uint32_t sectors512)
{
    return (uint64_t)fp_rpmb_be16(frame + 504) + blocks <= (uint64_t)sectors512 * 2u;
}

static inline int fp_rpmb_check_read(FpRpmbGate *g, const uint8_t *frame, uint32_t count, uint32_t sectors512)
{
    const uint32_t type = fp_rpmb_be16(frame + 510), blocks = fp_rpmb_be16(frame + 506);
    if (type == FP_RPMB_REQ_COUNTER ? count != 1u
        : type != FP_RPMB_REQ_READ || (blocks && blocks != count) || !fp_rpmb_in_range(frame, count, sectors512))
        return FpRpmbBadFrame;
    g->reads++;
    return FpRpmbPass;
}

/* All `count` frames of a write request, which goes out in groups of `group` frames. Nothing is sent unless all of them pass. */
static inline int fp_rpmb_check_write(FpRpmbGate *g, const uint8_t *frames, uint32_t count, uint32_t group, uint32_t sectors512)
{
    int rc = FpRpmbPass;
    if (g->policy != FINGERPRINT_RPMB_ENROL || !g->enrolling) rc = FpRpmbRefused;
    else if (g->stopped) rc = FpRpmbStopped;
    else if (!count || !group) rc = FpRpmbBadFrame;
    for (uint32_t i = 0; rc == FpRpmbPass && i < count; ++i) {
        const uint8_t *frame = frames + (uint64_t)i * FP_RPMB_FRAME;
        const uint32_t left = count - i / group * group, blocks = left < group ? left : group;
        if (fp_rpmb_be16(frame + 510) != FP_RPMB_REQ_WRITE || fp_rpmb_be16(frame + 506) != blocks ||
            !fp_rpmb_in_range(frame, blocks, sectors512)) rc = FpRpmbBadFrame;
    }
    if (rc != FpRpmbPass) g->refused++;
    return rc;
}

/* After each group: `transport` is the result of sending it, `reply` the store's answer. Returns 1 if the next group may go out. */
static inline int fp_rpmb_wrote(FpRpmbGate *g, int transport, const uint8_t *reply)
{
    g->writes++;
    if (!transport && fp_rpmb_be16(reply + 510) == FP_RPMB_RSP_WRITE && fp_rpmb_be16(reply + 508) == 0) return 1;
    g->stopped = 1;
    return 0;
}
#endif
