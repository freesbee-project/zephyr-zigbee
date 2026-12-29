/* SOURCES: zbapi/zb_zdp_api.c
 * ROLE: router */
/* Mgmt_Permit_Joining_req to a broadcast address is also applied by the sender,
 * and both need a buffer. Success must mean that the sender applied it. */
#include "zbi.h"
#include "zdo_int.h"
#include "test.h"

zb_info_t g_zbInfo;

static int buffersLeft;
static int applied = -1;
static int sent;
static zb_buf_t probe;

zb_buf_t *zb_buf_allocate(void)
{
	return buffersLeft > 0 ? &probe : NULL;
}

uint8_t zb_buf_free(zb_buf_t *b)
{
	return SUCCESS;
}

uint8_t zb_nlmePermitJoiningRequest(uint8_t permitDuration)
{
	if (buffersLeft == 0) {
		return ZDO_INSUFFICIENT_SPACE;
	}
	buffersLeft--;
	applied = permitDuration;
	return ZDO_SUCCESS;
}

void zdo_send_req(zdo_zdp_req_t *req)
{
	/* The broadcast keeps its buffer for the repeats. */
	buffersLeft--;
	sent++;
}

static zdo_status_t permit(int buffers, uint8_t duration)
{
	uint8_t seq;

	buffersLeft = buffers;
	applied = -1;
	sent = 0;
	return zb_mgmtPermitJoinReq(0xFFFC, duration, 1, &seq, NULL);
}

int main(void)
{
	uint8_t d;

	for (d = 0; d <= 60; d += 60) { /* close and open */
		CHECK(permit(4, d) == ZDO_SUCCESS && applied == d && sent == 1);
		/* One buffer: the own change gets it; the broadcast is not sent. */
		CHECK(permit(1, d) == ZDO_INSUFFICIENT_SPACE && applied == d && sent == 0);
		CHECK(permit(0, d) == ZDO_INSUFFICIENT_SPACE && applied == -1 && sent == 0);
	}
	return t_failed != 0;
}
