/* SOURCES: zdo/zdp_server.c
 * ROLE: router */
/* Simple_Desc_rsp carries a descriptor of up to 33 clusters. */
#include "zbi.h"
#include "zdo_int.h"
#include "zb_buffer.h"
#include "test.h"

zb_info_t g_zbInfo;
bool NWK_HEADER_SRC_IEEE_INCLUDE;
static uint8_t rsp[128];
static uint8_t rspLen;

static uint16_t clusters[255];
static af_simple_descriptor_t app = {0x0104, 0x0100, 1, 0, 1, 0, 0, clusters, clusters};

af_simple_descriptor_t *af_simpleDescGet(uint8_t ep)
{
	return ep == 1 ? &app : NULL;
}

uint8_t zb_buf_free(zb_buf_t *b)
{
	return SUCCESS;
}

bool zdp_frameSend(uint16_t dst, uint16_t cluster, const uint8_t *payload, uint8_t len)
{
	CHECK(len <= sizeof rsp);
	memcpy(rsp, payload, len);
	rspLen = len;
	return TRUE;
}

static void request(uint8_t in, uint8_t out)
{
	static zb_buf_t buf;
	static uint8_t a[] = {7, 0x34, 0x12, 1};
	aps_data_ind_t ind;

	app.app_in_cluster_count = in;
	app.app_out_cluster_count = out;
	memset(&ind, 0, sizeof ind);
	ind.asdu = a;
	ind.asduLength = sizeof a;
	ind.cluster_id = SIMPLE_DESC_REQ_CLID;
	ind.dst_addr = 0x1234;
	ind.src_short_addr = 0x0001;
	memcpy(buf.buf, &ind, sizeof ind);
	rspLen = 0;
	zdo_descriptorsIndicate(&buf);
}

/* TSN, status, address, length, then the descriptor: 8 octets and the
 * clusters. */
static bool answered(uint8_t in, uint8_t out)
{
	unsigned int size = 8u + 2u * (in + out);

	request(in, out);
	return rsp[1] == ZDO_SUCCESS && rsp[4] == size && rspLen == 5u + size;
}

static bool refused(uint8_t in, uint8_t out)
{
	request(in, out);
	return rsp[1] == ZDO_INSUFFICIENT_SPACE && rsp[4] == 0 && rspLen == 5;
}

int main(void)
{
	g_zbNIB.nwkAddr = 0x1234;

	CHECK(answered(10, 10));
	CHECK(answered(20, 13));
	CHECK(refused(20, 14));
	/* Sizes past 255 octets do not wrap round to an accepted one. */
	CHECK(refused(100, 28));
	/* The source IEEE address in the NWK header leaves less room. */
	NWK_HEADER_SRC_IEEE_INCLUDE = TRUE;
	CHECK(answered(15, 15));
	CHECK(refused(20, 11));
	return t_failed != 0;
}
