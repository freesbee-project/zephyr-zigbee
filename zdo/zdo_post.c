#include "zbi.h"
#include "zdo_int.h"
#include "zb_task_queue.h"

zdo_status_t zbi_nwkRequest(uint8_t primitive, const void *req, uint16_t len)
{
	zb_buf_t *b = zb_buf_allocate();

	if (b == NULL) {
		return ZDO_INSUFFICIENT_SPACE;
	}
	memcpy(b->buf, req, len);
	if (zb_PrimitivePost(ZB_Q_HIGH2NWK, primitive, b) != ZB_RET_OK) {
		(void)zb_buf_free(b);
		return ZDO_INSUFFICIENT_SPACE;
	}
	return ZDO_SUCCESS;
}
