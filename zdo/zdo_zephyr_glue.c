/*
 * SPDX-FileCopyrightText: Copyright The Zephyr Project Contributors
 * SPDX-License-Identifier: Apache-2.0
 */


#include <zephyr/init.h>
#include <zephyr/kernel.h>

#include "zb_common.h"
#include "zdo_api.h"
#include "af/zb_af.h"
#include "aps/aps_api.h"
#include "nwk/includes/nwk.h"
#include "zdo/zdp.h"
#include "zb_platform_internal.h"
#include <zephyr/zigbee/zb_bootstrap.h>


static const uint16_t zdo_in_clusters[] = {
	NWK_ADDR_RSP_CLID,    IEEE_ADDR_RSP_CLID, NODE_DESC_RSP_CLID,  POWER_DESC_RSP_CLID,
	SIMPLE_DESC_RSP_CLID, ACTIVE_EP_RSP_CLID, MATCH_DESC_RSP_CLID,
};

static const uint16_t zdo_out_clusters[] = {
	NWK_ADDR_REQ_CLID,    IEEE_ADDR_REQ_CLID, NODE_DESC_REQ_CLID,  POWER_DESC_REQ_CLID,
	SIMPLE_DESC_REQ_CLID, ACTIVE_EP_REQ_CLID, MATCH_DESC_REQ_CLID, DEVICE_ANNCE_CLID,
};

static const af_simple_descriptor_t zdo_simple_desc = {
	.app_profile_id = ZDO_PROFILE_ID,
	.app_dev_id = 0U,
	.endpoint = ZDO_EP,
	.app_dev_ver = 0U,
	.reserved = 0U,
	.app_in_cluster_count = ARRAY_SIZE(zdo_in_clusters),
	.app_out_cluster_count = ARRAY_SIZE(zdo_out_clusters),
	.app_in_cluster_lst = (uint16_t *)zdo_in_clusters,
	.app_out_cluster_lst = (uint16_t *)zdo_out_clusters,
};

typedef void (*zdp_func_cb_t)(void *ind);

typedef struct {
	uint16_t cluster_id;
	bool restricted;
	zdp_func_cb_t func;
} zdp_func_entry_t;

/*
 * Keep the vendor ZDP request table as the single dispatch authority.  The
 * previous Zephyr shim had a partial switch in zb_primitive_dispatch.c; it
 * omitted END_DEVICE_BIND and did not implement the vendor restricted-mode
 * or unknown-request response contract.
 */
static const zdp_func_entry_t zdp_client_func[] = {
	{NWK_ADDR_REQ_CLID, false, zdo_nwkAddrIndicate},
	{IEEE_ADDR_REQ_CLID, false, zdo_ieeeAddrIndicate},
	{NODE_DESC_REQ_CLID, false, zdo_descriptorsIndicate},
	{POWER_DESC_REQ_CLID, false, zdo_descriptorsIndicate},
	{SIMPLE_DESC_REQ_CLID, false, zdo_descriptorsIndicate},
	{ACTIVE_EP_REQ_CLID, false, zdo_activeEpIndicate},
	{MATCH_DESC_REQ_CLID, false, zdo_matchDescriptorIndicate},
#if defined(ZB_ROUTER_ROLE)
	{DEVICE_ANNCE_CLID, false, zdo_deviceAnnounceIndicate},
	{PARENT_ANNCE_CLID, false, zdo_parentAnnounceIndicate},
#endif
	{SYSTEM_SERVER_DISCOVERY_REQ_CLID, false, zdo_SysServerDiscoveryIndicate},
	{END_DEVICE_BIND_REQ_CLID, false, zdo_endDeviceBindIndicate},
	{BIND_REQ_CLID, true, zdo_bindOrUnbindIndicate},
	{UNBIND_REQ_CLID, true, zdo_bindOrUnbindIndicate},
	{MGMT_LQI_REQ_CLID, false, zdo_mgmtLqiIndicate},
	{MGMT_BIND_REQ_CLID, false, zdo_mgmtBindIndicate},
	{MGMT_LEAVE_REQ_CLID, true, zdo_mgmtLeaveIndicate},
#if defined(ZB_ROUTER_ROLE)
	{MGMT_PERMIT_JOINING_REQ_CLID, false, zdo_mgmtPermitJoinIndicate},
#endif
	{MGMT_NWK_UPDATE_REQ_CLID, false, zdo_mgmtNwkUpdateIndicate},
};

static void zdp_server_cmd_handler(void *arg)
{
	aps_data_ind_t *ind = (aps_data_ind_t *)arg;
	zdo_zdpDataInd_t *zdp_ind = (zdo_zdpDataInd_t *)arg;

#if defined(ZB_ROUTER_ROLE)
	if (ind->cluster_id == PARENT_ANNCE_RSP_CLID) {
		zdo_parentAnnounceNotify(arg);
		zb_buf_free((zb_buf_t *)arg);
		return;
	}
	if (ind->cluster_id == NWK_ADDR_RSP_CLID || ind->cluster_id == IEEE_ADDR_RSP_CLID) {
		zdo_remoteAddrNotify(arg);
	}
#endif

	/*
	 * zdp_cb_process() and the application callbacks expect the vendor-shaped
	 * zdo_zdpDataInd_t at the beginning of the same carrier. The two layouts
	 * overlap, so build it aside first.
	 */
	zdo_zdpDataInd_t tmp = {
		.zpdu = ind->asdu,
		.src_addr = ind->src_short_addr,
		.clusterId = ind->cluster_id,
		.seq_num = ind->asdu[0],
		.status = ind->asdu[1],
		.length = ind->asduLength,
	};

	memcpy(zdp_ind, &tmp, sizeof(tmp));
	zdp_cb_process(zdp_ind->seq_num, arg);
	zb_buf_free((zb_buf_t *)arg);
}

static void zdp_client_cmd_handler(void *arg)
{
	aps_data_ind_t *ind = (aps_data_ind_t *)arg;
	zdo_status_t status = ZDO_NOT_SUPPORTED;

	for (size_t i = 0; i < ARRAY_SIZE(zdp_client_func); i++) {
		if (zdp_client_func[i].cluster_id != ind->cluster_id) {
			continue;
		}

		if (zdp_client_func[i].restricted && aps_ib.aps_zdo_restricted_mode &&
		    (ind->src_short_addr != g_zbInfo.nwkNib.managerAddr ||
		     (ind->security_status & SECURITY_IN_APSLAYER) == 0U)) {
			status = ZDO_NOT_AUTHORIZED;
			break;
		}

		zdp_client_func[i].func(arg);
		return;
	}

	/*
	 * Vendor behavior: unknown requests are ignored when broadcast, otherwise
	 * answered with the matching response cluster and status. zdo_send_req()
	 * copies the payload; the indication stays ours.
	 */
	if (ind->dst_addr_mode == APS_SHORT_DSTADDR_WITHEP &&
	    ZB_NWK_IS_ADDRESS_BROADCAST(ind->dst_addr)) {
		zb_buf_free((zb_buf_t *)arg);
		return;
	}

	zdo_zdp_req_t response;
	uint8_t *payload;

	ZB_SETSTRUCTCONTENT(response, 0);
	payload = (uint8_t *)zb_bufInitalloc((zb_buf_t *)arg, 2U);
	if (payload == NULL) {
		zb_buf_free((zb_buf_t *)arg);
		return;
	}
	payload[0] = ind->asdu[0];
	payload[1] = (uint8_t)status;
	response.zdu = payload;
	response.zduLen = 2U;
	response.cluster_id = (uint16_t)(ind->cluster_id | 0x8000U);
	response.buff_addr = arg;
	response.dst_addr_mode = SHORT_ADDR_MODE;
	response.dst_nwk_addr = ind->src_short_addr;
	zdo_send_req(&response);
	zb_buf_free((zb_buf_t *)arg);
}

static void zdp_rx_data_indication(void *arg)
{
	aps_data_ind_t *ind = (aps_data_ind_t *)arg;

	if (ind->asdu == NULL || ind->asduLength < 2U) {
		zb_buf_free((zb_buf_t *)arg);
		return;
	}

	/* The application hook sees every ZDO frame before it is served. */
	zb_platform_app_zdo_rx(ind->src_short_addr, ZB_NWK_IS_ADDRESS_BROADCAST(ind->dst_addr),
			       ind->cluster_id, ind->asdu, ind->asduLength);

	if ((ind->cluster_id & BIT(15)) != 0U) {
		zdp_server_cmd_handler(arg);
	} else {
		zdp_client_cmd_handler(arg);
	}
}

static void zdo_zdp_data_indication(void *arg)
{
	zdp_rx_data_indication(arg);
}

void zdp_init(void)
{
	(void)af_endpointRegister(ZDO_EP, (af_simple_descriptor_t *)&zdo_simple_desc,
				  zdo_zdp_data_indication, NULL);
}


void zb_platform_zdo_attr_init(void)
{
#if defined(CONFIG_ZIGBEE_ED)
	zdo_cfg_attributes.config_nwk_indirectPollRate = CONFIG_ZIGBEE_ED_POLL_INTERVAL_MS;
#else
	zdo_cfg_attributes.config_nwk_indirectPollRate = 1000U;
#endif
	zdo_cfg_attributes.config_nwk_time_btwn_scans = 100U;
	
	zdo_cfg_attributes.config_nwk_scan_attempts = 1U;
	zdo_cfg_attributes.config_permit_join_duration = 0U;
	zdo_cfg_attributes.config_parent_link_retry_threshold = 3U;
	zdo_cfg_attributes.config_accept_nwk_update_pan_id = 0xFFFFU;
	zdo_cfg_attributes.config_accept_nwk_update_channel = 0xFFU;
	zdo_cfg_attributes.config_nwk_scan_duration = 5U;
}


static volatile bool zdo_router_join_latched;

void zdo_router_join_latch_set(void)
{
	zdo_router_join_latched = true;
}

void zdo_router_join_latch_clear(void)
{
	zdo_router_join_latched = false;
}

bool zdo_router_join_latch_is_set(void)
{
	return zdo_router_join_latched;
}
