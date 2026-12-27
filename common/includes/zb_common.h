/********************************************************************************************************
 * @file    zb_common.h
 *
 * @brief   This is the header file for zb_common
 *
 * @author  Zigbee Group
 * @date    2021
 *
 * @par     Copyright (c) 2021, Telink Semiconductor (Shanghai) Co., Ltd. ("TELINK")
 *          All rights reserved.
 *
 *          Licensed under the Apache License, Version 2.0 (the "License");
 *          you may not use this file except in compliance with the License.
 *          You may obtain a copy of the License at
 *
 *              http://www.apache.org/licenses/LICENSE-2.0
 *
 *          Unless required by applicable law or agreed to in writing, software
 *          distributed under the License is distributed on an "AS IS" BASIS,
 *          WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *          See the License for the specific language governing permissions and
 *          limitations under the License.
 *
 *******************************************************************************************************/
#ifndef ZB_COMMON_H
#define ZB_COMMON_H

/**********************************************************************
 * INCLUDES
 */
#include "tl_common.h"

#include <zephyr/zigbee/zb_config.h>
#include "zb_list.h"
#include "zb_buffer.h"
#include "zb_task_queue.h"

#include "../../ss/security_service.h"
#include "../../mac/includes/mac_phy.h"
#include "../../mac/includes/mac_trx_api.h"
#include "../../mac/includes/tl_zb_mac.h"
#include "../../mac/includes/tl_zb_mac_pib.h"
#include "../../nwk/includes/nwk_addr_map.h"
#include "../../nwk/includes/nwk_neighbor.h"
#include "../../nwk/includes/nwk.h"
#include "../../nwk/includes/nwk_nib.h"
#include "../../nwk/includes/nwk_ctx.h"
#include "../../aps/aps_api.h"
#include "../../af/zb_af.h"
#include "../../zdo/zdp.h"
#include "../../zdo/zdo_api.h"
#include "../../zbapi/zb_api.h"
#include "../../bdb/includes/bdb.h"
#include "../../zcl/zll_commissioning/zcl_touchlink_attr.h"
#include "../../gp/cGP_stub.h"
#include "../../gp/dGP_stub.h"

/**********************************************************************
 * TYPEDEFS
 */
//for .bin map
#if 0
#define _CODE_MAC_ __attribute__((section(".sect_mac")))
#define _CODE_NWK_ __attribute__((section(".sect_nwk")))
#define _CODE_APS_ __attribute__((section(".sect_aps")))
#define _CODE_AF_  __attribute__((section(".sect_af")))
#define _CODE_ZDO_ __attribute__((section(".sect_zdo")))
#define _CODE_SS_  __attribute__((section(".sect_ss")))
#define _CODE_BDB_ __attribute__((section(".sect_bdb")))
#define _CODE_ZCL_ __attribute__((section(".sect_zcl")))
#else
#define _CODE_MAC_
#define _CODE_NWK_
#define _CODE_APS_
#define _CODE_AF_
#define _CODE_ZDO_
#define _CODE_SS_
#define _CODE_BDB_
#define _CODE_ZCL_
#endif

/*
   functions return type.
   In general, function can return OK, BLOCKED or some error. Errors
   are negative.
   Error can be "generic" or some additional error code.
*/
enum {
    /* Most common return types: ok, generic error, BLOCKED, thread exit indication. */
    RET_OK = 0,
    RET_ERROR,
    RET_BLOCKED,
    RET_EXIT,
    RET_BUSY,
    RET_EOF,
    RET_OUT_OF_RANGE,
    RET_EMPTY,
    RET_CANCELLED,
    RET_PENDING,
    RET_NO_MEMORY,
    RET_INVALID_PARAMETER,
    RET_OPERATION_FAILED,
    RET_BUFFER_TOO_SMALL,
    RET_END_OF_LIST,
    RET_ALREADY_EXISTS,
    RET_NOT_FOUND, //0x10
    RET_OVERFLOW,
    RET_TIMEOUT,
    RET_NOT_IMPLEMENTED,
    RET_NO_RESOURCES,
    RET_UNINITIALIZED,
    RET_NO_SERVER,
    RET_INVALID_STATE,
    RET_DOES_NOT_EXIST,
    RET_CONNECTION_FAILED,
    RET_CONNECTION_LOST,
    RET_CANCELLED_BY_USER,
    RET_UNAUTHORIZED,
    RET_CONFLICT,
    RET_COULD_NOT_OPEN_FILE,
    RET_NO_MATCH,
    RET_PROTOCOL_ERROR, //0x20
    RET_VERSION,
    RET_MALFORMED_ADDRESS,
    RET_COULD_NOT_READ_FILE,
    RET_FILE_NOT_FOUND,
    RET_DIRECTORY_NOT_FOUND,
    RET_CONVERSION_ERROR,
    RET_INCOMPATIBLE_TYPES,
    RET_INCOMPATIBLE_TYPES_IN_COMPARE,
    RET_INCOMPATIBLE_TYPES_IN_ASSIGNMENT,
    RET_INCOMPATIBLE_TYPES_IN_EXPRESSION,
    RET_ILLEGAL_COMPARE_OPERATION,
    RET_FILE_CORRUPTED,
    RET_PAGE_NOT_FOUND,
    RET_FILE_WRITE_ERROR,
    RET_FILE_READ_ERROR,
    RET_FILE_PARTIAL_WRITE, //0x30
    RET_TOO_MANY_OPEN_FILES,
    RET_ILLEGAL_REQUEST,
    RET_INVALID_BINDING,
    RET_INVALID_GROUP,
    RET_TABLE_FULL,
    RET_NO_ACK,
    RET_ACK_OK,
    RET_NO_BOUND_DEVICE, //0x38
    RET_BUF_FULL
};

enum {
    START_VAR_ID = 0,
    MAC_PIB_ID,
    NWK_NIB_ID,
    APS_AIB_ID,
    ZDO_HANDLE_ID,
    PIB_NUM,
};

enum {
    ADDR_MAP_ID = 0,
    ADDR_MAP_CTRL_ID,
    NWK_NEIGHBOR_ID,
    NWK_NEIGHBOR_CTRL_ID,
    APS_BINDING_ID,
    APS_BINDING_CTRL_ID,
    APS_GROUP_ID,
    APS_GROUP_CTRL_ID,
    TAB_NUM,
};

enum {
    REJOIN_INSECURITY,
    REJOIN_SECURITY
};

#define	ZB_PROFILE_ID                        1
#define	ZB_RETURN_INVALID                       0xff

//all channels: 11 ~ 26
#define ZB_TRANSCEIVER_ALL_CHANNELS_MASK        0x07FFF800 /* 0000.0111 1111.1111 1111.1000 0000.0000 */

#define ZB_BEACON_INTERVAL_USEC                 15360 /* in microseconds */

#define	ZB_SUPERFRAMETIME_TO_US(n)              (n * ZB_BEACON_INTERVAL_USEC)
#define	ZB_TIMEUS_TO_SUPEFRAMETIME(t)           (t / ZB_BEACON_INTERVAL_USEC)

/**
  Convert time from beacon intervals to millisecinds

  Try to not cause overflow in 16-bit arithmetic (with some precision lost...)
*/
#define ZB_TIME_BEACON_INTERVAL_TO_MSEC(t)      (ZB_BEACON_INTERVAL_USEC / 100 * (t) / 10)

/**
  Convert time from millisecinds to beacon intervals

  Try to not cause overflow in 16-bit arithmetic (with some precision lost...)
*/
#define ZB_MILLISECONDS_TO_BEACON_INTERVAL(ms)  (((10l * (ms) + 3) / (ZB_BEACON_INTERVAL_USEC / 100)))

/**
 One second timeout
*/
#define ZB_TIME_ONE_SECOND                      ZB_MILLISECONDS_TO_BEACON_INTERVAL(1000)

/**
   Return 1 if the number is a power of 2, works only if x > 0
 */
#define MAGIC_IS_POWER_OF_TWO(x)                ( ((x) & ((x) - 1)) == 0 )

//APS
#define	APS_ACK_WAIT_DURATION                   (3 * ZB_TIME_ONE_SECOND)

#define	APS_POLL_AFTER_REQ_TMO                  10


#define SHORT_ADDR_LEN                          2 //!< Network/short address length
#define EXT_ADDR_LEN                            8 //!< Extended/long/IEEE address length
#define SRC_ID_LEN                              4
#define SEC_KEY_LEN                             16

#define	ZB_SETSTRUCTCONTENT(s, v)               (memset((uint8_t *)&s, v, sizeof(s)))

#define	COPY_U16TOBUFFER(buf, data)             do{ \
                                                    ((((uint8_t *)buf)[0]) = ((uint8_t)data)); \
                                                    ((((uint8_t *)buf)[1]) = ((uint8_t)(data >> 8))); \
                                                }while(0)

#define	COPY_BUFFERTOU16(data, buf)             do{ \
                                                    (data) = (buf)[0] + ((buf)[1] << 8); \
                                                }while(0)

#define	COPY_U32TOBUFFER(buf, data)             do{ \
                                                    ((((uint8_t *)buf)[0]) = ((uint8_t)data)); \
                                                    ((((uint8_t *)buf)[1]) = ((uint8_t)(data >> 8))); \
                                                    ((((uint8_t *)buf)[2]) = ((uint8_t)(data >> 16))); \
                                                    ((((uint8_t *)buf)[3]) = ((uint8_t)(data >> 24))); \
                                                }while(0)

#define	COPY_U24TOBUFFER(buf, data)             do{ \
                                                    ((((uint8_t *)buf)[0]) = ((uint8_t)data)); \
                                                    ((((uint8_t *)buf)[1]) = ((uint8_t)(data >> 8))); \
                                                    ((((uint8_t *)buf)[2]) = ((uint8_t)(data >> 16))); \
                                                }while(0)

#define	COPY_BUFFERTOU16_BE(data, buf)          do{ \
                                                    (data) = (buf)[1] + ((buf)[0] << 8); \
                                                }while(0)

#define	COPY_U16TOBUFFER_BE(buf, data)          do{ \
                                                    ((((uint8_t *)buf)[0]) = ((uint8_t)(data >> 8))); \
                                                    ((((uint8_t *)buf)[1]) = ((uint8_t)data)); \
                                                }while(0)

#define	COPY_BUFFERTOU32_BE(data, buf)          do{ \
                                                    (data) = ((buf)[0] << 24) + ((buf)[1] << 16) \
                                                           + ((buf)[2] << 8) + ((buf)[3]); \
                                                }while(0)

#define	COPY_U32TOBUFFER_BE(buf, data)          do{ \
                                                    ((((uint8_t *)buf)[0]) = ((uint8_t)(data >> 24))); \
                                                    ((((uint8_t *)buf)[1]) = ((uint8_t)(data >> 16))); \
                                                    ((((uint8_t *)buf)[2]) = ((uint8_t)(data >> 8))); \
                                                    ((((uint8_t *)buf)[3]) = ((uint8_t)data)); \
                                                }while(0)

#define ZB_IS_16BYTE_SECURITY_KEY_ZERO(key)     (!memcmp((key), g_null_securityKey, SEC_KEY_LEN))
#define ZB_IS_64BIT_ADDR_ZERO(addr)             (!memcmp((addr), g_zero_addr, EXT_ADDR_LEN))
#define ZB_IS_64BIT_ADDR_INVALID(addr)          (!memcmp((addr), g_invalid_addr, EXT_ADDR_LEN))
#define ZB_64BIT_ADDR_ZERO(addr)                (memset((addr), 0, EXT_ADDR_LEN))
#define ZB_64BIT_ADDR_COPY(dst, src)            (memcpy(dst, src, EXT_ADDR_LEN))
#define ZB_64BIT_ADDR_CMP(one, two)             ((bool)!memcmp((one), (two), EXT_ADDR_LEN))

#define ZB_EXTPANID_IS_ZERO                     ZB_IS_64BIT_ADDR_ZERO
#define ZB_EXTPANID_ZERO                        ZB_64BIT_ADDR_ZERO
#define ZB_EXTPANID_COPY                        ZB_64BIT_ADDR_COPY
#define ZB_EXTPANID_CMP                         ZB_64BIT_ADDR_CMP

#define ZB_IEEE_ADDR_IS_ZERO                    ZB_IS_64BIT_ADDR_ZERO
#define ZB_IEEE_ADDR_IS_INVALID                 ZB_IS_64BIT_ADDR_INVALID
#define ZB_IEEE_ADDR_ZERO                       ZB_64BIT_ADDR_ZERO
#define	ZB_IEEE_ADDR_INVALID(addr)              ZB_64BIT_ADDR_COPY(addr, g_invalid_addr)
#define ZB_IEEE_ADDR_COPY                       ZB_64BIT_ADDR_COPY
#define ZB_IEEE_ADDR_CMP                        ZB_64BIT_ADDR_CMP

#define ZB_SEC_KEY_IS_NULL                      ZB_IS_16BYTE_SECURITY_KEY_ZERO

#define ZB_MAC_FRAME_HEADER                     (9 + 2)
#define ZB_NWK_FRAME_HEADER                     (8 + NWK_MAX_SOURCE_ROUTE * 2 + 14 + 4)
#define ZB_APS_FRAME_HEADER                     10

/*typedef struct {
    uint8_t altPanCoord:1;
    uint8_t devType:1;
    uint8_t powerSrc:1;
    uint8_t rcvOnWhenIdle:1;
    uint8_t reserved:2;
    uint8_t secuCapability:1;
    uint8_t allocAddr:1;
} capability_info_t;*/

#define	MAC_CAP_ALTPANCOORD     BIT(0)
#define	MAC_CAP_DEVTYPE         BIT(1)
#define	MAC_CAP_POWERSRC        BIT(2)
#define	MAC_CAP_RXONIDLE        BIT(3)
#define	MAC_CAP_SECURITYCAP     BIT(6)
#define	MAC_CAP_ALLOCADDR       BIT(7)

typedef struct {
    zb_mac_pib_t macPib; //76B
    nwk_nib_t nwkNib; //60B
    touchlink_attr_t touchlinkAttr; //8B
    bdb_attr_t bdbAttr; //48B
} zb_info_t;

extern zb_info_t g_zbInfo;


#define g_zbMacPib              g_zbInfo.macPib
#define g_zbNIB                 g_zbInfo.nwkNib
#define g_touchlinkAttr         g_zbInfo.touchlinkAttr
#define g_bdbAttrs              g_zbInfo.bdbAttr

/* Default settings. */
extern const zb_mac_pib_t macPibDefault;
extern const nwk_nib_t nwkNibDefault;
extern const zdo_attrCfg_t zdoCfgAttrDefault;

extern const addrExt_t g_zero_addr;
extern const addrExt_t g_invalid_addr;
extern const uint8_t g_null_securityKey[];
extern const uint8_t nwkKeyDefault[];
extern const uint8_t tcLinkKeyCentralDefault[];         /* default global tc link key */
extern const uint8_t linkKeyDistributedCertification[]; /* Certification distribute link key */
extern const uint8_t linkKeyDistributedMaster[];
extern const uint8_t touchLinkKeyCertification[];       /* Certification touch-link key */
extern const uint8_t touchLinkKeyMaster[];


/* diagnostics for stack */
typedef struct {
    uint16_t numberOfResets;
    uint16_t persistentMemoryWrites;

    uint32_t macRxCrcFail;
    uint32_t macTxCcaFail;
    uint32_t macRxBcast;
    uint32_t macTxBcast;
    uint32_t macRxUcast;
    uint32_t macTxUcast;
    uint16_t macTxUcastRetry;
    uint16_t macTxUcastFail;

    uint16_t nwkTxCnt;
    uint16_t nwkTxEnDecryptFail;

    uint16_t apsRxBcast;
    uint16_t apsTxBcast;
    uint16_t apsRxUcast;
    uint16_t apsTxUcastSuccess;
    uint16_t apsTxUcastRetry;
    uint16_t apsTxUcastFail;

    uint16_t routeDiscInitiated;
    uint16_t neighborAdded;
    uint16_t neighborRemoved;
    uint16_t neighborStale;
    uint16_t joinIndication;
    uint16_t childMoved;

    uint32_t panIdConflictCheck;

    uint16_t nwkFCFailure;
    uint16_t apsFCFailure;
    uint16_t apsUnauthorizedKey;
    uint16_t nwkDecryptFailures;
    uint16_t apsDecryptFailures;
    uint16_t packetBufferAllocateFailures;
    uint16_t relayedUcast;
    uint16_t phytoMACqueuelimitreached;
    uint16_t packetValidateDropCount;

    uint8_t lastMessageLQI;
    int8_t lastMessageRSSI;
    uint8_t macTxIrqTimeoutCnt;
    uint8_t macTxIrqCnt;
    uint8_t macRxIrqCnt;
    uint8_t phyLengthError;
    uint8_t panIdConflict;
    uint8_t panIdModified;
    uint8_t nwkAddrConflict;
} sys_diagnostics_t;

extern sys_diagnostics_t g_sysDiags;


#define zb_random()     ((uint16_t)drv_u32Rand())
#define ZB_RANDOM()     zb_random()

uint8_t zb_info_load(void);
void zb_info_save(void *arg);

void zb_reset(void);
void zb_init(void);

void os_init(uint8_t isRetention);

bool zb_stackBusy(void);

#if ZB_ROUTER_ROLE
uint32_t brcTransRecordTblSizeGet(void);
nwk_brcTransRecordEntry_t *brcTransRecordEntryGet(uint8_t idx);
#endif
uint32_t zbBufferSizeGet(void);
uint32_t neighborTblSizeGet(void);
uint32_t addrMapTblSizeGet(void);
aps_binding_entry_t *bindTblEntryGet(void);

#include "zb_stack_ext.h"

#endif /* ZB_COMMON_H */
