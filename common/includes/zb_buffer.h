/********************************************************************************************************
 * @file    zb_buffer.h
 *
 * @brief   This is the header file for zb_buffer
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
#ifndef ZB_BUFFER_H
#define ZB_BUFFER_H

#include "tl_common.h"

/*! \addtogroup buf */
/*! @{ */
#define	ZB_BUFFER_DEBUG                 0

#if ZB_BUFFER_DEBUG
#define ZB_BUFF_DBG_NUM                 16
#endif


/**
   Packet buffer
 */
//To use the in buffer as RX buffer, needs to preallocate primitive fields
#define	ZB_RXPRIMITIVEHDR               32

#define ZB_BUF_SIZE                     (160 + ZB_RXPRIMITIVEHDR)

#ifndef ZB_BUF_POOL_NUM
    #if defined(MCU_CORE_8258) || defined(MCU_CORE_8278) || \
        defined(MCU_CORE_B91) || defined(MCU_CORE_B92) || defined(MCU_CORE_TL721X) || defined(MCU_CORE_TL321X)
        #if ZB_ROUTER_ROLE
            #define ZB_BUF_POOL_NUM     36
        #else
            #define ZB_BUF_POOL_NUM     18
        #endif
    #else
        #ifdef CHIP_8269
            #define ZB_BUF_POOL_NUM     36
        #else
            #define ZB_BUF_POOL_NUM     12
        #endif
    #endif
#endif


/**
   Packet buffer header.
 */
typedef struct {
    uint8_t id;              //primitive id
    uint8_t handle;
    int8_t rssi;
    uint8_t used:1;
    uint8_t macTxFifo:1;
    uint8_t leaveRejoin:1;
    uint8_t active:1;        //only for mac command buffer
    uint8_t pending:1;       //only for endDev, if parent has pending data for me
    uint8_t rejoinStartAgain:1;
    uint8_t resvHdr:2;
} zb_buf_hdr_t;//4

typedef struct {
    uint16_t allocLine;
    uint16_t freeLine;
    uint8_t  handler;
    uint8_t  nlmeStatus;
    uint8_t  id;
    uint8_t  resv;
} zb_buf_allocInfo_t;

typedef struct zb_buf_s {
    uint8_t  buf[ZB_BUF_SIZE];
    zb_buf_hdr_t hdr;
    struct zb_buf_s *next;
    uint32_t allocCnt;
    uint32_t freeCnt;
#if ZB_BUFFER_DEBUG
    zb_buf_allocInfo_t allocInfo[ZB_BUFF_DBG_NUM];
#endif
} zb_buf_t;

typedef struct {
    zb_buf_t *head;
    uint32_t usedNum;
#if ZB_BUFFER_DEBUG
    uint32_t rsv_fill[2];
#endif
    zb_buf_t pool[ZB_BUF_POOL_NUM]; //shall be allocated at the last field in the structure of the zb_buf_pool_t
} zb_buf_pool_t;

extern uint8_t RX_ZBBUF_OFFSET;
extern uint8_t ZB_BUF_POOL_SIZE;
extern zb_buf_pool_t g_mPool;


void zb_buf_clear(zb_buf_t *p);
bool is_zb_buf(void *p);
void *zb_bufInitalloc(zb_buf_t *p, uint8_t size);

#define ZB_BUF_INITIAL_ALLOC(p, size, ptr, type)        do{ \
                                                            (ptr) = (type)zb_bufInitalloc((p), (size)); \
                                                        }while(0)

#define ZB_COPY_BUF(dst, src)                           do{ \
                                                            memcpy((dst), (src), ZB_BUF_SIZE + sizeof(zb_buf_hdr_t) - 1); \
                                                        }while(0)

/*
 * buffer(only used in zigbee stack) initialization
 *
 * */
extern void zb_BufferInit(void);
extern uint8_t *zb_phyRxBufTozbBuf(uint8_t *p);
extern uint8_t *zb_BufToPhyRxBuf(uint8_t *p);
extern uint8_t *zb_getRxBuf(void);

#define	ZB_RXBUF_TO_INBUF(p)    zb_phyRxBufTozbBuf(p)
#define	ZB_INBUF_TO_RXBUF(p)    zb_BufToPhyRxBuf(p)


#if ZB_BUFFER_DEBUG
zb_buf_t *my_zb_buf_allocate(uint16_t line);
uint8_t my_zb_buf_free(zb_buf_t *buf, uint16_t line);

#define zb_buf_allocate()       my_zb_buf_allocate(__LINE__)
#define zb_buf_free(x)          my_zb_buf_free(x, __LINE__)
#else
zb_buf_t *zb_buf_allocate();
uint8_t zb_buf_free(zb_buf_t *buf);
#endif

#define ZB_BUF_FROM_REF(ref)    (&g_mPool.pool[ref])
#define ZB_REF_FROM_BUF(p)      (p - &g_mPool.pool[0])

/*! @} */

#endif /* ZB_BUFFER_H */
