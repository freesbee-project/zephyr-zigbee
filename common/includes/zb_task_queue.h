/********************************************************************************************************
 * @file    zb_task_queue.h
 *
 * @brief   This is the header file for zb_task_queue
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
#ifndef ZB_TASK_QUEUE_H
#define ZB_TASK_QUEUE_H


#define	ZB_ZBTASKQ_USERUSE_SIZE         32
#define	ZB_ZBTASKQ_STACKUSE_SIZE        16

enum {
    ZB_RET_OK,          /*!< status: success */
    ZB_RET_OVERFLOW,    /*!< status: array or buffer overflow */
};

enum {
    ZB_Q_EV_TASK = 0,
    ZB_Q_MAC2NWK,
    ZB_Q_NWK2MAC,
    ZB_Q_HIGH2NWK,
    ZB_Q_NWK2HIGH,
    ZB_Q_TYPE_MAX
};

/**
   Callback function typedef.
   Callback is function planned to execute by another function.
   Note that callback must be declared as reentrant for dscc.

   @param param - callback parameter - usually, but not always, ref to packet buf

   @return none.
 */
typedef void (*zb_callback_t)(void *arg);

typedef struct zb_task_s {
    zb_callback_t tlCb;
    void *data;
} zb_task_t;

typedef struct {
    uint8_t wptr;
    uint8_t rptr;
    uint8_t rsv[2];
    zb_task_t evt[ZB_ZBTASKQ_USERUSE_SIZE];
} zb_taskq_user_t;

typedef struct {
    zb_task_t evt[ZB_ZBTASKQ_STACKUSE_SIZE];
    uint8_t wptr;
    uint8_t rptr;
    uint8_t used;
    uint8_t resv;
} zb_taskq_stack_t;

#define	ZB_QUEUE_HAS_SPACE(wptr, rptr, size)    ((wptr - rptr) < (size))

extern uint8_t ZB_TASKQ_USERUSE_SIZE;
extern zb_taskq_user_t taskQ_user;

/**
   Initialize scheduler subsystem.
 */
void zb_sched_init(void);

void zb_TaskProcedure(void);

/**
  * @brief       get the valid task from task quenue list
  *
  * @param[in]   idx - the index of the task list
  *
  * @return      the pointer to the task list
  */
zb_task_t *zb_TaskQPop(uint8_t idx, zb_task_t *taskInfo);

/**
  * @brief       push task to task list
  *
  * @param[in]   idx - the index of the task list
  *
  * @param[in]   task - the task will be push to task list
  *
  * @return      the status
  */
uint8_t zb_TaskQPush(uint8_t idx, zb_task_t *task);

#if 0
uint8_t my_tl_zbPrimitivePost(uint8_t layerQ, uint8_t primitive, void *arg, uint32_t line, char *file);
#define zb_PrimitivePost(layerQ, primitive, arg)      my_tl_zbPrimitivePost(layerQ, primitive, arg, __LINE__, __FILE__)
#else
uint8_t zb_PrimitivePost(uint8_t layerQ, uint8_t primitive, void *arg);
#endif

/**
  * @brief       push a task to task list
  *
  * @param[in]   func - the callback of the event
  *
  * @param[in]   arg - the parameter to the callback
  *
  * @return      the status
  */
uint8_t zb_TaskPost(zb_callback_t func, void *arg);
#define	ZB_SCHEDULE_TASK        zb_TaskPost

uint8_t zb_isTaskDone(void);
uint8_t zb_UserTaskQNum(void);
void secondClockStop(void);

#endif /* ZB_TASK_QUEUE_H */
