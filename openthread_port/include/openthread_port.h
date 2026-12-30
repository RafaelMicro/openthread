/*
 *  Copyright (c) 2019, The OpenThread Authors.
 *  All rights reserved.
 *
 *  Redistribution and use in source and binary forms, with or without
 *  modification, are permitted provided that the following conditions are met:
 *  1. Redistributions of source code must retain the above copyright
 *     notice, this list of conditions and the following disclaimer.
 *  2. Redistributions in binary form must reproduce the above copyright
 *     notice, this list of conditions and the following disclaimer in the
 *     documentation and/or other materials provided with the distribution.
 *  3. Neither the name of the copyright holder nor the
 *     names of its contributors may be used to endorse or promote products
 *     derived from this software without specific prior written permission.
 *
 *  THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 *  AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 *  IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 *  ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE
 *  LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 *  CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 *  SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 *  INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 *  CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 *  ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 *  POSSIBILITY OF SUCH DAMAGE.
 */

/**
 * @file
 *   This file includes interface definitions for FreeRTOS.
 *
 */

#ifndef OPENTHREAD_PORT_H
#define OPENTHREAD_PORT_H

#if OT_FREERTOS_ENABLE
#include "ot_sed_cfg.h"
#include <FreeRTOS.h>
#include <portmacro.h>
#include <task.h>
#endif

#include <openthread/instance.h>
#include <stdio.h>

#include "ot_radio_band.h"

#ifdef __cplusplus
extern "C" {
#endif

#ifndef CONFIG_OPENTHREAD_TASK_SIZE
#define CONFIG_OPENTHREAD_TASK_SIZE 4096
#endif

#ifndef OT_TASK_PRIORITY
#define OT_TASK_PRIORITY configMAX_PRIORITIES - 9
#endif

#ifndef OT_UART_RX_BUFFSIZE
#define OT_UART_RX_BUFFSIZE 384
#endif

typedef enum _ot_system_event {
    OT_SYSTEM_EVENT_NONE = 0,

    OT_SYSTEM_EVENT_OT_TASKLET = 0x00000001,

    OT_SYSTEM_EVENT_ALARM_MS_EXPIRED = 0x00000002,
    OT_SYSTEM_EVENT_ALARM_US_EXPIRED = 0x00000004,
    OT_SYSTEM_EVENT_ALARM_ALL_MASK = OT_SYSTEM_EVENT_ALARM_MS_EXPIRED
                                     | OT_SYSTEM_EVENT_ALARM_US_EXPIRED,

    OT_SYSTEM_EVENT_RADIO_HOLD_END = 0x00000008, /* OT_PORT_RX_HOLD_PENDING_MS */

    OT_SYSTEM_EVENT_UART_TXR = 0x00000010,
    OT_SYSTEM_EVENT_UART_TXD = 0x00000020,
    OT_SYSTEM_EVENT_UART_RXD = 0x00000040,
    OT_SYSETM_EVENT_UART_ALL_MASK = OT_SYSTEM_EVENT_UART_TXR
                                    | OT_SYSTEM_EVENT_UART_TXD
                                    | OT_SYSTEM_EVENT_UART_RXD,

    OT_SYSTEM_EVENT_RADIO_TX_DONE_NO_ACK_REQ = 0x00000100,
    OT_SYSTEM_EVENT_RADIO_TX_ERROR = 0x00000200,
    OT_SYSTEM_EVENT_RADIO_TX_ACKED = 0x00000400,
    OT_SYSTEM_EVENT_RADIO_TX_NO_ACK = 0x00000800,
    OT_SYSTEM_EVENT_RADIO_TX_CCA_FAIL = 0x00001000,
    OT_SYSTEM_EVENT_RADIO_TX_ALL_MASK = OT_SYSTEM_EVENT_RADIO_TX_DONE_NO_ACK_REQ
                                        | OT_SYSTEM_EVENT_RADIO_TX_ERROR
                                        | OT_SYSTEM_EVENT_RADIO_TX_ACKED
                                        | OT_SYSTEM_EVENT_RADIO_TX_NO_ACK
                                        | OT_SYSTEM_EVENT_RADIO_TX_CCA_FAIL,

    OT_SYSTEM_EVENT_RADIO_RX_NO_BUFF = 0x00002000,
    OT_SYSTEM_EVENT_RADIO_RX_DONE = 0x00004000,
    OT_SYSTEM_EVENT_RADIO_RX_CRC_FAILED = 0x00008000,
    OT_SYSTEM_EVENT_RADIO_RX_ALL_MASK = OT_SYSTEM_EVENT_RADIO_RX_NO_BUFF
                                        | OT_SYSTEM_EVENT_RADIO_RX_DONE
                                        | OT_SYSTEM_EVENT_RADIO_RX_CRC_FAILED,
    OT_SYSTEM_EVENT_RADIO_ALL_MASK = OT_SYSTEM_EVENT_RADIO_TX_ALL_MASK
                                     | OT_SYSTEM_EVENT_RADIO_RX_ALL_MASK,

    OT_SYSTEM_EVENT_OTA_HANDLER = 0x00010000,
    OT_SYSTEM_EVENT_APP = 0xff000000,

    OT_SYSTEM_EVENT_ALL = 0xffffffff,
} ot_system_event_t;

extern ot_system_event_t ot_system_event_var;

/****************************************************************************/ /**
 * @brief  Init openthread tack.
 *
 * @param  None
 *
 * @return None
 *
*******************************************************************************/
void otrStackInit(void);

/****************************************************************************/ /**
 * @brief  Start OpenThread task.
 *
 * @param  None
 *
 * @return None
 *
*******************************************************************************/
void otrStart(void);

/****************************************************************************/ /**
 * @brief  Initializes user code with OpenThread related before OpenThread
 *          main event loop execution. This function is called after
 *          Openthread instance created and by OpenThread task.
 *
 * @param  None
 *
 * @return None
 *
*******************************************************************************/
void otrInitUser(otInstance* instance);

/* ot_cli_sleep.c, only with OT_PORT_CLI_SLEEP (the ot-cli-mtd-sleep project) */
void otPortCliSleepStart(void);
void otPortCliSleepAttach(otInstance* instance, void* starter);

/****************************************************************************/ /**
 * @brief  Get current OpenThread instance.
 *
 * @param  None
 *
 * @return otInstance instance
 *
*******************************************************************************/
otInstance* otrGetInstance();

/****************************************************************************/ /**
 * @brief  Handle UART task.
 *
 * @param  None
 *
 * @return None
 *
*******************************************************************************/
void ot_uartTask(ot_system_event_t sevent);

/****************************************************************************/ /**
 * @brief  A wrapper to call otPlatUartReceived.
 *
 * @param  None
 *
 * @return None
 *
*******************************************************************************/
void ot_uartReceived(uint8_t* rxbuf, uint32_t rxlen);
void ot_uartSetFd(int fd);
void ot_uartLog(const char* fmt, va_list argp);

void ot_alarmInit(void);

/* Radio clock drift compensation (ot_alarm.c, OT_PORT_RTC_PPB): ppb > 0 =
 * the radio RTC runs fast. OpenThread only sees corrected time. */
/* CSL window by the time since the last sync (OT_PORT_CSL_WINDOW_ADAPT,
 * ot_radio.c): what was done to a microsecond alarm */
typedef enum {
    OT_PORT_CSL_WINDOW_NONE,  /* not a window's, or not shorter */
    OT_PORT_CSL_WINDOW_OPEN,  /* start, moved later */
    OT_PORT_CSL_WINDOW_CLOSE, /* end, an earlier one is put before it */
} otPortCslWindowMove_t;
otPortCslWindowMove_t otPortCslWindowAlarm(uint32_t aNow, uint32_t* aFire);
void                  otPortCslWindowDone(otPortCslWindowMove_t aMove);

uint32_t otPortRtcRawToCor(uint32_t raw);
uint32_t otPortRtcCorToRaw(uint32_t cor);
uint32_t otPortRtcRawNow(void);
int32_t  otPortRtcPpbGet(void);
void     otPortRtcPpbSet(int32_t ppb);
/* The time spent in low power has its own rate: otPortRtcSleepNote() is told
 * every sleep right after the wake-up. otPortRtcSleepUs(): total time asleep
 * so far (us, wraps). */
int32_t  otPortRtcSleepPpbGet(void);
void     otPortRtcSleepPpbSet(int32_t ppb);
void     otPortRtcSleepNote(uint32_t us);
uint32_t otPortRtcSleepUs(void);

/* True while ot_radio.c runs the security step of a timed CSL IE frame; the
 * AES port then reads the radio clock before every block (see ot_radio.c). */
extern volatile bool otPortCslIeTxEncrypting;
/* the microsecond alarm OpenThread asked for last (debug, "csltime wake"):
 * its fire time, how many times SLOWTIMER1 was armed for it (an early wake-up
 * re-arms it), and whether the last arming stayed awake (no idle sleep) */
void     ot_alarmMicroDebug(uint32_t* target, uint8_t* arms, bool* last_awake);

/****************************************************************************/ /**
 * @brief  Handle alarm timer task.
 *
 * @param  None
 *
 * @return None
 *
*******************************************************************************/
void ot_alarmTask(ot_system_event_t sevent);

void ot_entropy_init(void);

/****************************************************************************/ /**
 * @brief  Init radio.
 *
 * @param  None
 *
 * @return None
 *
*******************************************************************************/
void ot_radioInit();

void ot_radio_short_addr_ctrl(uint8_t ctrl_type, uint8_t* short_addr);
void ot_radio_extend_addr_ctrl(uint8_t ctrl_type, uint8_t* extend_addr);

/****************************************************************************/ /**
 * @brief  Handle radio task.
 *
 * @param  None
 *
 * @return None
 *
*******************************************************************************/
void ot_radioTask(ot_system_event_t trxEvent);

/****************************************************************************/ /**
 * @brief  init for openthread cli command.
 *
 * @param  None
 *
 * @return None
 *
*******************************************************************************/
extern void otAppCliInit(otInstance* aInstance);

/****************************************************************************/ /**
 * @brief  init for openthread ncp command.
 *
 * @param  None
 *
 * @return None
 *
*******************************************************************************/
extern void otAppNcpInit(otInstance* aInstance);

void rf_ot_cpc_rcp_process(void);
void rf_ot_cpc_init(void);

void radio_mac_broadcast_send(otInstance* aInstance, uint8_t* data,
                              uint16_t lens);
int radio_mac_unicast_send(otInstance* aInstance, uint8_t* dst_mac_addr,
                           uint8_t* data, uint16_t lens);
void radio_mac_received_callback(void (*mac_rcb)(uint8_t* data, uint16_t lens,
                                                 int8_t rssi,
                                                 uint8_t* src_addr));

uint64_t otPlatTimeGet(void);

#define OT_CLI_UART_OUTPUT_LOCK()
#define OT_CLI_UART_OUTPUT_UNLOCK()

/****************************************************************************/ /**
 * @brief  Give semaphore to OpenThread task
 *
 * @param  None
 *
 * @return None
 *
*******************************************************************************/
void otSysEventSignalPending(void);

/****************************************************************************/ /**
 * @brief  Lock OpenThread task to acquire critical section access
 *
 * @param  None
 *
 * @return None
 *
*******************************************************************************/
void otrLock(void);

/****************************************************************************/ /**
 * @brief  Unlock OpenThread task to release critical section access
 *
 * @param  None
 *
 * @return None
 *
*******************************************************************************/
void otrUnlock(void);

/****************************************************************************/ /**
 * @brief  Macro OT_THREAD_SAFE provides a method to access OpenThread with
 * thread-safe in other tasks running context.
 *
 * ot_initUser and OpenThread callback functions already are thread-safe protected.
 *
 * Note, do NOT call return in this macro block.
 *
 * @param ...  OpenThread api call statement
 *
*******************************************************************************/
#define OT_THREAD_SAFE(...)                                                    \
    otrLock();                                                                 \
    do {                                                                       \
        __VA_ARGS__;                                                           \
    } while (0);                                                               \
    otrUnlock();

/****************************************************************************/ /**
 * @brief  Macro OT_THREAD_SAFE_RET provides a method to access OpenThread with
 * thread-safe in other tasks running context.
 *
 * ot_initUser and OpenThread callback functions already are thread-safe protected.
 *
 * Note, do NOT call return in this macro block.
 *
 * @param ret   return value
 * @param ...   OpenThread api call statement
 *
*******************************************************************************/
#define OT_THREAD_SAFE_RET(ret, ...)                                           \
    do {                                                                       \
        otrLock();                                                             \
        (ret) = __VA_ARGS__;                                                   \
        otrUnlock();                                                           \
    } while (0)

#define OT_ENTER_CRITICAL()     taskENTER_CRITICAL()
#define OT_ENTER_CRITICAL_ISR() taskENTER_CRITICAL_FROM_ISR()
#define OT_EXIT_CRITICAL()      taskEXIT_CRITICAL()
#define OT_EXIT_CRITICAL_ISR(x) taskEXIT_CRITICAL_FROM_ISR(x)

#define OT_NOTIFY_ISR(ebit)                                                    \
    (ot_system_event_var |= ebit);                                             \
    otSysEventSignalPending()
#define OT_NOTIFY(ebit)                                                        \
    OT_ENTER_CRITICAL();                                                       \
    ot_system_event_var |= ebit;                                               \
    OT_EXIT_CRITICAL();                                                        \
    otSysEventSignalPending()
#define OT_GET_NOTIFY(ebit)                                                    \
    OT_ENTER_CRITICAL();                                                       \
    ebit = ot_system_event_var;                                                \
    ot_system_event_var = OT_SYSTEM_EVENT_NONE;                                \
    OT_EXIT_CRITICAL()

/****************************************************************************/ /**
 * @brief  An weak function explore to application layer to execute some application code.
 *          Note,
 *              1, this function is running in openthread main task, it is thread safed and
 *              it doesn't need OT_THREAD_SAFE/OT_THREAD_SAFE_RET protection.
 *              2, as it running with main task event let and radio/timer driver,
 *                  this function should be implemented very light without too
 *                  much execution time cost and delay or pending. And also do NOT
 *                  suspend and stop this task.
 *                  heavy execution or any delay or pending for some state transition should be
 *                  executed in another task.
 *
 * @param  sevent, event bit called by OT_APP_NOTIFY_ISR/OT_APP_NOTIFY from application code
 *
 * @return None
 *
*******************************************************************************/
void otrAppProcess(ot_system_event_t sevent);

/****************************************************************************/ /**
 * @brief  An interface to application to invoke openthread task to execute otrAppProcess,
 *          which is used to call in application interrupt context.
 *
 * @param  ebit, event bit for otrAppProcess.
 *              please reference to OT_SYSTEM_EVENT_APP for valid bits.
 *
 * @return None
 *
*******************************************************************************/
#define OT_APP_NOTIFY_ISR(ebit)                                                \
    (ot_system_event_var |= ((ot_system_event_t)ebit & OT_SYSTEM_EVENT_APP));  \
    otSysEventSignalPending()

/****************************************************************************/ /**
 * @brief  An interface to application to invoke openthread task to execute otrAppProcess,
 *          which is used to call in application task context.
 *
 * @param  ebit, event bit for otrAppProcess.
 *              please reference to OT_SYSTEM_EVENT_APP for valid bits.
 *
 * @return None
 *
*******************************************************************************/
#define OT_APP_NOTIFY(ebit)                                                    \
    OT_ENTER_CRITICAL();                                                       \
    ot_system_event_var |= ((ot_system_event_t)ebit & OT_SYSTEM_EVENT_APP);    \
    OT_EXIT_CRITICAL();                                                        \
    otSysEventSignalPending()

#ifdef __cplusplus
}
#endif

#endif // OPENTHREAD_PORT_H
