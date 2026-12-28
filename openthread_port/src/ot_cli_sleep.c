/*
 * Sleep behaviour of the ot-cli-mtd-sleep project (OT_PORT_CLI_SLEEP,
 * components/network/thread/CMakeLists.txt): when a CLI example may put the
 * MCU to sleep, and how the UART wakes it. A product has no CLI and decides
 * this itself; this file is only for that project.
 *
 * The tickless idle task puts the MCU to sleep whenever no mask bit is set.
 * It stays awake until the node is a child, and for CLI_AWAKE_MS after boot or
 * after the last UART input. A sleeping MCU only wakes on a UART Break: send
 * one, then press Enter, before typing a command.
 */
#include "ot_sed_cfg.h" /* first: the SSED / SED values, see that file */
#include <stdbool.h>
#include <stdint.h>

#include <openthread/instance.h>
#include <openthread/thread.h>

#include "FreeRTOS.h"
#include "task.h"
#include "timers.h"

#include "hosal_lpm.h"
#include "hosal_uart.h"
#include "openthread_port.h"

#define SLEEP_MASK_DETACHED HOSAL_LOW_POWER_MASK_BIT_RVD4
#define SLEEP_MASK_CLI      HOSAL_LOW_POWER_MASK_BIT_RVD5
#define CLI_AWAKE_MS        10000
#define CLI_TASK_NAME       "console-thread"

extern hosal_uart_dev_t uartstdio;

static hosal_uart_callback_t s_uart_rx_cb;
static void* s_uart_rx_arg;
static TimerHandle_t s_cli_timer;
static TaskHandle_t s_cli_task;

/* The CLI task polls every 10 ms, which would wake the MCU 100 times a
 * second, so it is suspended while the MCU is allowed to sleep. */
static void cli_suspend_if_asleep_allowed(void) {
    uint32_t mask = 0;

    if (s_cli_task == NULL) {
        return;
    }
    taskENTER_CRITICAL();
    hosal_get_lpm_ioctrl(HOSAL_LPM_GET_MASK, &mask);
    if (!(mask & (SLEEP_MASK_DETACHED | SLEEP_MASK_CLI))) {
        vTaskSuspend(s_cli_task);
    }
    taskEXIT_CRITICAL();
}

static void cli_timeout(TimerHandle_t timer) {
    (void)timer;
    hosal_lpm_ioctrl(HOSAL_LPM_UNMASK, SLEEP_MASK_CLI);
    cli_suspend_if_asleep_allowed();
}

static int uart_rx_callback(void* p_arg) {
    BaseType_t woken = pdFALSE;
    int ret = s_uart_rx_cb ? s_uart_rx_cb(s_uart_rx_arg) : 0; /* uart_stdio stores the data */

    (void)p_arg;
    hosal_lpm_ioctrl(HOSAL_LPM_MASK, SLEEP_MASK_CLI);
    if (s_cli_task != NULL && xTaskResumeFromISR(s_cli_task) == pdTRUE) {
        woken = pdTRUE;
    }
    xTimerResetFromISR(s_cli_timer, &woken);
    portYIELD_FROM_ISR(woken);
    return ret;
}

static void on_state_changed(otChangedFlags flags, void* context) {
    if (!(flags & OT_CHANGED_THREAD_ROLE)) {
        return;
    }
    if (otThreadGetDeviceRole((otInstance*)context) == OT_DEVICE_ROLE_CHILD) {
        hosal_lpm_ioctrl(HOSAL_LPM_UNMASK, SLEEP_MASK_DETACHED);
        cli_suspend_if_asleep_allowed();
    } else {
        hosal_lpm_ioctrl(HOSAL_LPM_MASK, SLEEP_MASK_DETACHED);
        if (s_cli_task != NULL) {
            vTaskResume(s_cli_task);
        }
    }
}

/* From otrStart(), in the task that starts OpenThread and after the CLI was
 * set up: no sleep until told otherwise, the UART as the wake-up source. */
void otPortCliSleepStart(void) {
    hosal_lpm_init();
    hosal_lpm_ioctrl(HOSAL_LPM_MASK, SLEEP_MASK_DETACHED | SLEEP_MASK_CLI);
    hosal_lpm_ioctrl(HOSAL_LPM_SET_POWER_LEVEL, HOSAL_LPM_SLEEP);
    hosal_lpm_ioctrl(HOSAL_LPM_ENABLE_WAKE_UP_SOURCE, HOSAL_LOW_POWER_WAKEUP_UART0_RX);

    s_cli_task = xTaskGetHandle(CLI_TASK_NAME);
    s_cli_timer = xTimerCreate("cli_awake", pdMS_TO_TICKS(CLI_AWAKE_MS), pdFALSE, NULL, cli_timeout);
    configASSERT(s_cli_timer != NULL);

    s_uart_rx_cb = uartstdio.rx_cb;
    s_uart_rx_arg = uartstdio.p_rx_arg;
    hosal_uart_callback_set(&uartstdio, HOSAL_UART_RX_CALLBACK, uart_rx_callback, NULL);
    xTimerStart(s_cli_timer, 0);
}

/* From the OpenThread task, once the instance exists. starter: the task that
 * called otrStart(). The example leaves it in a busy loop, and a task that
 * is always ready keeps the idle task, and with it the sleep, from running:
 * it is suspended here. */
void otPortCliSleepAttach(otInstance* instance, void* starter) {
    otSetStateChangedCallback(instance, on_state_changed, instance);
    if (starter != NULL && (TaskHandle_t)starter != xTaskGetCurrentTaskHandle()) {
        vTaskSuspend((TaskHandle_t)starter);
    }
}
