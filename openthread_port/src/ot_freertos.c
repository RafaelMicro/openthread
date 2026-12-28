
#include "ot_sed_cfg.h" /* first: the SSED / SED values, see that file */
#include <assert.h>
#include <errno.h>
#include <stdio.h>

#include <FreeRTOS.h>
#include <semphr.h>
#include <task.h>
// #include <openthread-core-config.h>
#include <openthread/cli.h>
#include <openthread/diag.h>
#include <openthread/ncp.h>
#include <openthread/tasklet.h>

// #include "mbedtls/platform.h"
#include "openthread_port.h"

// #include <mbedtls/platform.h>

#include "log.h"

ot_system_event_t ot_system_event_var = OT_SYSTEM_EVENT_NONE;
static SemaphoreHandle_t ot_extLock = NULL;
static otInstance* ot_instance = NULL;
static TaskHandle_t ot_taskHandle = NULL;
#if defined(OT_PORT_CLI_SLEEP) && (OT_PORT_CLI_SLEEP == 1)
static TaskHandle_t ot_starterTask = NULL; /* the task that called otrStart() */
#endif

static StaticQueue_t stackLock;

// static StaticTask_t ot_task;

// static StackType_t ot_stackTask_stack[OT_TASK_SIZE];


__attribute__((weak)) void otrAppProcess(ot_system_event_t sevent) {}

void otTaskletsSignalPending(otInstance* aInstance) {
    if (aInstance) {
        OT_NOTIFY(OT_SYSTEM_EVENT_OT_TASKLET);
    }
}

otInstance* otrGetInstance() { return ot_instance; }

void otSysProcessDrivers(otInstance* aInstance) {
    ot_system_event_t sevent = OT_SYSTEM_EVENT_NONE;

    OT_GET_NOTIFY(sevent);
    ot_alarmTask(sevent);
#ifndef CONFIG_OT_RCP_EZMESH
    otrAppProcess(sevent);
#endif
    ot_uartTask(sevent);
    ot_radioTask(sevent);
}

void otSysEventSignalPending(void) {
    if (xPortIsInsideInterrupt()) {
        BaseType_t pxHigherPriorityTaskWoken = pdFALSE;
        vTaskNotifyGiveFromISR(ot_taskHandle, &pxHigherPriorityTaskWoken);
        /* without this the OT task only runs at the next tick (up to 1 ms) */
        portYIELD_FROM_ISR(pxHigherPriorityTaskWoken);
    } else {
        xTaskNotifyGive(ot_taskHandle);
    }
}

void otrLock(void) {
    if (ot_extLock) {
        xSemaphoreTake(ot_extLock, portMAX_DELAY);
    }
}

void otrUnlock(void) {
    if (ot_extLock) {
        xSemaphoreGive(ot_extLock);
    }
}

void otrStackInit(void) {
    ot_instance = otInstanceInitSingle();
    assert(ot_instance);
}

extern void rf_ot_cpc_rcp_process(void);

static void otrStackTask(void* aContext) {
    /** This task is an example to handle both main event loop of openthread task lets and 
     * hardware drivers for openthread, such as radio, alarm timer and also uart shell.
     * Customer can implement own task for both of two these missions with other privoded APIs.  */

    OT_THREAD_SAFE(ot_entropy_init();
                   ot_alarmInit(); ot_radioInit(); otrStackInit();
#if OPENTHREAD_ENABLE_DIAG
                   otDiagInit(ot_instance);
#endif
                   otrInitUser(ot_instance);
#ifdef CONFIG_OT_RCP_EZMESH
                   rf_ot_cpc_init();
#endif
    );
#if defined(OT_PORT_CLI_SLEEP) && (OT_PORT_CLI_SLEEP == 1)
    otPortCliSleepAttach(ot_instance, ot_starterTask);
#endif

    while (true) {
#ifdef CONFIG_HOSAL_SOC_IDLE_SLEEP
        /* a 1-tick timeout would keep the tickless idle task from sleeping */
        if (ulTaskNotifyTake(pdFALSE, portMAX_DELAY) != 0) {
#else
        if (ulTaskNotifyTake(pdFALSE, 1) != 0) {
#endif
            otTaskletsProcess(ot_instance);
            otSysProcessDrivers(ot_instance);
#ifdef CONFIG_OT_RCP_EZMESH
            rf_ot_cpc_rcp_process();
#endif
        }
    }

    otInstanceFinalize(ot_instance);
    ot_instance = NULL;

    vTaskDelete(NULL);
}

void otrStart(void) {
    ot_extLock = xSemaphoreCreateMutexStatic(&stackLock);
    configASSERT(ot_extLock != NULL);
#if defined(OT_PORT_CLI_SLEEP) && (OT_PORT_CLI_SLEEP == 1)
    ot_starterTask = xTaskGetCurrentTaskHandle();
    otPortCliSleepStart();
#endif

    OT_THREAD_SAFE(xTaskCreate(otrStackTask, "ot-thread",
                               CONFIG_OPENTHREAD_TASK_SIZE, ot_instance,
                               E_TASK_PRIORITY_OPENTHREAD, &ot_taskHandle);)
}

#if defined(CONFIG_HOSAL_SOC_IDLE_SLEEP) && (CONFIG_HOSAL_SOC_IDLE_SLEEP == 1)
#include "hosal_lpm.h"

/* Sleep is blocked (radio on, stay-awake): wait for an interrupt instead of
 * spinning the CPU. When sleep is allowed, return so tickless idle runs. */
void vApplicationIdleHook(void) {
    uint32_t mask = HOSAL_LOW_POWER_NO_MASK;

    hosal_get_lpm_ioctrl(HOSAL_LPM_GET_MASK, &mask);
    if (mask != HOSAL_LOW_POWER_NO_MASK) {
        __WFI();
    }
}
#endif
