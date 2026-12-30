/**
 * @file ot_radio.c
 * @author Rex Huang (rex.huang@rafaelmicro.com)
 * @brief 
 * @version 0.1
 * @date 2023-07-26
 * 
 * @copyright Copyright (c) 2023
 * 
 */
//=============================================================================
//                Include
//=============================================================================
#include "ot_sed_cfg.h" /* first: the SSED / SED values, see that file */
#include "string.h"
// #include <openthread-system.h>
#include <assert.h>
#include <openthread/config.h>
#include <openthread/link.h>
#include <openthread/platform/alarm-micro.h>
#include <openthread/platform/alarm-milli.h>
#include <openthread/platform/diag.h>
#include <openthread/platform/radio.h>
#include <openthread/platform/time.h>
#include <openthread_port.h>

#include "FreeRTOS.h"
#include "task.h"
#include "timers.h"

#include "code_utils.h"
#include "common/logging.hpp"
#include "mac_frame.h"

#include "lmac15p4.h"
#include "soft_source_match_table.h"
#include "util_list.h"
#include "util_string.h"
#include "cli.h"
#include "log.h"
#if defined(CONFIG_OT_BAND_SUBG_915)
#include "hosal_rf.h"
#endif
#include "flashctl.h"
#include "rf_mcu_ahb.h"
#include "hosal_lpm.h"
//=============================================================================
//                Private Definitions of const value
//=============================================================================
#define CCA_THRESHOLD_UNINIT (127)
#if defined(CONFIG_OT_BAND_SUBG_915)
#define CCA_THRESHOLD_DEFAULT (OT_BAND_PHY_CCA_THRESHOLD)
#elif defined(CONFIG_OT_BAND_2P4G)
#define CCA_THRESHOLD_DEFAULT (85) // dBm  - default for 2.4GHz 802.15.4
#endif

#if defined(CONFIG_OT_BAND_SUBG_915)
#define RAFAEL_RECEIVE_SENSITIVITY (OT_BAND_RECEIVE_SENSITIVITY)
#elif defined(CONFIG_OT_BAND_2P4G)
#define RAFAEL_RECEIVE_SENSITIVITY (101)
#endif

#define RX_CONTROL_FIELD_LENGTH (7)
#define RX_STATUS_LENGTH        (5)
#define PHR_LENGTH              (1)
#define CRC16_LENGTH            (2)
#define RX_HEADER_LENGTH        (RX_CONTROL_FIELD_LENGTH + PHR_LENGTH)
#define RX_APPEND_LENGTH        (RX_STATUS_LENGTH + CRC16_LENGTH)
#define RX_LENGTH               (MAX_RF_LEN + RX_HEADER_LENGTH + RX_APPEND_LENGTH)
#define FCF_LENGTH              (2)

#if defined(CONFIG_OT_BAND_SUBG_915)
#define PHY_PIB_TURNAROUND_TIMER    OT_BAND_PHY_TURNAROUND_TIMER
#define PHY_PIB_CCA_DETECTED_TIME   OT_BAND_PHY_CCA_DETECTED_TIME
#define PHY_PIB_CCA_DETECT_MODE     OT_BAND_PHY_CCA_DETECT_MODE
#define PHY_PIB_CCA_THRESHOLD       CCA_THRESHOLD_DEFAULT
#define MAC_PIB_UNIT_BACKOFF_PERIOD OT_BAND_MAC_UNIT_BACKOFF_PERIOD
#define MAC_PIB_MAC_ACK_WAIT_DURATION OT_BAND_MAC_ACK_WAIT_DURATION
#define MAC_PIB_MAC_MAX_FRAME_TOTAL_WAIT_TIME OT_BAND_MAC_FRAME_TOTAL_WAIT_TIME
#elif defined(CONFIG_OT_BAND_2P4G)
#define PHY_PIB_TURNAROUND_TIMER    192
#define PHY_PIB_CCA_DETECTED_TIME   128 // 8 symbols
#define PHY_PIB_CCA_DETECT_MODE     0
#define PHY_PIB_CCA_THRESHOLD       CCA_THRESHOLD_DEFAULT
#define MAC_PIB_UNIT_BACKOFF_PERIOD 320
#define MAC_PIB_MAC_ACK_WAIT_DURATION                                          \
    544 // non-beacon mode; 864 for beacon mode
#define MAC_PIB_MAC_MAX_FRAME_TOTAL_WAIT_TIME 16416
#endif
#define MAC_PIB_MAC_MAX_BE                    8
#define MAC_PIB_MAC_MAX_FRAME_RETRIES         4

/* CSL receiver (child): retry in software instead of in the RF. An RF retry
 * resends the same bytes with the old CSL phase; a software retry gets a
 * fresh one. */
#ifndef OT_PORT_CSL_SW_RETX
#define OT_PORT_CSL_SW_RETX 0
#endif
#if OT_PORT_CSL_SW_RETX
#define OT_PORT_RF_FRAME_RETRIES 0
#else
#define OT_PORT_RF_FRAME_RETRIES MAC_PIB_MAC_MAX_FRAME_RETRIES
#endif
#define MAC_PIB_MAC_MAX_CSMACA_BACKOFFS       10
#define MAC_PIB_MAC_MIN_BE                    0

#define TX_CONTROL_ACK_REQUEST_MASK          (1 << 0)
#define TX_CONTROL_CSMACA_MASK               (1 << 1)
#define TX_CONTROL_TX_FRAME_COUNTER_MASK     (1 << 2)


#define MAC_RX_BUFFERS 100
#define FREQ (2405)

extern uint8_t rfb_port_ack_packet_read(uint8_t* rx_data_address);
static bool hasFramePending(const otRadioFrame* aFrame);
//=============================================================================
//                Private ENUM
//=============================================================================
enum {
#if defined(CONFIG_OT_BAND_SUBG_915)
    kMinChannel = OT_BAND_CHANNEL_MIN,
    kMaxChannel = OT_BAND_CHANNEL_MAX,
#elif defined(CONFIG_OT_BAND_2P4G)
    kMinChannel = 11,
    kMaxChannel = 26,
#endif
};

enum {
    IEEE802154_MIN_LENGTH = 5,
    IEEE802154_MAX_LENGTH = 2047,
    IEEE802154_ACK_LENGTH = 5,
    IEEE802154_FRAME_TYPE_MASK = 0x7,
    IEEE802154_FRAME_TYPE_COMMAND = 0x3,
    IEEE802154_FRAME_TYPE_ACK = 0x2,
    IEEE802154_FRAME_PENDING = 1 << 4,
    IEEE802154_ACK_REQUEST = 1 << 5,
    IEEE802154_DSN_OFFSET = 2,
};

#define OTRADIO_MAC_HEADER_ACK_REQUEST_MASK (1 << 5)
#define OTRADIO_MAX_PSDU                    152
#define OTRADIO_RX_FRAME_BUFFER_NUM         8

typedef struct _otRadio_rxFrame_t {
    utils_dlist_t dlist;
    otRadioFrame frame;
} otRadio_rxFrame_t;

#define ALIGNED_RX_FRAME_SIZE ((sizeof(otRadio_rxFrame_t) + 3) & 0xfffffffc)
#define TOTAL_RX_FRAME_SIZE   (ALIGNED_RX_FRAME_SIZE + OTRADIO_MAX_PSDU)

//=============================================================================
//                Private Struct
//=============================================================================
typedef struct _otRadio_t {
    otInstance* aInstance;
    utils_dlist_t rxFrameList;
    utils_dlist_t frameList;
    otRadioFrame* pTxFrame;
    otRadioFrame* pAckFrame;
    uint32_t isCoexEnabled;

    uint64_t tstx;
    uint64_t tsIsr;

    uint32_t dbgRxFrameNum;
    uint32_t dbgFrameNum;
    uint32_t dbgMaxAckFrameLength;
    uint32_t dbgMaxPendingFrameNum;

    uint8_t buffPool[TOTAL_RX_FRAME_SIZE * (OTRADIO_RX_FRAME_BUFFER_NUM + 2)];
} otRadio_t;

static otRadio_t otRadio_var;
//=============================================================================
//                Private Global Variables
//=============================================================================
static bool sIsSrcMatchEnabled = false;
static int8_t sCcaThresholdDbm = CCA_THRESHOLD_DEFAULT;
static otExtAddress sExtAddress;

static uint8_t sIEEE_EUI64Addr[OT_EXT_ADDRESS_SIZE] = {0xAA, 0x02, 0x03, 0x04,
                                                       0x05, 0x06, 0x07, 0x08};

static uint16_t sTurnaroundTime = PHY_PIB_TURNAROUND_TIMER;
static uint8_t sCCAMode = PHY_PIB_CCA_DETECT_MODE;
static uint8_t sCCAThreshold = PHY_PIB_CCA_THRESHOLD;
static uint16_t sCCADuration = PHY_PIB_CCA_DETECTED_TIME;


// static uint8_t sPhyTxPower = TX_POWER_20dBm;
// static uint8_t sPhyModulation = MOD_1;
static uint8_t sPromiscuous = false;
static uint16_t sShortAddress = 0xFFFF;
static uint32_t sExtendAddr_0 = 0x01020304;
static uint32_t sExtendAddr_1 = 0x05060709;
static uint16_t sPANID = 0xFFFF;
static uint8_t sCoordinator = 0;
static uint8_t sCurrentChannel = kMinChannel;
#if defined(CONFIG_OT_BAND_SUBG_915)
/* Sub-G: the RF takes the frequency in kHz (lmac15p4_channel_set() is 2.4 GHz only). */
static void ot_radio_subg_frequency_set(uint32_t aKhz)
{
    static uint32_t sNowKhz = 0xFFFFFFFF;

    if (sNowKhz != aKhz)
    {
        sNowKhz = aKhz;
        hosal_rf_ioctl(HOSAL_RF_IOCTL_FREQUENCY_SET, (void *)aKhz);
    }
}
#endif
static otRadioState sState = OT_RADIO_STATE_DISABLED;

// static queue_t rf_rx_queue;

static uint32_t sMacFrameCounter;
/* The RF counter reads back arbitrary values before we have loaded it, and was
 * seen to jump far away afterwards: only follow it when it is slightly ahead. */
#define RF_FRAME_COUNTER_MAX_AHEAD 1024
static bool sRfFrameCounterLoaded;
#if OPENTHREAD_CONFIG_THREAD_VERSION >= OT_THREAD_VERSION_1_2

static uint8_t sKeyId;
static otMacKeyMaterial sPrevKey;
static otMacKeyMaterial sCurrKey;
static otMacKeyMaterial sNextKey;
static otRadioKeyType sKeyType;
#endif

#if OPENTHREAD_CONFIG_MAC_CSL_RECEIVER_ENABLE
static uint32_t sCslSampleTime;
static uint32_t sCslPeriod;
#endif

static bool sAuto_State_Set = false;
#if defined(OT_PORT_RX_HOLD_PENDING_MS) && (OT_PORT_RX_HOLD_PENDING_MS > 0)
static bool sRxHeld; /* asked to sleep, receiver still on, see rxHoldStart() */
#endif
static uint8_t sMacAddrReadMode = 1;

//=============================================================================
//                Functions
//=============================================================================
static uint64_t longtime_to_longlong_time(uint32_t* prev32Time,
                                          uint32_t now32Time,
                                          uint32_t* timerWraps) {
    if (now32Time < *prev32Time) {
        *timerWraps += 1U;
    }
    *prev32Time = now32Time;

    return ((uint64_t)*timerWraps << 32) + now32Time;
}

/* Extends a 32-bit corrected radio time stamp (rx frame, ack) to 64 bits
 * against otPlatTimeGet(), so it shares the wrap count of the time that
 * OpenThread compares it with. Separate wrap counters drifted apart (one
 * counts a wrap the other does not), which put the stamp 2^32 us off and
 * moved a parent's CSL transmissions by 2^32 us mod the period (1032.7 ms
 * at 3 s, 2026-12-24). The stamp may be a little ahead of now. */
static uint64_t otPortTimeExtend(uint32_t aTime32)
{
#if (OPENTHREAD_CONFIG_PLATFORM_USEC_TIMER_ENABLE == 1)
    uint64_t now = otPlatTimeGet();
    return now - (uint64_t)(int64_t)(int32_t)((uint32_t)now - aTime32);
#else
    static uint32_t timerWraps = 0U, prev32Time = 0U;
    return longtime_to_longlong_time(&prev32Time, aTime32, &timerWraps);
#endif
}

static void ReverseExtAddress(otExtAddress* aReversed,
                              const otExtAddress* aOrigin) {
    for (size_t i = 0; i < sizeof(*aReversed); i++) {
        aReversed->m8[i] = aOrigin->m8[sizeof(*aOrigin) - 1 - i];
    }
}

/* Radio Configuration */
/**
 * @brief                               Get the bus speed in bits/second between the host and radio chip
 *
 * @param aInstance                     A pointer to an OpenThread instance
 * @return uint32_t                     The bus speed in bits/second between the host and the radio chip.
 *                                      Return 0 when the MAC and above layer and Radio layer resides
 *                                      on the same chip.
 */
uint32_t otPlatRadioGetBusSpeed(otInstance* aInstance) {
    // log_info("%s", __func__);
    OT_UNUSED_VARIABLE(aInstance);

    return 2000000;
}

/**
 * @brief                               Get the radio capabilities.
 *
 * @param aInstance                     The OpenThread instance structure.
 * @return otRadioCaps                  The radio capability bit vector (see OT_RADIO_* definitions)
 */
otRadioCaps otPlatRadioGetCaps(otInstance* aInstance) {
    // log_info("%s", __func__);
    OT_UNUSED_VARIABLE(aInstance);

    /* clang-format off */
    otRadioCaps capabilities = (OT_RADIO_CAPS_ACK_TIMEOUT |
#if !OT_PORT_CSL_SW_RETX
                                OT_RADIO_CAPS_TRANSMIT_RETRIES |
#endif
                                OT_RADIO_CAPS_SLEEP_TO_TX |
#if OPENTHREAD_CONFIG_THREAD_VERSION >= OT_THREAD_VERSION_1_2
                                OT_RADIO_CAPS_TRANSMIT_SEC      |
#ifdef CONFIG_OT_DEVICE_TYPE_RCP
                                OT_RADIO_CAPS_TRANSMIT_TIMING   |
#endif
#endif
#if defined(OT_PORT_RECEIVE_TIMING) && (OT_PORT_RECEIVE_TIMING == 1)
                                /* test: the radio opens the CSL window by itself
                                 * (otPlatRadioReceiveAt / RUCI RX reserve) */
                                OT_RADIO_CAPS_RECEIVE_TIMING   |
#else
                                // OT_RADIO_CAPS_RECEIVE_TIMING   |
#endif
                                OT_RADIO_CAPS_CSMA_BACKOFF
                               );
    return capabilities;
}

/**
 * @brief                               Get the radio's CCA ED threshold in dBm measured at antenna connector
 *                                      per IEEE 802.15.4 - 2015 section 10.1.4
 * @param aInstance                     The OpenThread instance structure.
 * @param aThreshold                    The CCA ED threshold in dBm.
 * @return otError                      OT_ERROR_NONE               Successfully retrieved the CCA ED threshold.
 *                                      OT_ERROR_INVALID_ARGS       aThreasold was NULL.
 *                                      OT_ERROR_NOT_IMPLEMENTED    CCA ED threshold configuration via dBm is
 *                                                                  not implemented.
 */
otError otPlatRadioGetCcaEnergyDetectThreshold(otInstance *aInstance, int8_t *aThreshold)
{
    // log_info("%s", __func__);
    
    OT_UNUSED_VARIABLE(aInstance);

    otError error = OT_ERROR_NONE;
    otEXPECT_ACTION(aThreshold != NULL, error = OT_ERROR_INVALID_ARGS);

    *aThreshold = -(sCcaThresholdDbm);

exit:
    return error;
}

/**
 * @brief                               Get the external FEM's Rx LNA gain in dBm.
 *
 * @param aInstance                     The OpenThread instance structure.
 * @param aGain                         The external FEM's Rx LNA gain in dBm.
 * @return otError                      OT_ERROR_NONE               Successfully retrieved the external FEM's LNA gain.
 *                                      OT_ERROR_INVALID_ARGS       aGain was NULL.
 *                                      OT_ERROR_NOT_IMPLEMENTED    External FEM's LNA setting is
 *                                                                  not implemented.
 */
otError otPlatRadioGetFemLnaGain(otInstance *aInstance, int8_t *aGain)
{
    OT_UNUSED_VARIABLE(aInstance);
    
    return OT_ERROR_NOT_IMPLEMENTED;
}

/**
 * @brief                               Get the factory-assigned IEEE EUI-64 for this interface.
 *
 * @param aInstance                     The OpenThread instance structure.
 * @param aIeeeEui64                    A pointer to the factory-assigned IEEE EUI-64.
 */
void otPlatRadioGetIeeeEui64(otInstance *aInstance, uint8_t *aIeeeEui64)
{
    OT_UNUSED_VARIABLE(aInstance);
    
    memcpy(aIeeeEui64, sIEEE_EUI64Addr, OT_EXT_ADDRESS_SIZE);
}

/**
 * @brief                               Get the current estimated time(in microseconds) of the radio chip.
 *
 *                                      This microsecond timer must be a free-running timer. The timer must
 *                                      continue to advance with microsecond precision even when the radio is
 *                                      in the sleep state.
 *
 * @param aInstance                     The OpenThread instance structure.
 * @return uint64_t                     The current time in microseconds. UINT64_MAX when platform does not
 *                                      support or radio time is not ready.
 */
uint64_t otPlatRadioGetNow(otInstance *aInstance)
{
    // log_info("%s", __func__);
    OT_UNUSED_VARIABLE(aInstance);
    
    return otPlatTimeGet();
}

/**
 * Get current state of the radio.
 *
 * This function is not required by OpenThread. It may be used for debugging and/or application-specific purposes.
 *
 * @note This function may be not implemented. It does not affect OpenThread.
 *
 * @param[in] aInstance  The OpenThread instance structure.
 *
 * @return  Current state of the radio.
 *
 */
otRadioState otPlatRadioGetState(otInstance *aInstance)
{
    // log_info("%s", __func__);
    OT_UNUSED_VARIABLE(aInstance);
    

    return sState;
}

/**
 * @brief                               Get the status of promiscuous mode.
 *
 * @param aInstance                     The OpenThread instance structure.
 * @return true                         Promiscuous mode is enabled.
 * @return false                        Promiscuous mode is disable.
 */
bool otPlatRadioGetPromiscuous(otInstance *aInstance)
{
    // log_info("%s", __func__);
    OT_UNUSED_VARIABLE(aInstance);
    

    return sPromiscuous;
}

/**
 * @brief                               Get the radio receive sensitivity value.
 *
 * @param aInstance                     The OpenThread instance structure.
 * @return int8_t                       The radio receive sensitivity value in dBm.
 */
int8_t otPlatRadioGetReceiveSensitivity(otInstance *aInstance)
{
    // log_info("%s", __func__);
    OT_UNUSED_VARIABLE(aInstance);
    

    return -(RAFAEL_RECEIVE_SENSITIVITY);
}

/**
 * @brief                               Get the radio's transmit power in dBm.
 *
 * @param aInstance                     The OpenThread instance structure.
 * @param aPower                        The transmit power in dBm.
 * @return otError                      OT_ERROR_NONE               Successfully retrieved the transmit power.
 *                                      OT_ERROR_INVALID_ARGS       aPower was NULL.
 *                                      OT_ERROR_NOT_IMPLEMENTED    Transmit power configuration via
 *                                                                  dBm is not implemented.
 */
otError otPlatRadioGetTransmitPower(otInstance *aInstance, int8_t *aPower)
{
    // log_info("%s", __func__);
    OT_UNUSED_VARIABLE(aInstance);
    

    otError error = OT_ERROR_NONE;

    // error = OT_ERROR_NOT_IMPLEMENTED;

    otEXPECT_ACTION(aPower != NULL, error = OT_ERROR_INVALID_ARGS);

    *aPower = 10;

exit:
    return error;
}

/**
 * @brief                               Set the radio's CCA ED threshold in dBm measured at antenna
 *                                      connector per IEEE 802.15.4-2015 section 10.1.4.
 *
 * @param aInstance                     The OpenThread instance structure.
 * @param aThreshold                    The CCA ED threshold in dBm.
 * @return otError                      OT_ERROR_NONE               Successfully retrieved the CCA ED threshold.
 *                                      OT_ERROR_INVALID_ARGS       Given threshold is out of range.
 *                                      OT_ERROR_NOT_IMPLEMENTED    CCA ED threshold configuration via
 *                                                                  dBm is not implemented.
 */
otError otPlatRadioSetCcaEnergyDetectThreshold(otInstance *aInstance, int8_t aThreshold)
{
    // log_info("%s", __func__);
    OT_UNUSED_VARIABLE(aInstance);

    /* The host passes dBm (negative, e.g. -55); the PIB takes the magnitude
     * (55 = -55 dBm), like CCA_THRESHOLD_DEFAULT and the Get above. Both
     * bands: 2.4 GHz used to store -75 as 181. */
    if (aThreshold >= 0)
    {
        return OT_ERROR_INVALID_ARGS;
    }
    sCCAThreshold = (uint8_t)(-aThreshold);
    sCcaThresholdDbm = (int8_t)(-aThreshold);

    lmac15p4_phy_pib_set(sTurnaroundTime, sCCAMode, sCCAThreshold, sCCADuration);

    return OT_ERROR_NONE;
}

/**
 * @brief                               Set the Extended Address for address filtering.
 *
 * @param aInstance                     The OpenThread instance structure.
 * @param aAddress                      A pointer to the IEEE 802.15.4 Extended Address stored in
 *                                      little-endian byte order.
 */
void otPlatRadioSetExtendedAddress(otInstance *aInstance, const otExtAddress *aAddress)
{
    // log_info("%s", __func__);
    OT_UNUSED_VARIABLE(aInstance);
    

    ReverseExtAddress(&sExtAddress, aAddress);


    sExtendAddr_0 = (aAddress->m8[0] | (aAddress->m8[1] << 8) | (aAddress->m8[2] << 16) | (aAddress->m8[3] << 24));
    sExtendAddr_1 = (aAddress->m8[4] | (aAddress->m8[5] << 8) | (aAddress->m8[6] << 16) | (aAddress->m8[7] << 24));

    lmac15p4_address_filter_set(0, sPromiscuous, sShortAddress, sExtendAddr_0, sExtendAddr_1, sPANID, sCoordinator);
}

/**
 * @brief                               Set the external FEM's Rx LNA gain in dBm.
 *
 * @param aInstance                     The OpenThread instance structure.
 * @param aGain                         The external FEM's RX LNA gain in dBm.
 * @return otError                      OT_ERROR_NONE               Successfully set the external FEM's RX LNA gain.
 *                                      OT_ERROR_INVALID_ARGS       Given gain is out of range.
 *                                      OT_ERROR_NOT_IMPLEMENTED    External FEM's Rx LNA gain
 *                                                                  setting is not implemented.
 */
otError otPlatRadioSetFemLnaGain(otInstance *aInstance, int8_t aGain)
{
    // log_info("%s", __func__);
    OT_UNUSED_VARIABLE(aInstance);
    

    assert(aInstance != NULL);

    return OT_ERROR_NOT_IMPLEMENTED;
}

/**
 * @brief                               Set the PAN ID for address filtering.
 *
 * @param aInstance                     The OpenThread instance structure.
 * @param aPanId                        The IEEE 802.15.4 PAN ID.
 */
void otPlatRadioSetPanId(otInstance *aInstance, uint16_t aPanId)
{
    // log_info("%s", __func__);
    OT_UNUSED_VARIABLE(aInstance);

    sPANID = aPanId;

    utilsSoftSrcMatchSetPanId(aPanId);


    lmac15p4_address_filter_set(0, sPromiscuous, sShortAddress, sExtendAddr_0, sExtendAddr_1, sPANID, sCoordinator);
}

/**
 * @brief                               Enable or disable promiscuous mode.
 *
 * @param aInstance                     The OpenThread instance structure.
 * @param aEnable                       TRUE to enable or FALSE to disable promiscuous mode.
 */
void otPlatRadioSetPromiscuous(otInstance *aInstance, bool aEnable)
{
    // log_info("%s", __func__);
    OT_UNUSED_VARIABLE(aInstance);
    

    sPromiscuous = aEnable;

    lmac15p4_address_filter_set(0, sPromiscuous, sShortAddress, sExtendAddr_0, sExtendAddr_1, sPANID, sCoordinator);
}

/**
 * @brief                               Set the Short Address for address filtering.
 *
 * @param aInstance                     The OpenThread instance structure.
 * @param aAddress                      The IEEE 802.15.4 Short Address.
 */
void otPlatRadioSetShortAddress(otInstance *aInstance, uint16_t aAddress)
{
    // log_info("%s", __func__);
    OT_UNUSED_VARIABLE(aInstance);
    

    sShortAddress = aAddress;

    lmac15p4_address_filter_set(0, sPromiscuous, sShortAddress, sExtendAddr_0, sExtendAddr_1, sPANID, sCoordinator);
}

/**
 * @brief                               Set the radio's transmit power in dBm.
 *
 * @param aInstance                     The OpenThread instance structure.
 * @param aPower                        The transmit power in dBm.
 * @return otError                      OT_ERROR_NONE               Successfully set the transmit power.
 *                                      OT_ERROR_INVALID_ARGS       aPower is out of range.
 *                                      OT_ERROR_NOT_IMPLEMENTED    Transmit power configuration via
 *                                                                  dBm is not implemented.
 */
otError otPlatRadioSetTransmitPower(otInstance *aInstance, int8_t aPower)
{
    // log_info("%s", __func__);
    OT_UNUSED_VARIABLE(aInstance);
    

    return OT_ERROR_NOT_IMPLEMENTED;
}

/* Radio Operation */

/**
 * @brief                               Disable the radio.
 *
 * @param aInstance                     The OpenThread instance structure.
 * @return otError                      OT_ERROR_NONE               Successfully transitioned to Disable.
 *                                      OT_ERROR_INVALID_STATE      The radio was not in sleep state.
 */
otError otPlatRadioDisable(otInstance *aInstance)
{
    // log_info("%s", __func__);
    OT_UNUSED_VARIABLE(aInstance);
    
    if (otPlatRadioIsEnabled(aInstance))
    {
        otLogDebgPlat("State=OT_RADIO_STATE_DISABLED");
        sState = OT_RADIO_STATE_DISABLED;

        if (sAuto_State_Set != false)
        {
            lmac15p4_auto_state_set(false);
            sAuto_State_Set = false;
        }
    }

    return OT_ERROR_NONE;
}

/**
 * @brief                               Enable the radio.
 *
 * @param aInstance                     The OpenThread instance structure.
 * @return otError                      OT_ERROR_NONE               Successfully transitioned to enable.
 *                                      OT_ERROR_INVALID_FAILED     The radio could not be enabled.
 */
otError otPlatRadioEnable(otInstance *aInstance)
{
    // log_info("%s", __func__);
    
    if (!otPlatRadioIsEnabled(aInstance))
    {
        sState = OT_RADIO_STATE_SLEEP;
    }

    return OT_ERROR_NONE;
}

/**
 * @brief                               Enable/Disable source address match feature.
 *
 *                                      The source address match feature controls how the radio layer decides
 *                                      the "frame pending" bit for acks sent in response to data request commands
 *                                      from children.
 *
 *                                      If disable, the radio layer must set the "frame pending" on all acks to
 *                                      data request commands.
 *
 *                                      If enable, the radio layer uses the source address match table to determine
 *                                      whether to set or clear the "frame pending" bit in an ack to data request command.
 *
 *                                      The source address match table provide the list of children for which there is a
 *                                      pending frame. Either a short address or an extended/long address can be added
 *                                      to the source address match table.
 *
 * @param aInstance                     The OpenThread instance structure.
 * @param aEnable                       Enable/disable source address match feature.
 */
void otPlatRadioEnableSrcMatch(otInstance *aInstance, bool aEnable)
{
    // log_info("%s", __func__);
    OT_UNUSED_VARIABLE(aInstance);
    // set Frame Pending bit for all outgoing ACKs if aEnable is false
    sIsSrcMatchEnabled = aEnable;

    lmac15p4_src_match_ctrl(0, aEnable);
}

/**
 * @brief                               Begin the energy scan sequence on the radio.
 *                                      The function is used when radio provides OT_RADIO_CAPS_ENERGY_SCAN capability.
 *
 * @param aInstance                     The OpenThread instance structure.
 * @param aScanChannel                  The channel to perform the energy scan on.
 * @param aScanDuration                 The duration, in milliseconds, for the channel to be scanned.
 * @return otError                      OT_ERROR_NONE               Successfully started scanning the channel.
 *                                      OT_ERROR_NOT_IMPLEMENTED    The radio doesn't support energy scanning.
 */
otError otPlatRadioEnergyScan(otInstance *aInstance, uint8_t aScanChannel, uint16_t aScanDuration)
{
    // log_info("%s", __func__);
    OT_UNUSED_VARIABLE(aInstance);
    

    uint8_t rssi_value;
    //if (aScanChannel != sCurrentChannel)
    {
        sCurrentChannel        = aScanChannel;
#if defined(CONFIG_OT_BAND_SUBG_915)
        ot_radio_subg_frequency_set(OT_BAND_FREQUENCY_KHZ(sCurrentChannel)); /* kHz */
#elif defined(CONFIG_OT_BAND_2P4G)
        lmac15p4_channel_set((lmac154_channel_t)(sCurrentChannel - kMinChannel));
#endif
    }

    rssi_value = lmac15p4_read_rssi();

    otPlatRadioEnergyScanDone(aInstance, -rssi_value);

    return OT_ERROR_NONE;
}

/**
 * @brief                               Get the most recent RSSI measurement.
 *
 * @param aInstance                     The OpenThread instance structure.
 * @return int8_t                       The RSSI in dBm when it is valid. 127 when RSSI is invalid.
 */
int8_t otPlatRadioGetRssi(otInstance *aInstance)
{
    uint8_t   rssi = OT_RADIO_RSSI_INVALID;

    OT_UNUSED_VARIABLE(aInstance);

    rssi = lmac15p4_read_rssi();

    return -rssi;
}


/**
 * @brief                               Get the radio transmit frame buffer.
 *
 *                                      OpenThread forms the IEEE 802.15.4 frame in this buffer then calls
 *                                      otPlatRadioTransmit() to request transmission.
 *
 * @param aInstance                     The OpenThread instance structure.
 * @return otRadioFrame*                A pointer to the transmit frame buffer.
 */
otRadioFrame *otPlatRadioGetTransmitBuffer(otInstance *aInstance)
{
    otRadio_var.aInstance = aInstance;
    
    otRadioFrame * txframe = (otRadioFrame *)otRadio_var.buffPool;
    txframe->mPsdu = otRadio_var.buffPool + ALIGNED_RX_FRAME_SIZE;

    return txframe;
}

/**
 * @brief                               Check whether radio is enabled or not.
 *
 * @param aInstance                     The OpenThread instance structure.
 * @return true                         If the radio is enabled.
 * @return false                        If the radio is not enabled.
 */
bool otPlatRadioIsEnabled(otInstance *aInstance)
{
    OT_UNUSED_VARIABLE(aInstance);
    

    return (sState != OT_RADIO_STATE_DISABLED) ? true : false;
}

/**
 * @brief                               Transition the radio from Sleep to Receive(turn on the radio)
 *
 * @param aInstance                     The OpenThread instance structure.
 * @param aChannel                      The channel to use for receiving.
 * @return otError                      OT_ERROR_NONE               Successfully transitioned to Receive.
 *                                      OT_ERROR_INVALID_STATE      The radio was disabled or transmitting.
 */
otError otPlatRadioReceive(otInstance *aInstance, uint8_t aChannel)
{
    OT_UNUSED_VARIABLE(aInstance);


    assert(aInstance != NULL);
    otError error = OT_ERROR_INVALID_STATE;

    if (sState != OT_RADIO_STATE_DISABLED)
    {
        error = OT_ERROR_NONE;
        sState = OT_RADIO_STATE_RECEIVE;
#if defined(OT_PORT_RX_HOLD_PENDING_MS) && (OT_PORT_RX_HOLD_PENDING_MS > 0)
        sRxHeld = false; /* receiving for real: the next sleep is a real one */
#endif
        if (aChannel != sCurrentChannel)
        {
            sCurrentChannel = aChannel;
#if defined(CONFIG_OT_BAND_SUBG_915)
            ot_radio_subg_frequency_set(OT_BAND_FREQUENCY_KHZ(sCurrentChannel)); /* kHz */
#elif defined(CONFIG_OT_BAND_2P4G)
            lmac15p4_channel_set((lmac154_channel_t)(sCurrentChannel - kMinChannel));
#endif
        }
        if (sAuto_State_Set != true)
        {
            lmac15p4_auto_state_set(true);
            sAuto_State_Set = true;
        }
    }

    return error;
}


/**
 * @brief                               Transition the radio from Receive to Sleep (turn off the radio)
 *
 * @param aInstance                     The OpenThread instance structure.
 * @return otError                      OT_ERROR_NONE               Successfully transitioned to Sleep.
 *                                      OT_ERROR_BUSY               The radio was transmitting.
 *                                      OT_ERROR_INVALID_STATE      The radio was disabled.
 */
#if defined(OT_PORT_RECEIVE_TIMING) && (OT_PORT_RECEIVE_TIMING == 1)
/* When a transmission dropped the booked receive window, book it again:
 * 0 = as soon as the transmission is done;
 * 1 = only when OpenThread puts the radio to sleep, so nothing is booked on
 *     the radio while a data poll waits for its ACK and the frame after it
 *     (one poll per fragment). */
#ifndef OT_PORT_RX_AT_REBOOK_ON_SLEEP
#define OT_PORT_RX_AT_REBOOK_ON_SLEEP 0
#endif
static void rxAtRebookAfterTx(void);
#endif

/* Keep the receiver on after a frame that says more is coming (frame pending
 * set). OpenThread puts the radio to sleep between that frame and its data
 * poll; turning the receiver on again after the poll takes a command (2 ms on
 * RT58X) plus 1-2.4 ms, and the parent sends the next frame 0.3-3 ms after the
 * poll's ACK. With this the sleep is put off until the poll, or for this many
 * ms if none comes. 0 = off. */
#ifndef OT_PORT_RX_HOLD_PENDING_MS
#define OT_PORT_RX_HOLD_PENDING_MS 0
#endif
#if (OT_PORT_RX_HOLD_PENDING_MS > 0)
static TimerHandle_t sRxHoldTimer;
static TickType_t    sRxPendingTick; /* when the last such frame was handed over */
static bool          sRxPending;     /* the last frame had frame pending set */

static void rxHoldTimeout(TimerHandle_t aTimer)
{
    OT_UNUSED_VARIABLE(aTimer);
    OT_NOTIFY(OT_SYSTEM_EVENT_RADIO_HOLD_END);
}

/* true: the receiver stays on for now */
static bool rxHoldStart(void)
{
    if (!sRxPending || sAuto_State_Set != true ||
        (TickType_t)(xTaskGetTickCount() - sRxPendingTick) >= pdMS_TO_TICKS(OT_PORT_RX_HOLD_PENDING_MS))
    {
        return false;
    }
    if (sRxHoldTimer == NULL)
    {
        sRxHoldTimer = xTimerCreate("rx_hold", pdMS_TO_TICKS(OT_PORT_RX_HOLD_PENDING_MS), pdFALSE, NULL, rxHoldTimeout);
    }
    if (sRxHoldTimer == NULL || xTimerReset(sRxHoldTimer, 0) != pdPASS)
    {
        return false; /* nothing would turn it off again */
    }
    sRxPending = false; /* once for each such frame */
    sRxHeld    = true;
    return true;
}

/* OT task: the time is over. Off, if the radio is still meant to sleep. */
static void rxHoldEnd(void)
{
    if (!sRxHeld)
    {
        return;
    }
    if (otRadio_var.pTxFrame != NULL && xTimerReset(sRxHoldTimer, 0) == pdPASS)
    {
        return; /* sending: look again later */
    }
    sRxHeld = false;
    if (sState == OT_RADIO_STATE_SLEEP && sAuto_State_Set != false)
    {
        lmac15p4_auto_state_set(false);
        sAuto_State_Set = false;
#if defined(OT_PORT_RECEIVE_TIMING) && (OT_PORT_RECEIVE_TIMING == 1) && OT_PORT_RX_AT_REBOOK_ON_SLEEP
        rxAtRebookAfterTx(); /* as in otPlatRadioSleep() */
#endif
    }
}
#endif

otError otPlatRadioSleep(otInstance *aInstance)
{
    OT_UNUSED_VARIABLE(aInstance);

    otError error = OT_ERROR_INVALID_STATE;

    if (sState == OT_RADIO_STATE_SLEEP || sState == OT_RADIO_STATE_RECEIVE)
    {
        error  = OT_ERROR_NONE;
        sState = OT_RADIO_STATE_SLEEP;
#if (OT_PORT_RX_HOLD_PENDING_MS > 0)
        if (sRxHeld || rxHoldStart())
        {
            return error; /* rxHoldEnd() turns it off */
        }
#endif
        /* Disable RX, and enter sleep*/
        if (sAuto_State_Set != false)
        {
            lmac15p4_auto_state_set(false);
            sAuto_State_Set = false;
        }
#if defined(OT_PORT_RECEIVE_TIMING) && (OT_PORT_RECEIVE_TIMING == 1) && OT_PORT_RX_AT_REBOOK_ON_SLEEP
        rxAtRebookAfterTx();
#endif
    }

    return error;
}
#if 1

#if OPENTHREAD_CONFIG_MAC_CSL_RECEIVER_ENABLE
/* Time from computing the phase to the frame being on air. Set per chip/band
 * in the CMakeLists.txt; 0 = not measured. */
#ifndef OT_PORT_CSL_PHASE_LATENCY_US
#define OT_PORT_CSL_PHASE_LATENCY_US 0
#endif
/* Extra time per PSDU byte above the reference length (with FCS). */
#ifndef OT_PORT_CSL_PHASE_PER_BYTE_US
#define OT_PORT_CSL_PHASE_PER_BYTE_US 0
#endif
#define OT_PORT_CSL_PHASE_REF_LEN 64

/* 1 = send a frame carrying our CSL IE at a chosen time and put that time's
 * phase in the IE (needs OT_PORT_CSL_TX_LEAD_BASE_US); 0 = estimate the time to
 * air (OT_PORT_CSL_PHASE_LATENCY_US). */
#ifndef OT_PORT_CSL_IE_TIMED_TX
#define OT_PORT_CSL_IE_TIMED_TX 0
#endif
/* Wait from picking the on-air time to sending: covers the RF processor's
 * wake-up (woken just before), so it is awake when the frame is handed over. */
#ifndef OT_PORT_CSL_IE_TX_MARGIN_US
#define OT_PORT_CSL_IE_TX_MARGIN_US 2500
#endif
/* Correction to the announced time if the parent's frames land off centre. */
#ifndef OT_PORT_CSL_IE_TX_OFFSET_US
#define OT_PORT_CSL_IE_TX_OFFSET_US 0
#endif

/* The latency above is mostly CPU time and was measured at 64 MHz; at 32 MHz
 * (the SDK default when SET_SYS_CLK is not set) it takes twice as long. */
extern uint32_t set_sys_clk_value;
#define OT_PORT_SYS_CLK_32MHZ 0

static uint16_t cslPhaseAt(uint32_t aAirTime);

static uint16_t getCslPhase(uint16_t aFrameLength)
{
    uint32_t latency = OT_PORT_CSL_PHASE_LATENCY_US;

    if (set_sys_clk_value == OT_PORT_SYS_CLK_32MHZ)
    {
        latency *= 2;
    }

#if (OT_PORT_CSL_PHASE_PER_BYTE_US > 0)
    if (aFrameLength > OT_PORT_CSL_PHASE_REF_LEN)
    {
        latency += OT_PORT_CSL_PHASE_PER_BYTE_US *
                   (uint32_t)(aFrameLength - OT_PORT_CSL_PHASE_REF_LEN);
    }
#else
    OT_UNUSED_VARIABLE(aFrameLength);
#endif

    return cslPhaseAt(otPlatAlarmMicroGetNow() + latency);
}

/* CSL phase of a frame that is on air at aAirTime (radio time, us). */
static uint16_t cslPhaseAt(uint32_t aAirTime)
{
    uint32_t curTime       = aAirTime;
    uint32_t cslPeriodInUs = sCslPeriod * OT_US_PER_TEN_SYMBOLS;
    /* Subtract before the modulo: the signed difference stays correct when only
     * one of the two times has wrapped at 2^32 us (every 71.6 min). */
    int32_t diff = (int32_t)(sCslSampleTime - curTime) % (int32_t)cslPeriodInUs;

    if (diff < 0)
    {
        diff += (int32_t)cslPeriodInUs;
    }

    return (uint16_t)(diff / OT_US_PER_TEN_SYMBOLS);
}
#endif

static otError radioProcessTransmitSecurity(otRadioFrame *aFrame)
{
    otError error = OT_ERROR_NONE;
#if OPENTHREAD_CONFIG_THREAD_VERSION >= OT_THREAD_VERSION_1_2
    otMacKeyMaterial *key = NULL;
    uint8_t           keyId;

    otEXPECT(otMacFrameIsSecurityEnabled(aFrame) && otMacFrameIsKeyIdMode1(aFrame) &&
             !aFrame->mInfo.mTxInfo.mIsSecurityProcessed);

    if (otMacFrameIsAck(aFrame))
    {
        keyId = otMacFrameGetKeyId(aFrame);

        otEXPECT_ACTION(keyId != 0, error = OT_ERROR_FAILED);

        if (keyId == sKeyId)
        {
            key = &sCurrKey;
        }
        else if (keyId == sKeyId - 1)
        {
            key = &sPrevKey;
        }
        else if (keyId == sKeyId + 1)
        {
            key = &sNextKey;
        }
        else
        {
            error = OT_ERROR_SECURITY;
            otEXPECT(false);
        }
    }
    else
    {
        key   = &sCurrKey;
        keyId = sKeyId;
    }

    aFrame->mInfo.mTxInfo.mAesKey = key;

    if (!aFrame->mInfo.mTxInfo.mIsHeaderUpdated)
    {
        otMacFrameSetKeyId(aFrame, keyId);
        uint32_t frame_counter;

        /* The RX callback runs in a higher priority task and also increments. */
        OT_ENTER_CRITICAL();
        frame_counter = sMacFrameCounter++;
        OT_EXIT_CRITICAL();
        otMacFrameSetFrameCounter(aFrame, frame_counter);
    }
#else
    otEXPECT(!aFrame->mInfo.mTxInfo.mIsSecurityProcessed);
#endif // OPENTHREAD_CONFIG_THREAD_VERSION >= OT_THREAD_VERSION_1_2

    otMacFrameProcessTransmitAesCcm(aFrame, &sExtAddress);

exit:
    return error;
}
#endif

/* CSL parent: the time from the transmit call to air grows with the frame
 * length. Wait here until "target - lead(length)". 0 = off. */
#ifndef OT_PORT_CSL_TX_LEAD_BASE_US
#define OT_PORT_CSL_TX_LEAD_BASE_US 0
#endif
#ifndef OT_PORT_CSL_TX_LEAD_PER_BYTE_US
#define OT_PORT_CSL_TX_LEAD_PER_BYTE_US 0
#endif
#define OT_PORT_CSL_TX_LEAD_REF_LEN 57 /* PSDU length the base was measured at */
#define OT_PORT_CSL_TX_MAX_WAIT_US  3000

#ifdef OT_PORT_CSL_TX_MAX_CSMA_BACKOFFS
static uint8_t sMaxCsmaBackoffs = MAC_PIB_MAC_MAX_CSMACA_BACKOFFS;
static uint8_t sTxFrameRetries  = OT_PORT_RF_FRAME_RETRIES;

/* A timed (CSL) frame must leave on time or not at all, so it gets fewer RF
 * backoffs and retries; OpenThread retries it in the next slot. The PIB is
 * shared by every transmit, so the normal values are put back for the others. */
static void setTxCsmaBackoffs(const otRadioFrame *aFrame)
{
    bool    timed    = (aFrame->mInfo.mTxInfo.mTxDelayBaseTime != 0 ||
                  aFrame->mInfo.mTxInfo.mTxDelay != 0);
    uint8_t backoffs = timed ? OT_PORT_CSL_TX_MAX_CSMA_BACKOFFS
                             : MAC_PIB_MAC_MAX_CSMACA_BACKOFFS;
    uint8_t retries  = timed ? 0 : OT_PORT_RF_FRAME_RETRIES;

    if (backoffs == sMaxCsmaBackoffs && retries == sTxFrameRetries)
    {
        return;
    }
    sMaxCsmaBackoffs = backoffs;
    sTxFrameRetries  = retries;
    RfMcu_HostCtrlAhb(COMM_SUBSYSTEM_HOST_CTRL_WAKE_UP);
    lmac15p4_mac_pib_set(MAC_PIB_UNIT_BACKOFF_PERIOD,
                         MAC_PIB_MAC_ACK_WAIT_DURATION, MAC_PIB_MAC_MAX_BE,
                         backoffs, MAC_PIB_MAC_MAX_FRAME_TOTAL_WAIT_TIME,
                         retries, MAC_PIB_MAC_MIN_BE);
}
#endif

#if (OT_PORT_CSL_TX_LEAD_BASE_US > 0)

/* Time from the end of the wait below to the frame being on air. */
static int32_t cslTxLead(uint16_t aLength)
{
    return OT_PORT_CSL_TX_LEAD_BASE_US +
           OT_PORT_CSL_TX_LEAD_PER_BYTE_US * ((int32_t)aLength - OT_PORT_CSL_TX_LEAD_REF_LEN);
}

/* A CSL frame whose transmit call comes in later than this after its send
 * time is not sent; OpenThread sends it again in the next slot. */
#ifndef OT_PORT_CSL_TX_LATE_MAX_US
#define OT_PORT_CSL_TX_LATE_MAX_US 300
#endif

/* CSL transmit timing, shown by the CLI command "csltx" */
static uint32_t sCslTxTimed;   /* timed frames */
static uint32_t sCslTxLate;    /* sent late, within OT_PORT_CSL_TX_LATE_MAX_US */
static uint32_t sCslTxSkipped; /* not sent: later than that */
static uint32_t sCslTxFar;     /* send time implausibly far away: sent at once */
static uint32_t sCslTxLateMax; /* the latest call seen, us */

/* Late / skipped CSL transmissions, kept for "csltx log": what the MCU and the
 * radio were doing when the call came late. Every timed frame also feeds the
 * "normal" figures, to compare against. Radio-clock times (us, corrected). */
#define CSL_TX_LOG_N 16
typedef struct {
    uint32_t target;    /* when the frame has to be on air */
    uint32_t call;      /* otPlatRadioTransmit entered */
    uint32_t late;      /* call after the send time (target - lead), us */
    uint32_t alarm_lag; /* call minus OpenThread's microsecond alarm time */
    uint32_t since_rx;  /* call minus the last frame received */
    uint32_t since_txd; /* call minus the last transmit handed to the radio */
    uint32_t to_ack;    /* send command to the ACK (radio stamp), 0 = none */
    uint8_t  len;
    uint8_t  seq;
    uint8_t  pwr;       /* RF subsystem power state at the call */
    uint8_t  skipped;
} csl_tx_rec_t;
static csl_tx_rec_t sCslTxLog[CSL_TX_LOG_N];
static uint32_t     sCslTxLogN;
static volatile int32_t sCslTxLogOpen = -1; /* entry waiting for its ACK time */
static uint32_t sCslTxSend;      /* the last timed frame's send command */
static volatile bool sCslTxTimedOut; /* that frame is a timed CSL frame */
static uint32_t sLastRxCor, sLastTxCall;
/* the normal figures, over every timed frame */
static uint32_t sCslLagMax, sCslLagSum, sCslAckMin = UINT32_MAX, sCslAckMax, sCslAckSum, sCslAckN;

static uint8_t rfPowerState(void)
{
#ifdef COMM_SUBSYSTEM_AHB
    return (uint8_t)((COMM_SUBSYSTEM_AHB->COMM_SUBSYSTEM_INFO & 0x6) >> 1);
#else
    return 0xFF;
#endif
}

/* Wait for the send time of a timed frame. Returns how late the call came
 * (us, 0 = on time or not a timed frame). */
static uint32_t waitForCslTxTime(otInstance *aInstance, const otRadioFrame *aFrame)
{
    uint32_t base  = aFrame->mInfo.mTxInfo.mTxDelayBaseTime;
    uint32_t delay = aFrame->mInfo.mTxInfo.mTxDelay;

    if (base == 0 && delay == 0)
    {
        return 0; /* no target time */
    }

    int32_t lead = cslTxLead(aFrame->mLength);
    uint32_t fire = base + delay - (uint32_t)lead;
    int32_t  wait = (int32_t)(fire - (uint32_t)otPlatRadioGetNow(aInstance));

    sCslTxTimed++;
    if (wait > 0 && wait < OT_PORT_CSL_TX_MAX_WAIT_US)
    {
        while ((int32_t)(fire - (uint32_t)otPlatRadioGetNow(aInstance)) > 0)
        {
        }
        return 0;
    }
    if (wait > 0)
    {
        sCslTxFar++; /* implausibly far away: send at once, as before */
        return 0;
    }
    if ((uint32_t)-wait > sCslTxLateMax)
    {
        sCslTxLateMax = (uint32_t)-wait;
    }
    return (uint32_t)-wait;
}

#if defined(CONFIG_BUILD_COMPONENT_CLI)
static int cli_cmd_csltx(int argc, char **argv, cb_shell_out_t log_out, void *pExtra)
{
    OT_UNUSED_VARIABLE(pExtra);
    if (argc > 1 && strcmp(argv[1], "clear") == 0)
    {
        sCslTxTimed = sCslTxLate = sCslTxSkipped = sCslTxFar = sCslTxLateMax = 0;
        sCslTxLogN = 0;
        sCslLagMax = sCslLagSum = sCslAckMax = sCslAckSum = sCslAckN = 0;
        sCslAckMin = UINT32_MAX;
        log_out("csltx cleared\r\n");
        return 0;
    }
    if (argc > 1 && strcmp(argv[1], "log") == 0)
    {
        static const char pwr_ch[4] = {'t', 'D', 'S', 'N'};
        uint32_t n = sCslTxLogN < CSL_TX_LOG_N ? sCslTxLogN : CSL_TX_LOG_N;

        log_out("late/skipped CSL transmissions (us). late: call after the send time.\r\n"
                "lag: call after OpenThread's alarm. rx/txd: since the last frame\r\n"
                "received / last transmit. ack: send command to ACK. pwr: RF power\r\n"
                "state at the call (N normal, S sleep, D deep sleep, t moving)\r\n");
        log_out("      target   late    lag      rx     txd    ack len seq pwr\r\n");
        for (uint32_t i = 0; i < n; i++)
        {
            const csl_tx_rec_t *r = &sCslTxLog[(sCslTxLogN - n + i) % CSL_TX_LOG_N];

            log_out("%12lu %6lu %6lu", (unsigned long)r->target, (unsigned long)r->late,
                    (unsigned long)r->alarm_lag);
            log_out(" %7lu %7lu", (unsigned long)r->since_rx, (unsigned long)r->since_txd);
            log_out(" %6lu %3u %3u", (unsigned long)r->to_ack, (unsigned)r->len, (unsigned)r->seq);
            log_out("   %c%s\r\n", r->pwr < 4 ? pwr_ch[r->pwr] : '?', r->skipped ? "  skipped" : "");
        }
        log_out("events %lu", (unsigned long)sCslTxLogN);
        log_out(", every timed frame: lag avg %lu max %lu", sCslTxTimed ? (unsigned long)(sCslLagSum / sCslTxTimed) : 0UL,
                (unsigned long)sCslLagMax);
        log_out(", ack min %lu avg %lu", sCslAckN ? (unsigned long)sCslAckMin : 0UL,
                sCslAckN ? (unsigned long)(sCslAckSum / sCslAckN) : 0UL);
        log_out(" max %lu (%lu)\r\n", (unsigned long)sCslAckMax, (unsigned long)sCslAckN);
        return 0;
    }
    log_out("csl tx: timed %lu, late %lu, skipped %lu", (unsigned long)sCslTxTimed,
            (unsigned long)sCslTxLate, (unsigned long)sCslTxSkipped);
    log_out(", far %lu, latest %lu us (skip over %lu us)\r\n", (unsigned long)sCslTxFar,
            (unsigned long)sCslTxLateMax, (unsigned long)OT_PORT_CSL_TX_LATE_MAX_US);
    return 0;
}

const sh_cmd_t g_cli_cmd_csltx STATIC_CLI_CMD_ATTRIBUTE = {
    .pCmd_name   = "csltx",
    .pDescription = "CSL transmit timing (csltx [clear|log])",
    .cmd_exec    = cli_cmd_csltx,
};
#endif
#endif

/* Keep the RF processor awake through the security step of a timed CSL IE
 * frame. It goes to sleep when left alone for about a millisecond, and a
 * send command that meets it asleep puts the frame on air ~0.5 ms late. Set
 * only around radioProcessTransmitSecurity() below; crypto/aes_alt.c reads
 * the radio clock before every AES block while it is set. */
volatile bool otPortCslIeTxEncrypting;

#if OPENTHREAD_CONFIG_MAC_CSL_RECEIVER_ENABLE && OT_PORT_CSL_IE_TIMED_TX && (OT_PORT_CSL_TX_LEAD_BASE_US > 0)
#define CSL_IE_TIMED 1
/* A frame carrying our CSL IE: everything that takes a varying time is done
 * before its send time. This is the time from the send command to air, us;
 * 0 = the parent's lead (cslTxLead). */
#ifndef OT_PORT_CSL_IE_TX_LEAD_US
#define OT_PORT_CSL_IE_TX_LEAD_US 0
#endif

/* Each such frame, for "cslie log": when it was planned on air, and when it
 * really was, worked back from the radio's ACK stamp. Radio time, us. */
#define CSL_IE_LOG_N 32
typedef struct {
    uint32_t air;  /* planned on-air time: its phase is in the IE */
    uint32_t fire; /* planned send time */
    uint32_t send; /* the work done, ready to send */
    uint32_t ack;  /* ACK stamp (corrected radio time), 0 = no ACK */
    uint8_t  len;  /* our PSDU length with FCS */
    uint8_t  ack_len;
    uint8_t  pwr;  /* RF power state before the work (see rfPowerState) */
    uint8_t  seq;
    /* where the work's time goes, for "cslie steps" (2026-12-20: frames go
     * on air ~0.5 ms late when the work leaves under ~1.25 ms before the
     * send). us since the send time was chosen, 0xFFFF = more: */
    uint16_t d[4];     /* after: channel set, wake-up + CSL IE, frame counter
                          read, security */
    uint16_t d_cmd;    /* time spent in the send command call */
    uint8_t  pwr_send; /* RF power state right before the send command */
} csl_ie_rec_t;
/* only logging: no effect on when the frame is sent */
#define CSL_IE_STAMP(i)                                                         \
    do                                                                          \
    {                                                                           \
        if (cslIeTimed)                                                         \
        {                                                                       \
            uint32_t el = otPlatAlarmMicroGetNow() - (cslIeFire - OT_PORT_CSL_IE_TX_MARGIN_US); \
            cslIeD[i]   = el > 0xFFFF ? 0xFFFF : (uint16_t)el;                  \
        }                                                                       \
    } while (0)
static csl_ie_rec_t     sCslIeLog[CSL_IE_LOG_N];
static uint32_t         sCslIeLogN, sCslIeLate, sCslIeLateMax, sCslIeNoAck;
static volatile int32_t sCslIeLogOpen = -1; /* entry waiting for its ACK */
static int32_t          sCslIeErrMin = INT32_MAX, sCslIeErrMax = INT32_MIN;
static int32_t          sCslIeErrSum;
static uint32_t         sCslIeErrN;
/* The send-to-air time follows the IE frames' own on-air error (1/8 each).
 * Frames over CSL_IE_ADAPT_MAX_LEN bytes are left out. us, added to the lead. */
#define CSL_IE_ADAPT_MAX_LEN 100
#define CSL_IE_ADAPT_MAX_US  500
#define CSL_IE_ADAPT_DIV     8
static int32_t sCslIeLeadAdj;

/* Our frame's SHR start minus the planned time. The ACK stamp is 130 us after
 * the ACK ends (as for the ACK timestamp in _TxDoneEvent); the ACK starts 192
 * us (turnaround) after our frame ends; a frame is (6 + PSDU) bytes of 32 us. */
static int32_t cslIeErr(const csl_ie_rec_t *r)
{
    uint32_t ackShr = r->ack - 130 - (6 + (uint32_t)r->ack_len) * 32;
    uint32_t ourShr = ackShr - 192 - (6 + (uint32_t)r->len) * 32;

    return (int32_t)(ourShr - r->air);
}

/* Called with the ACK stamp of the frame just sent, or 0 when there was none. */
static void cslIeAckSeen(uint32_t aAck, uint8_t aAckLen)
{
    int32_t open = sCslIeLogOpen;

    if (open < 0)
    {
        return;
    }
    sCslIeLogOpen = -1;
    if (aAck == 0)
    {
        sCslIeNoAck++;
        return;
    }
    csl_ie_rec_t *r = &sCslIeLog[open];
    int32_t       e;

    r->ack     = aAck;
    r->ack_len = aAckLen;
    e          = cslIeErr(r);
    if (r->len <= CSL_IE_ADAPT_MAX_LEN && e > -2000 && e < 2000)
    {
        /* + e: on air later than planned: the lead was too short */
        int32_t adj = sCslIeLeadAdj + e / CSL_IE_ADAPT_DIV;

        sCslIeLeadAdj = adj > CSL_IE_ADAPT_MAX_US ? CSL_IE_ADAPT_MAX_US
                      : adj < -CSL_IE_ADAPT_MAX_US ? -CSL_IE_ADAPT_MAX_US : adj;
    }
    if (e > -100000 && e < 100000)
    {
        sCslIeErrSum += e;
        sCslIeErrN++;
        if (e < sCslIeErrMin)
        {
            sCslIeErrMin = e;
        }
        if (e > sCslIeErrMax)
        {
            sCslIeErrMax = e;
        }
    }
}

#if defined(CONFIG_BUILD_COMPONENT_CLI)
static int cli_cmd_cslie(int argc, char **argv, cb_shell_out_t log_out, void *pExtra)
{
    OT_UNUSED_VARIABLE(pExtra);
    if (argc > 1 && strcmp(argv[1], "clear") == 0)
    {
        sCslIeLogN = sCslIeLate = sCslIeLateMax = sCslIeNoAck = 0;
        sCslIeErrSum = 0;
        sCslIeErrN   = 0;
        sCslIeErrMin = INT32_MAX;
        sCslIeErrMax = INT32_MIN;
        log_out("cslie cleared\r\n");
        return 0;
    }
    if (argc > 1 && strcmp(argv[1], "log") == 0)
    {
        static const char pwr_ch[4] = {'t', 'D', 'S', 'N'};
        uint32_t          n = sCslIeLogN < CSL_IE_LOG_N ? sCslIeLogN : CSL_IE_LOG_N;

        log_out("frames with our CSL IE (us). slack: send time minus the work's end\r\n"
                "(< 0: late). err: on air (from the ACK stamp) minus planned.\r\n"
                "pwr: RF power state before the work (N normal, S sleep, D deep sleep)\r\n");
        log_out("         air  slack    err len ack seq pwr\r\n");
        for (uint32_t i = 0; i < n; i++)
        {
            const csl_ie_rec_t *r = &sCslIeLog[(sCslIeLogN - n + i) % CSL_IE_LOG_N];

            log_out("%12lu %6ld", (unsigned long)r->air, (long)(int32_t)(r->fire - r->send));
            if (r->ack)
            {
                log_out(" %6ld", (long)cslIeErr(r));
            }
            else
            {
                log_out("      -");
            }
            /* the shell passes at most 3 arguments through (printf(fmt) only) */
            log_out(" %3u %3u %3u", (unsigned)r->len, (unsigned)r->ack_len, (unsigned)r->seq);
            log_out("   %c\r\n", r->pwr < 4 ? pwr_ch[r->pwr] : '?');
        }
    }
    if (argc > 1 && strcmp(argv[1], "steps") == 0)
    {
        static const char pwr_ch[4] = {'t', 'D', 'S', 'N'};
        uint32_t          n = sCslIeLogN < CSL_IE_LOG_N ? sCslIeLogN : CSL_IE_LOG_N;

        /* the shell passes at most 3 arguments through (printf(fmt) only) */
        log_out("steps: us since the send time was chosen, after each step of the\r\n"
                "work: chan (channel set), ie (wake-up + CSL IE), fc (frame counter\r\n"
                "read), sec (security), ready (frame copied; then the wait). cmd: us\r\n"
                "in the send command. pwr: RF power state before the work / before\r\n"
                "the send. err: on air minus planned\r\n");
        log_out("step air chan ie fc sec ready cmd pwr len err\r\n");
        for (uint32_t i = 0; i < n; i++)
        {
            const csl_ie_rec_t *r = &sCslIeLog[(sCslIeLogN - n + i) % CSL_IE_LOG_N];

            log_out("step %lu %u %u", (unsigned long)r->air, (unsigned)r->d[0], (unsigned)r->d[1]);
            log_out(" %u %u %ld", (unsigned)r->d[2], (unsigned)r->d[3],
                    (long)(int32_t)(r->send - (r->fire - OT_PORT_CSL_IE_TX_MARGIN_US)));
            log_out(" %u %c%c", (unsigned)r->d_cmd, r->pwr < 4 ? pwr_ch[r->pwr] : '?',
                    r->pwr_send < 4 ? pwr_ch[r->pwr_send] : '?');
            if (r->ack)
            {
                log_out(" %u %ld\r\n", (unsigned)r->len, (long)cslIeErr(r));
            }
            else
            {
                log_out(" %u -\r\n", (unsigned)r->len);
            }
        }
        log_out("steps end\r\n");
        return 0;
    }
    log_out("csl ie: frames %lu, late %lu (latest %lu us)", (unsigned long)sCslIeLogN,
            (unsigned long)sCslIeLate, (unsigned long)sCslIeLateMax);
    log_out(", no ack %lu, lead %ld us", (unsigned long)sCslIeNoAck,
            (long)(OT_PORT_CSL_IE_TX_LEAD_US + sCslIeLeadAdj));
    if (sCslIeErrN)
    {
        log_out(", err min %ld avg %ld", (long)sCslIeErrMin, (long)(sCslIeErrSum / (int32_t)sCslIeErrN));
        log_out(" max %ld (%lu)", (long)sCslIeErrMax, (unsigned long)sCslIeErrN);
    }
    log_out("\r\n");
    return 0;
}

const sh_cmd_t g_cli_cmd_cslie STATIC_CLI_CMD_ATTRIBUTE = {
    .pCmd_name    = "cslie",
    .pDescription = "timing of frames with our CSL IE (cslie [clear|log|steps])",
    .cmd_exec     = cli_cmd_cslie,
};
#endif
#endif

#if OPENTHREAD_CONFIG_MAC_CSL_RECEIVER_ENABLE
/* CSL clock tracking. Every frame received in a CSL window is a measurement:
 * its timestamp minus the sample time it was sent for, over the time since
 * our last frame. The radio clock correction (ot_alarm.c) is moved by a part
 * of that each time. Only the time the host MCU was asleep is corrected: the
 * radio clock runs at a steady rate then; awake it does not. 1 = on. */
#ifndef OT_PORT_CSL_CLOCK_TRACK
#define OT_PORT_CSL_CLOCK_TRACK 0
#endif
#ifndef OT_PORT_RTC_SLEEP_PPB
#define OT_PORT_RTC_SLEEP_PPB 0 /* starting sleep rate, see ot_alarm.c */
#endif
#if OT_PORT_CSL_CLOCK_TRACK
#define CSL_TRACK_MIN_T_US   500000UL   /* shorter: the rate is too noisy */
#define CSL_TRACK_MAX_T_US   120000000UL
#define CSL_TRACK_MAX_ERR_US 4000       /* larger: not a frame for that sample */
#define CSL_TRACK_GAIN_PCT   30         /* part of the measured error taken off */
#define CSL_TRACK_STEP_PPB   50000      /* largest change per frame */
#define CSL_TRACK_MIN_SLEEP_US 200000UL /* less time asleep says nothing of that rate */
#define CSL_TRACK_MIN_SLEEP_PCT 50      /* asleep for less of the gap: not used */
#define CSL_TRACK_MAX_PPB    600000     /* largest correction */
#define CSL_TRACK_LOG_N      32

typedef struct {
    uint32_t ts;  /* frame timestamp (corrected) */
    uint32_t t;   /* since our last acknowledged frame, us */
    int32_t  err; /* timestamp minus its sample time, us */
    int32_t  ppb; /* correction of the time awake after this frame */
    int32_t  sppb; /* correction of the time asleep after this frame */
    uint32_t slp; /* of t, the time asleep, us */
    uint8_t  len;
    uint8_t  used;
} csl_track_rec_t;
static csl_track_rec_t sCslTrackLog[CSL_TRACK_LOG_N];
static uint32_t        sCslTrackN, sCslTrackUsed;
static volatile uint32_t sCslSyncCor;   /* ACK of our last frame (corrected) */
static volatile uint32_t sCslSyncSleep; /* total time asleep at that ACK */
static volatile bool     sCslSyncValid;
static bool              sCslTrackOn = true;

/* A frame received while CSL is on: measure, and move the correction. Runs in
 * the radio task (the correction reads the radio clock). */
static void cslTrackFrame(const otRadioFrame *aFrame)
{
    if (sCslPeriod == 0 || !sCslSyncValid)
    {
        return;
    }
    uint32_t ts  = (uint32_t)aFrame->mInfo.mRxInfo.mTimestamp;
    int32_t  per = (int32_t)(sCslPeriod * OT_US_PER_TEN_SYMBOLS);
    int32_t  d   = (int32_t)(ts - sCslSampleTime);
    /* the sample this frame was sent for: the nearest one */
    int32_t n   = (d >= 0 ? d + per / 2 : d - per / 2) / per;
    int32_t err = d - n * per;
    uint32_t t  = ts - sCslSyncCor;
    csl_track_rec_t *r = &sCslTrackLog[sCslTrackN % CSL_TRACK_LOG_N];

    memset(r, 0, sizeof(*r));
    r->ts  = ts;
    r->t   = t;
    r->err = err;
    uint32_t slp = otPortRtcSleepUs() - sCslSyncSleep; /* asleep since the sync */

    if (slp > t)
    {
        slp = t;
    }
    r->len  = (uint8_t)aFrame->mLength;
    r->slp  = slp;
    r->ppb  = otPortRtcPpbGet();
    r->sppb = otPortRtcSleepPpbGet();
    sCslTrackN++;
    if (!sCslTrackOn || t < CSL_TRACK_MIN_T_US || t > CSL_TRACK_MAX_T_US ||
        err > CSL_TRACK_MAX_ERR_US || err < -CSL_TRACK_MAX_ERR_US)
    {
        return;
    }
    /* Learn only from gaps spent mostly asleep, and correct only the time
     * asleep: err = (asleep rate left) * asleep + (what the time awake is off
     * by, not corrected). + err: the frame came late, our clock ran fast. */
    if (slp < CSL_TRACK_MIN_SLEEP_US || (uint64_t)slp * 100 < (uint64_t)t * CSL_TRACK_MIN_SLEEP_PCT)
    {
        return;
    }
    double  xs   = (double)slp / 1e6;                                     /* s asleep */
    int32_t step = (int32_t)((double)err * CSL_TRACK_GAIN_PCT / 100.0 / xs * 1000.0); /* ppb */
    int32_t sppb = otPortRtcSleepPpbGet();

    if (step > CSL_TRACK_STEP_PPB)
    {
        step = CSL_TRACK_STEP_PPB;
    }
    if (step < -CSL_TRACK_STEP_PPB)
    {
        step = -CSL_TRACK_STEP_PPB;
    }
    sppb += step;
    if (sppb > CSL_TRACK_MAX_PPB)
    {
        sppb = CSL_TRACK_MAX_PPB;
    }
    if (sppb < -CSL_TRACK_MAX_PPB)
    {
        sppb = -CSL_TRACK_MAX_PPB;
    }
    otPortRtcSleepPpbSet(sppb);
    r->sppb = sppb;
    r->used = 1;
    sCslTrackUsed++;
}

/* CSL window by the time since the last sync (OT_PORT_CSL_WINDOW_ADAPT, for a
 * window the MCU opens). OpenThread books one wide enough for a long gap; the
 * port opens it later and closes it earlier when the child's clock had little
 * time to go wrong. Each side of the sample time gets
 *     MIN_US + gap * PPM, at most MAX_US.
 * ot_alarm.c asks here for the time of every microsecond alarm. */
#if (OT_PORT_CSL_WINDOW_ADAPT == 1)
#if defined(OT_PORT_RECEIVE_TIMING) && (OT_PORT_RECEIVE_TIMING == 1)
#error "OT_PORT_CSL_WINDOW_ADAPT is for windows the MCU opens, not receive-at"
#endif
#define CSL_WINDOW_NEAR_US  40000UL /* an alarm this near a sample time is the window's */
#define CSL_WINDOW_QUIET_MS 30      /* a frame this recent: leave the closing to OpenThread */
static TickType_t sCslRxTick; /* the last frame handed over */
static bool       sCslRxSeen;
static uint32_t   sCslWinLater, sCslWinClosed, sCslWinKept;

static uint32_t cslWindowSide(uint32_t aSample)
{
    int32_t  gap  = (int32_t)(aSample - sCslSyncCor);
    uint64_t side = OT_PORT_CSL_WINDOW_MIN_US;

    if (gap > 0)
    {
        side += (uint64_t)gap * OT_PORT_CSL_WINDOW_PPM / 1000000;
    }
    return side > OT_PORT_CSL_WINDOW_MAX_US ? OT_PORT_CSL_WINDOW_MAX_US : (uint32_t)side;
}

/* aFire: the time OpenThread wants the alarm. Moved when it is the start or
 * the end of a CSL window that may be shorter. */
otPortCslWindowMove_t otPortCslWindowAlarm(uint32_t aNow, uint32_t *aFire)
{
    int32_t per = (int32_t)(sCslPeriod * OT_US_PER_TEN_SYMBOLS);

    if (per == 0 || !sCslSyncValid || otRadio_var.pTxFrame != NULL)
    {
        return OT_PORT_CSL_WINDOW_NONE;
    }
    int32_t before = (int32_t)(sCslSampleTime - *aFire) % per; /* up to the next sample time */

    if (before < 0)
    {
        before += per;
    }
    int32_t after = per - before; /* since the previous one */

    if (sState == OT_RADIO_STATE_SLEEP && sAuto_State_Set == false && before < per / 2 &&
        before < (int32_t)CSL_WINDOW_NEAR_US)
    {
        uint32_t sample = *aFire + (uint32_t)before;
        int32_t  lead   = (int32_t)(cslWindowSide(sample) + OT_PORT_CSL_WINDOW_OPEN_US);

        if (lead < before)
        {
            *aFire = sample - (uint32_t)lead;
            return OT_PORT_CSL_WINDOW_OPEN;
        }
    }
    else if (sState == OT_RADIO_STATE_RECEIVE && after < per / 2 && after < (int32_t)CSL_WINDOW_NEAR_US)
    {
        uint32_t sample = *aFire - (uint32_t)after;
        int32_t  close  = (int32_t)(cslWindowSide(sample) + OT_PORT_CSL_WINDOW_CLOSE_US);

        if (close < after && (int32_t)(sample + (uint32_t)close - aNow) > 0)
        {
            *aFire = sample + (uint32_t)close;
            return OT_PORT_CSL_WINDOW_CLOSE;
        }
    }
    return OT_PORT_CSL_WINDOW_NONE;
}

/* OT task: the shorter window opens / is over */
void otPortCslWindowDone(otPortCslWindowMove_t aMove)
{
    bool quiet = !sCslRxSeen || (TickType_t)(xTaskGetTickCount() - sCslRxTick) >= pdMS_TO_TICKS(CSL_WINDOW_QUIET_MS);
    bool empty;

    if (aMove == OT_PORT_CSL_WINDOW_OPEN)
    {
        sCslWinLater++;
        return;
    }
    OT_ENTER_CRITICAL();
    empty = utils_dlist_empty(&otRadio_var.rxFrameList);
    OT_EXIT_CRITICAL();
    /* not while sending, nor after a frame: a poll, a fragment or our answer
     * may be next. sState stays: OpenThread still counts the window as open and
     * puts the radio to sleep itself at its end. */
    if (sState != OT_RADIO_STATE_RECEIVE || sAuto_State_Set != true || otRadio_var.pTxFrame != NULL || !quiet || !empty)
    {
        sCslWinKept++;
        return;
    }
    lmac15p4_auto_state_set(false);
    sAuto_State_Set = false;
    sCslWinClosed++;
}
#endif

#if defined(CONFIG_BUILD_COMPONENT_CLI)
static int cli_cmd_csltrack(int argc, char **argv, cb_shell_out_t log_out, void *pExtra)
{
    OT_UNUSED_VARIABLE(pExtra);
    if (argc > 1 && (strcmp(argv[1], "on") == 0 || strcmp(argv[1], "off") == 0))
    {
        sCslTrackOn = strcmp(argv[1], "on") == 0;
    }
    if (argc > 1 && strcmp(argv[1], "clear") == 0)
    {
        sCslTrackN = sCslTrackUsed = 0;
    }
    if (argc > 1 && strcmp(argv[1], "reset") == 0)
    {
        sCslTrackN = sCslTrackUsed = 0; /* start over from the built-in values */
        otPortRtcPpbSet(0);
        otPortRtcSleepPpbSet(OT_PORT_RTC_SLEEP_PPB);
    }
    if (argc > 1 && strcmp(argv[1], "log") == 0)
    {
        uint32_t n = sCslTrackN < CSL_TRACK_LOG_N ? sCslTrackN : CSL_TRACK_LOG_N;

        log_out("CSL frames (us): err = timestamp minus its sample time, t = since\r\n"
                "our last acknowledged frame, asleep = of t in low power. Clock\r\n"
                "correction after the frame (ppb): of the time awake (fixed), of the\r\n"
                "time asleep (learnt from gaps at least half asleep). used: learnt from\r\n");
        log_out("          ts         t    err    awake   asleep(ppb)  asleep(us) len used\r\n");
        for (uint32_t i = 0; i < n; i++)
        {
            const csl_track_rec_t *r = &sCslTrackLog[(sCslTrackN - n + i) % CSL_TRACK_LOG_N];

            /* the shell passes at most 3 arguments through */
            log_out("%12lu %9lu %6ld", (unsigned long)r->ts, (unsigned long)r->t, (long)r->err);
            log_out(" %8ld %8ld %12lu", (long)r->ppb, (long)r->sppb, (unsigned long)r->slp);
            log_out(" %3u %u\r\n", (unsigned)r->len, (unsigned)r->used);
        }
    }
#if (OT_PORT_CSL_WINDOW_ADAPT == 1)
    log_out("csl window: opened later %lu, closed earlier %lu, kept %lu\r\n", (unsigned long)sCslWinLater,
            (unsigned long)sCslWinClosed, (unsigned long)sCslWinKept);
#endif
    log_out("csl track: %s, frames %lu, used %lu", sCslTrackOn ? "on" : "off", (unsigned long)sCslTrackN,
            (unsigned long)sCslTrackUsed);
    log_out(", correction %ld ppb, asleep %ld ppb\r\n", (long)otPortRtcPpbGet(), (long)otPortRtcSleepPpbGet());
    return 0;
}

const sh_cmd_t g_cli_cmd_csltrack STATIC_CLI_CMD_ATTRIBUTE = {
    .pCmd_name    = "csltrack",
    .pDescription = "CSL clock tracking (csltrack [on|off|clear|reset|log])",
    .cmd_exec     = cli_cmd_csltrack,
};
#endif
#endif
#endif

/**
 * @brief                               Begin the transmit sequence on the radio.
 *
 *                                      The caller must from the IEEE 802.15.4 frame in the buffer provided by
 *                                      otPlatRadioTransmitBuffer() before requesting transmission. The channel
 *                                      and transmit power are also include in otRadioFrame structure.
 *
 *                                      The transmit sequence consists of:
 *                                          1. Transitioning the radio to Transmit from on of following state:
 *                                              * Receive if Rx is on when the device idle or OT_RADIO_CAPS_SLEEP_TO_TX
 *                                                is not supported.
 *                                              * Sleep if Rx is off when the device is idle or OT_RADIO_CAPS_SLEEP_TO_TX
 *                                                is supported.
 *                                          2. Transmits the psdu on the given channel and at the given transmit power.
 *
 * @param aInstance                     The OpenThread instance structure.
 * @param aFrame                        A pointer to the frame to be transmitted.
 * @return otError                      OT_ERROR_NONE               Successfully transitioned to Transmit.
 *                                      OT_ERROR_INVALID_STATE      The radio was not in Receive state.
 */
#if defined(OT_PORT_RECEIVE_TIMING) && (OT_PORT_RECEIVE_TIMING == 1)
/* 1 = send each window to the radio once and book it again right after a
 * transmission; 0 = pass every OpenThread request straight to the radio. */
#ifndef OT_PORT_RX_AT_ONCE
#define OT_PORT_RX_AT_ONCE 1
#endif
/* Receive-at state, see otPlatRadioReceiveAt(). */
static bool     sRxAtValid;   /* the window below is booked on the radio */
static bool     sRxAtRebook;  /* it was booked before the last transmission */
static uint8_t  sRxAtChannel;
static uint32_t sRxAtStart;
static uint32_t sRxAtDuration;
/* Counters read by the "csltime" CLI command (test build). */
uint32_t otPortRxAtSent;      /* receive-at commands sent to the radio */
uint32_t otPortRxAtLate;      /* ... sent less than 2 ms before the window start */
uint32_t otPortRxAtRebook;    /* ... sent again right after a transmission */

/* A transmission seems to drop the radio's pending receive reservation, and
 * OpenThread books the window again only later, often too late for a 200 us
 * lead. Book it again as soon as the transmission is done, or when OpenThread
 * puts the radio to sleep (OT_PORT_RX_AT_REBOOK_ON_SLEEP). */
static void rxAtRebookAfterTx(void)
{
    if (sRxAtRebook && !sRxAtValid &&
        (int32_t)(sRxAtStart + sRxAtDuration - (uint32_t)otPlatTimeGet()) > 0)
    {
        lmac15p4_csl_receive_at_set(otPortRtcCorToRaw(sRxAtStart), sRxAtDuration);
        sRxAtValid = true;
        otPortRxAtSent++;
        otPortRxAtRebook++;
    }
    sRxAtRebook = false;
}

#endif

otError otPlatRadioTransmit(otInstance *aInstance, otRadioFrame *aFrame)
{
    OT_UNUSED_VARIABLE(aInstance);
    OT_UNUSED_VARIABLE(aFrame);
#if defined(OT_PORT_RECEIVE_TIMING) && (OT_PORT_RECEIVE_TIMING == 1)
#if OT_PORT_RX_AT_ONCE
    /* a transmission seems to drop the radio's pending receive reservation;
     * keep a rebook still owed by an earlier transmission (several polls in
     * a row before the radio is put to sleep) */
    sRxAtRebook = sRxAtRebook || sRxAtValid;
    sRxAtValid  = false;
#endif
#endif

    assert(aInstance != NULL);
    assert(aFrame != NULL);

    static uint32_t tx_timerWraps = 0U, tx_prev32Time = 0U;       

    uint8_t tx_control = TX_CONTROL_CSMACA_MASK;
    uint8_t temp[OT_RADIO_FRAME_MAX_SIZE + 4];    

    otError error = OT_ERROR_INVALID_STATE;

#ifdef OT_PORT_CSL_TX_MAX_CSMA_BACKOFFS
    setTxCsmaBackoffs(aFrame); /* before the wait: it takes time */
#endif
#if (OT_PORT_CSL_TX_LEAD_BASE_US > 0)
    uint32_t callNow = (uint32_t)otPlatRadioGetNow(aInstance);
    uint8_t  callPwr = rfPowerState();
    uint32_t cslTxLate = waitForCslTxTime(aInstance, aFrame);
    bool     cslTimed  = aFrame->mInfo.mTxInfo.mTxDelayBaseTime != 0 || aFrame->mInfo.mTxInfo.mTxDelay != 0;
    uint32_t alarmLag  = 0;

    if (cslTimed)
    {
#if (OPENTHREAD_CONFIG_PLATFORM_USEC_TIMER_ENABLE == 1)
        uint32_t tgt;
        uint8_t  arms;
        bool     awake;

        ot_alarmMicroDebug(&tgt, &arms, &awake);
        alarmLag = callNow - tgt;
        if (alarmLag > 1000000)
        {
            alarmLag = 0; /* no alarm behind this call */
        }
#endif /* without the microsecond timer (RCP) there is no alarm to compare with */
        sCslLagSum += alarmLag;
        if (alarmLag > sCslLagMax)
        {
            sCslLagMax = alarmLag;
        }
        if (cslTxLate > 0)
        {
            csl_tx_rec_t *r = &sCslTxLog[sCslTxLogN % CSL_TX_LOG_N];

            memset(r, 0, sizeof(*r));
            r->target    = aFrame->mInfo.mTxInfo.mTxDelayBaseTime + aFrame->mInfo.mTxInfo.mTxDelay;
            r->call      = callNow;
            r->late      = cslTxLate;
            r->alarm_lag = alarmLag;
            r->since_rx  = callNow - sLastRxCor;
            r->since_txd = callNow - sLastTxCall;
            r->len       = aFrame->mLength;
            r->seq       = otMacFrameGetSequence(aFrame);
            r->pwr       = callPwr;
            r->skipped   = cslTxLate > OT_PORT_CSL_TX_LATE_MAX_US;
            sCslTxLogOpen = r->skipped ? -1 : (int32_t)(sCslTxLogN % CSL_TX_LOG_N);
            sCslTxLogN++;
        }
        else
        {
            sCslTxLogOpen = -1;
        }
    }
    sLastTxCall = callNow;
    sCslTxTimedOut = false;
#endif
#if OPENTHREAD_CONFIG_MAC_CSL_RECEIVER_ENABLE && OT_PORT_CSL_IE_TIMED_TX && (OT_PORT_CSL_TX_LEAD_BASE_US > 0)
    /* A frame with our CSL IE tells the parent when we listen. Pick the on-air
     * time now, put its phase in the IE, and send it at that time, the way a
     * parent sends a CSL frame. */
    bool     cslIeTimed = false;
    uint16_t cslIePhase = 0;
    uint32_t cslIeFire  = 0;
    uint32_t cslIeAir   = 0;
    uint8_t  cslIePwr   = 0;
    uint16_t cslIeD[4]  = {0, 0, 0, 0};

    if (sCslPeriod > 0 && !aFrame->mInfo.mTxInfo.mIsHeaderUpdated &&
        aFrame->mInfo.mTxInfo.mTxDelayBaseTime == 0 && aFrame->mInfo.mTxInfo.mTxDelay == 0)
    {
        uint32_t lead = OT_PORT_CSL_IE_TX_LEAD_US > 0 ? (uint32_t)(OT_PORT_CSL_IE_TX_LEAD_US + sCslIeLeadAdj)
                                                      : (uint32_t)cslTxLead(aFrame->mLength);

        /* wake the RF processor first: its wake-up (~1.6 ms from deep sleep)
         * then happens inside the margin instead of between the wait and air */
        cslIePwr = rfPowerState();
        RfMcu_HostCtrlAhb(COMM_SUBSYSTEM_HOST_CTRL_WAKE_UP);
        cslIeFire = otPlatAlarmMicroGetNow() + OT_PORT_CSL_IE_TX_MARGIN_US;
        cslIeAir  = cslIeFire + lead;

        cslIePhase = cslPhaseAt(cslIeAir + OT_PORT_CSL_IE_TX_OFFSET_US);
        /* the wait for cslIeFire is right before the send command below, after
         * the channel, IE, frame counter and security work */
        cslIeTimed = true;
    }
#endif

    if (otRadio_var.pTxFrame == NULL) 
    {
        otRadio_var.pTxFrame = aFrame;
        //if (sCurrentChannel != aFrame->mChannel)
        {
            sCurrentChannel = aFrame->mChannel;
#if defined(CONFIG_OT_BAND_SUBG_915)
            ot_radio_subg_frequency_set(OT_BAND_FREQUENCY_KHZ(sCurrentChannel)); /* kHz */
#elif defined(CONFIG_OT_BAND_2P4G)
            lmac15p4_channel_set((lmac154_channel_t)(sCurrentChannel - kMinChannel));
#endif
        }
    }
#ifdef CSL_IE_TIMED
    CSL_IE_STAMP(0);
#endif
#if (OT_PORT_CSL_TX_LEAD_BASE_US > 0)
    if (cslTxLate > 0 && otRadio_var.pTxFrame == aFrame)
    {
        if (cslTxLate > OT_PORT_CSL_TX_LATE_MAX_US)
        {
            /* too late for the child's window: report a channel access
             * failure, OpenThread sends the frame again in the next slot */
            sCslTxSkipped++;
            otPlatRadioTxStarted(aInstance, aFrame);
            OT_NOTIFY(OT_SYSTEM_EVENT_RADIO_TX_CCA_FAIL);
            return OT_ERROR_NONE;
        }
        sCslTxLate++;
    }
#endif
    RfMcu_HostCtrlAhb(COMM_SUBSYSTEM_HOST_CTRL_WAKE_UP);
#if OPENTHREAD_CONFIG_MAC_CSL_RECEIVER_ENABLE
    if(sCslPeriod > 0 && !aFrame->mInfo.mTxInfo.mIsHeaderUpdated)
    {
#if OT_PORT_CSL_IE_TIMED_TX && (OT_PORT_CSL_TX_LEAD_BASE_US > 0)
        otMacFrameSetCslIe(aFrame, (uint16_t)sCslPeriod,
                           cslIeTimed ? cslIePhase : getCslPhase(aFrame->mLength));
#else
        otMacFrameSetCslIe(aFrame, (uint16_t)sCslPeriod, getCslPhase(aFrame->mLength));
#endif
        aFrame->mInfo.mTxInfo.mCsmaCaEnabled = false;
    }
#endif
#ifdef CSL_IE_TIMED
    CSL_IE_STAMP(1);
#endif
    /* The RF also takes frame counters (secured enhanced ACKs), and every
     * transmit below reloads its counter with ours. Catch up before the header
     * is written, also for unsecured frames, so a value is never reused. */
    {
        uint32_t hw_fc = lmac15p4_frame_counter_get();

        OT_ENTER_CRITICAL();
        /* unsigned difference: a value behind ours wraps to a large number */
        if (sRfFrameCounterLoaded && (hw_fc - sMacFrameCounter) < RF_FRAME_COUNTER_MAX_AHEAD)
        {
            sMacFrameCounter = hw_fc + 1;
        }
        OT_EXIT_CRITICAL();
    }
#ifdef CSL_IE_TIMED
    CSL_IE_STAMP(2);
    otPortCslIeTxEncrypting = cslIeTimed;
#endif
    radioProcessTransmitSecurity(aFrame);
#ifdef CSL_IE_TIMED
    otPortCslIeTxEncrypting = false;
    CSL_IE_STAMP(3);
#endif
    if ((otRadio_var.pTxFrame->mPsdu[0] & IEEE802154_ACK_REQUEST))
    {
        tx_control |= TX_CONTROL_ACK_REQUEST_MASK;
    }
    tx_control |= TX_CONTROL_TX_FRAME_COUNTER_MASK;
    temp[0] = ((sMacFrameCounter >> 0) & 0xFF);
    temp[1] = ((sMacFrameCounter >> 8) & 0xFF);
    temp[2] = ((sMacFrameCounter >> 16) & 0xFF);
    temp[3] = ((sMacFrameCounter >> 24) & 0xFF);

    memcpy(temp + 4, otRadio_var.pTxFrame->mPsdu, otRadio_var.pTxFrame->mLength);
    if (aFrame->mInfo.mTxInfo.mCsmaCaEnabled == false)
    {
        tx_control ^= TX_CONTROL_CSMACA_MASK;
    }
#if (OT_PORT_CSL_TX_LEAD_BASE_US > 0)
    if (cslTimed)
    {
        sCslTxSend     = (uint32_t)otPlatRadioGetNow(aInstance);
        sCslTxTimedOut = true;
    }
#endif
#ifdef CSL_IE_TIMED
    if (cslIeTimed)
    {
        csl_ie_rec_t *r     = &sCslIeLog[sCslIeLogN % CSL_IE_LOG_N];
        uint32_t      ready = otPlatAlarmMicroGetNow();

        if ((int32_t)(cslIeFire - ready) > 0)
        {
            while ((int32_t)(cslIeFire - otPlatAlarmMicroGetNow()) > 0)
            {
            }
        }
        else
        {
            /* the work took longer than the margin: the frame goes out late
             * and its phase is off by as much (shown by "cslie") */
            sCslIeLate++;
            if (ready - cslIeFire > sCslIeLateMax)
            {
                sCslIeLateMax = ready - cslIeFire;
            }
        }
        memset(r, 0, sizeof(*r));
        r->air        = cslIeAir;
        r->fire       = cslIeFire;
        r->send       = ready; /* the work's end: slack = fire - send */
        r->len        = (uint8_t)aFrame->mLength;
        r->pwr        = cslIePwr;
        r->seq        = otMacFrameGetSequence(aFrame);
        memcpy(r->d, cslIeD, sizeof(r->d));
        r->pwr_send   = rfPowerState();
        sCslIeLogOpen = (int32_t)(sCslIeLogN % CSL_IE_LOG_N);
        sCslIeLogN++;
    }
    uint32_t cslIeCmd = cslIeTimed ? otPlatAlarmMicroGetNow() : 0;
#endif
    if(lmac15p4_tx_data_send(0, temp,
                          otRadio_var.pTxFrame->mLength + 2,
                          tx_control,
                          otMacFrameGetSequence(aFrame)) != 0)
    {
        log_error("Tx failed !");
        OT_NOTIFY(OT_SYSTEM_EVENT_RADIO_TX_NO_ACK);
    }
    else {
        sRfFrameCounterLoaded = true;
        hosal_lpm_ioctrl(HOSAL_LPM_SET_POWER_LEVEL, HOSAL_LOW_POWER_LEVEL_NORMAL);
    }

#ifdef CSL_IE_TIMED
    if (cslIeTimed)
    {
        uint32_t el = otPlatAlarmMicroGetNow() - cslIeCmd;

        sCslIeLog[(sCslIeLogN - 1) % CSL_IE_LOG_N].d_cmd = el > 0xFFFF ? 0xFFFF : (uint16_t)el;
    }
#endif
    otPlatRadioTxStarted(aInstance, aFrame);
    otRadio_var.tstx = otPlatTimeGet()+1;
    error = OT_ERROR_NONE;
    return error;
}

#if OPENTHREAD_CONFIG_MAC_CSL_RECEIVER_ENABLE
otError otPlatRadioEnableCsl(otInstance         *aInstance,
                             uint32_t            aCslPeriod,
                             otShortAddress      aShortAddr,
                             const otExtAddress *aExtAddr)
{
    OT_UNUSED_VARIABLE(aInstance);
    OT_UNUSED_VARIABLE(aShortAddr);
    OT_UNUSED_VARIABLE(aExtAddr);

    otError error = OT_ERROR_NONE;

    sCslPeriod = aCslPeriod;
#ifdef OT_PORT_CSL_MAX_FRAME_RETRIES
    /* The RF retransmits the same bytes, so a retry carries an old CSL phase
     * (about 4 ms more wrong each time). Limit the retries while CSL is on. */
    lmac15p4_mac_pib_set(MAC_PIB_UNIT_BACKOFF_PERIOD,
                         MAC_PIB_MAC_ACK_WAIT_DURATION,
                         MAC_PIB_MAC_MAX_BE,
                         MAC_PIB_MAC_MAX_CSMACA_BACKOFFS,
                         MAC_PIB_MAC_MAX_FRAME_TOTAL_WAIT_TIME,
                         (sCslPeriod > 0 && !OT_PORT_CSL_SW_RETX)
                             ? OT_PORT_CSL_MAX_FRAME_RETRIES
                             : OT_PORT_RF_FRAME_RETRIES,
                         MAC_PIB_MAC_MIN_BE);
#ifdef OT_PORT_CSL_TX_MAX_CSMA_BACKOFFS
    sMaxCsmaBackoffs = MAC_PIB_MAC_MAX_CSMACA_BACKOFFS; /* just written */
#endif
#endif
    if (sCslPeriod > 0)
    {
        lmac15p4_csl_receiver_ctrl(1, sCslPeriod);
    }
    else
    {
        lmac15p4_csl_receiver_ctrl(0, 0);
    }
    return error;
}

void otPlatRadioUpdateCslSampleTime(otInstance *aInstance, uint32_t aCslSampleTime)
{
    OT_UNUSED_VARIABLE(aInstance);

    sCslSampleTime = aCslSampleTime;
    /* The radio puts "sample time - its now" in the CSL IE of our enhanced
     * ACKs, sent within a few ms. Keep that difference in corrected time:
     * shift by the current offset only, do not rescale the whole period.
     * With no awake correction (ppb 0) the sleep correction still moves
     * corrected time away from radio time after every sleep, and the ACK
     * phase was off by that whole offset (2026-12-23): convert it then too.
     * With ppb 0 the conversion is only that offset, so no read of the radio
     * clock: that read delays the window booked right after this call. */
    if (otPortRtcPpbGet() != 0)
    {
        uint32_t raw = otPortRtcRawNow();
        lmac15p4_csl_sample_time_update(raw + (uint32_t)(int32_t)(aCslSampleTime - otPortRtcRawToCor(raw)));
    }
    else
    {
        lmac15p4_csl_sample_time_update(otPortRtcCorToRaw(aCslSampleTime));
    }
}


#endif // OPENTHREAD_CONFIG_MAC_CSL_RECEIVER_ENABLE

uint8_t otPlatRadioGetCslAccuracy(otInstance *aInstance)
{
    OT_UNUSED_VARIABLE(aInstance);
    //return spRFBCtrl->csl_accuracy_get();
#ifdef OT_PORT_CSL_ACCURACY
    return OT_PORT_CSL_ACCURACY; // ppm, set in CMakeLists
#else
    return 200;
#endif
}

uint8_t otPlatRadioGetCslUncertainty(otInstance *aInstance)
{
    OT_UNUSED_VARIABLE(aInstance);
    //return spRFBCtrl->csl_uncertainty_get();
#ifdef CONFIG_OT_DEVICE_TYPE_RCP
    return 255;
#elif defined(OT_PORT_CSL_UNCERTAINTY)
    return OT_PORT_CSL_UNCERTAINTY; // unit 10 us, set in CMakeLists
#else
    return 250;
#endif

}

#if OPENTHREAD_CONFIG_THREAD_VERSION >= OT_THREAD_VERSION_1_2
void otPlatRadioSetMacKey(otInstance             *aInstance,
                          uint8_t                 aKeyIdMode,
                          uint8_t                 aKeyId,
                          const otMacKeyMaterial *aPrevKey,
                          const otMacKeyMaterial *aCurrKey,
                          const otMacKeyMaterial *aNextKey,
                          otRadioKeyType          aKeyType)
{
    OT_UNUSED_VARIABLE(aInstance);
    OT_UNUSED_VARIABLE(aKeyIdMode);
    

    otEXPECT(aPrevKey != NULL && aCurrKey != NULL && aNextKey != NULL);

    sKeyId   = aKeyId;
    sKeyType = aKeyType;
    memcpy(&sPrevKey, aPrevKey, sizeof(otMacKeyMaterial));
    memcpy(&sCurrKey, aCurrKey, sizeof(otMacKeyMaterial));
    memcpy(&sNextKey, aNextKey, sizeof(otMacKeyMaterial));

    lmac15p4_key_set(0, sCurrKey.mKeyMaterial.mKey.m8);
exit:
    return;
}

/**
 * @brief                               The method sets the current MAC frame counter value.
 *
 * @param aInstance                     The OpenThread instance structure.
 * @param aMacFrameCounter              The MAC frame counter value.
 */
void otPlatRadioSetMacFrameCounter(otInstance *aInstance, uint32_t aMacFrameCounter)
{
    OT_UNUSED_VARIABLE(aInstance);
    

    sMacFrameCounter = aMacFrameCounter;
}
#endif

/**
 * @brief                               The method get the cca value.
 */
otError otPlatRadioGetCca(otInstance *aInstance, int8_t *aThreshold, uint16_t *turnaroundtime, uint16_t *duration)
{
    *aThreshold = -(sCCAThreshold);
    *turnaroundtime = sTurnaroundTime;
    *duration = sCCADuration;
    

    return OT_ERROR_NONE;
}

#if defined(OT_PORT_RECEIVE_TIMING) && (OT_PORT_RECEIVE_TIMING == 1)
/* OpenThread schedules each CSL window more than once. Send a window to the
 * radio only once; a changed start, length or channel is sent again. */
#define OT_PORT_RX_AT_SAME_US 50

static bool rxAtAlreadyScheduled(otInstance *aInstance, uint8_t aChannel, uint32_t aStart, uint32_t aDuration)
{
    uint32_t now = (uint32_t)otPlatRadioGetNow(aInstance);
    int32_t  dStart = (int32_t)(aStart - sRxAtStart);
    int32_t  dDuration = (int32_t)(aDuration - sRxAtDuration);

    return sRxAtValid && aChannel == sRxAtChannel &&
           dStart >= -OT_PORT_RX_AT_SAME_US && dStart <= OT_PORT_RX_AT_SAME_US &&
           dDuration >= -OT_PORT_RX_AT_SAME_US && dDuration <= OT_PORT_RX_AT_SAME_US &&
           (int32_t)(sRxAtStart + sRxAtDuration - now) > 0;
}
#endif

otError otPlatRadioReceiveAt(otInstance *aInstance,
                                                     uint8_t     aChannel,
                                                     uint32_t    aStart,
                                                     uint32_t    aDuration)
{
#if defined(OT_PORT_RECEIVE_TIMING) && (OT_PORT_RECEIVE_TIMING == 1)
#if OT_PORT_RX_AT_ONCE
    if (rxAtAlreadyScheduled(aInstance, aChannel, aStart, aDuration))
    {
        return OT_ERROR_NONE;
    }
#endif
    sRxAtValid    = true;
    sRxAtRebook   = false;
    sRxAtChannel  = aChannel;
    sRxAtStart    = aStart;
    sRxAtDuration = aDuration;
    otPortRxAtSent++;
    if ((int32_t)(aStart - (uint32_t)otPlatRadioGetNow(aInstance)) < 2000)
    {
        otPortRxAtLate++;
    }
#endif
    if (aChannel != sCurrentChannel)
    {
        sCurrentChannel = aChannel;
#if defined(CONFIG_OT_BAND_SUBG_915)
        ot_radio_subg_frequency_set(OT_BAND_FREQUENCY_KHZ(sCurrentChannel)); /* kHz */
#elif defined(CONFIG_OT_BAND_2P4G)
        lmac15p4_channel_set((lmac154_channel_t)(sCurrentChannel - kMinChannel));
#endif
    }
    lmac15p4_csl_receive_at_set(otPortRtcCorToRaw(aStart), aDuration);
    return OT_ERROR_NONE;
}

/**
 * @brief                               The method sets the cca value.
 * @return otError                                          OT_ERROR_NONE               Successfully set the transmit power.
 *                                      OT_ERROR_INVALID_ARGS       cca value is error.
 */
otError otPlatRadioSetCca(otInstance *aInstance, int8_t aThreshold, uint16_t turnaroundtime, uint16_t duration)
{
    // log_info("%s", __func__);
    
    if (aThreshold <= 0)
    {
        return OT_ERROR_INVALID_ARGS;
    }
    if (turnaroundtime <= 0)
    {
        return OT_ERROR_INVALID_ARGS;
    }
    if (duration <= 0)
    {
        return OT_ERROR_INVALID_ARGS;
    }
    sCCAThreshold = aThreshold;
    sTurnaroundTime = turnaroundtime;
    sCCADuration = duration;
    lmac15p4_phy_pib_set(sTurnaroundTime, sCCAMode, sCCAThreshold, sCCADuration);
    return OT_ERROR_NONE;
}

#if OPENTHREAD_CONFIG_MLE_LINK_METRICS_SUBJECT_ENABLE
otError otPlatRadioConfigureEnhAckProbing(otInstance          *aInstance,
        otLinkMetrics        aLinkMetrics,
        const otShortAddress aShortAddress,
        const otExtAddress *aExtAddress)
{
    OT_UNUSED_VARIABLE(aInstance);
    if ((aLinkMetrics.mLqi + aLinkMetrics.mLinkMargin + aLinkMetrics.mRssi) < 3 )
    {
        uint8_t temp_extaddr[OT_EXT_ADDRESS_SIZE];
        for (uint8_t i = 0; i < OT_EXT_ADDRESS_SIZE; i++)
        {
            temp_extaddr[i] = aExtAddress->m8[7 - i];
        }
        if (aLinkMetrics.mLqi)
        {
           lmac15p4_src_match_short_entry(3, (uint8_t *)&aShortAddress);
           lmac15p4_src_match_extended_entry(3, temp_extaddr);
        }
        else
        {
           lmac15p4_src_match_short_entry(4, (uint8_t *)&aShortAddress);
           lmac15p4_src_match_extended_entry(4, temp_extaddr);
        }

        if (aLinkMetrics.mLinkMargin)
        {
           lmac15p4_src_match_short_entry(5, (uint8_t *)&aShortAddress);
           lmac15p4_src_match_extended_entry(5, temp_extaddr);
        }
        else
        {
           lmac15p4_src_match_short_entry(6, (uint8_t *)&aShortAddress);
           lmac15p4_src_match_extended_entry(6, temp_extaddr);
        }

        if (aLinkMetrics.mRssi)
        {
           lmac15p4_src_match_short_entry(7, (uint8_t *)&aShortAddress);
           lmac15p4_src_match_extended_entry(7, temp_extaddr);
        }
        else
        {
            lmac15p4_src_match_short_entry(8, (uint8_t *)&aShortAddress);
            lmac15p4_src_match_extended_entry(8, temp_extaddr);
        }
    }

    return OT_ERROR_NONE;
}
#endif

static bool hasFramePending(const otRadioFrame *aFrame)
{
    bool         rval = false;
    otMacAddress src;

    otEXPECT_ACTION(sIsSrcMatchEnabled, rval = true);
    otEXPECT(otMacFrameGetSrcAddr(aFrame, &src) == OT_ERROR_NONE);

    switch (src.mType)
    {
    case OT_MAC_ADDRESS_TYPE_SHORT:
        rval = utilsSoftSrcMatchShortFindEntry(src.mAddress.mShortAddress) >= 0;
        break;
    case OT_MAC_ADDRESS_TYPE_EXTENDED:
    {
        otExtAddress extAddr;

        ReverseExtAddress(&extAddr, &src.mAddress.mExtAddress);
        rval = utilsSoftSrcMatchExtFindEntry(&extAddr) >= 0;
        break;
    }
    default:
        break;
    }

exit:
    return rval;
}
void ot_radioTask(ot_system_event_t trxEvent)
{
    otRadio_rxFrame_t *pframe;
    otRadioFrame        *txframe;

#if (OT_PORT_RX_HOLD_PENDING_MS > 0)
    if (OT_SYSTEM_EVENT_RADIO_HOLD_END & trxEvent)
    {
        rxHoldEnd();
    }
#endif
    if (!(OT_SYSTEM_EVENT_RADIO_ALL_MASK & trxEvent)) 
    {
        return;
    }

    if (otRadio_var.pTxFrame) 
    {
        if ((OT_SYSTEM_EVENT_RADIO_TX_ALL_MASK & trxEvent)) 
        {
            txframe = otRadio_var.pTxFrame;
            otRadio_var.pTxFrame = NULL;
            otRadio_var.tstx = 0;
#if defined(OT_PORT_RECEIVE_TIMING) && (OT_PORT_RECEIVE_TIMING == 1) && OT_PORT_RX_AT_ONCE
#if !OT_PORT_RX_AT_REBOOK_ON_SLEEP
            rxAtRebookAfterTx();
#endif
#endif

            if (trxEvent & OT_SYSTEM_EVENT_RADIO_TX_DONE_NO_ACK_REQ)
            {
                otPlatRadioTxDone(otRadio_var.aInstance, txframe, NULL, OT_ERROR_NONE);
            }
            if (trxEvent & OT_SYSTEM_EVENT_RADIO_TX_ACKED) 
            {
                otPlatRadioTxDone(otRadio_var.aInstance, txframe, otRadio_var.pAckFrame, OT_ERROR_NONE);
                // log_info_hexdump("ack", otRadio_var.pAckFrame->mPsdu, otRadio_var.pAckFrame->mLength);
            }
            if (trxEvent & OT_SYSTEM_EVENT_RADIO_TX_NO_ACK) 
            {
                otPlatRadioTxDone(otRadio_var.aInstance, txframe, NULL, OT_ERROR_NO_ACK);
                // log_warn_hexdump("Tx No ACK", txframe->mPsdu, txframe->mLength);
            }
            if (trxEvent & OT_SYSTEM_EVENT_RADIO_TX_CCA_FAIL) 
            {
                //otPlatRadioTxDone(otRadio_var.aInstance, txframe, NULL, OT_ERROR_CHANNEL_ACCESS_FAILURE);
                otPlatRadioTxDone(otRadio_var.aInstance, txframe, NULL, OT_ERROR_CHANNEL_ACCESS_FAILURE);
                // log_warn_hexdump("Tx CCA Fail", txframe->mPsdu, txframe->mLength);
            }
        }
    }
    
    if (trxEvent & OT_SYSTEM_EVENT_RADIO_RX_DONE ) 
    {

        pframe = NULL;
        OT_ENTER_CRITICAL();
        if (!utils_dlist_empty(&otRadio_var.rxFrameList)) 
        {
            pframe = (otRadio_rxFrame_t *)otRadio_var.rxFrameList.next;
            otRadio_var.dbgRxFrameNum --;
            utils_dlist_del(&pframe->dlist);
        }
        OT_EXIT_CRITICAL();

        if (pframe) 
        {
#if OPENTHREAD_CONFIG_MAC_CSL_RECEIVER_ENABLE && OT_PORT_CSL_CLOCK_TRACK
            cslTrackFrame(&pframe->frame);
#endif
#if (OT_PORT_CSL_WINDOW_ADAPT == 1)
            sCslRxTick = xTaskGetTickCount();
            sCslRxSeen = true;
#endif
#if (OT_PORT_RX_HOLD_PENDING_MS > 0)
            sRxPending     = pframe->frame.mLength > 2 && (pframe->frame.mPsdu[0] & 0x10) != 0;
            sRxPendingTick = xTaskGetTickCount();
#endif
            otPlatRadioReceiveDone(otRadio_var.aInstance, &pframe->frame, OT_ERROR_NONE);

            OT_ENTER_CRITICAL();
            utils_dlist_add_tail(&pframe->dlist, &otRadio_var.frameList);
            otRadio_var.dbgFrameNum ++;
            bool more = !utils_dlist_empty(&otRadio_var.rxFrameList);
            OT_EXIT_CRITICAL();

            /* vTaskDelay() must not be called inside a critical section. */
            if (more)
            {
                vTaskDelay(5);
                OT_NOTIFY(OT_SYSTEM_EVENT_RADIO_RX_DONE);
            }
        }
        else
        {
            log_warn("otRadio_var.dbgRxFrameNum %d", otRadio_var.dbgRxFrameNum);
        }
    }
    else if (trxEvent & OT_SYSTEM_EVENT_RADIO_RX_NO_BUFF) 
    {
        log_warn("no buffer");
        // otPlatRadioReceiveDone(otRadio_var.aInstance, NULL, OT_ERROR_NO_BUFS);
    }
}

#if 1
/**
 * @brief
 *
 * @param u8_tx_status
 */
static void _TxDoneEvent(uint32_t tx_status)
{
    uint32_t ack_now32Time = 0U;
    otRadioFrame *txframe;
    uint8_t ack_rssi = 127;
    // log_info("tx d");
    // lmac15p4_auto_state_set(true);
    if (otRadio_var.pTxFrame) 
    {      
        txframe = otRadio_var.pTxFrame;
#ifdef CSL_IE_TIMED
        if (0x40 != tx_status && 0x80 != tx_status)
        {
            cslIeAckSeen(0, 0);
        }
#endif
        if (0 == tx_status) 
        {
            OT_NOTIFY(OT_SYSTEM_EVENT_RADIO_TX_DONE_NO_ACK_REQ);
            // otPlatRadioTxDone(otRadio_var.aInstance, txframe, NULL, OT_ERROR_NONE);
        }
        else if(0x10 == tx_status)
        {
            OT_NOTIFY(OT_SYSTEM_EVENT_RADIO_TX_CCA_FAIL);
            // otPlatRadioTxDone(otRadio_var.aInstance, txframe, NULL, OT_ERROR_NO_ACK);
        }
        else if (0x20 == tx_status ) 
        {
            OT_NOTIFY(OT_SYSTEM_EVENT_RADIO_TX_NO_ACK);
            // otPlatRadioTxDone(otRadio_var.aInstance, txframe, NULL, OT_ERROR_NO_ACK);
        }
        else if (0x40 == tx_status || 0x80 == tx_status) 
        {
            /* lmac15p4_read_ack() has no size limit and the length is one
             * byte, so read into a buffer that always fits, then check. */
            static uint8_t ack_buf[256];
            uint32_t ack_len = lmac15p4_read_ack(ack_buf, (uint8_t *)&ack_now32Time, 0, (uint8_t *)&ack_rssi);
            ack_now32Time = otPortRtcRawToCor(ack_now32Time); /* radio time -> corrected */
#if OPENTHREAD_CONFIG_MAC_CSL_RECEIVER_ENABLE && OT_PORT_CSL_CLOCK_TRACK
            if (sCslPeriod > 0 && ack_len >= 3 && ack_len <= OTRADIO_MAX_PSDU)
            {
                sCslSyncCor   = ack_now32Time; /* the parent re-syncs on this frame */
                sCslSyncSleep = otPortRtcSleepUs();
                sCslSyncValid = true;
            }
#endif
#ifdef CSL_IE_TIMED
            cslIeAckSeen(ack_len >= 3 && ack_len <= OTRADIO_MAX_PSDU ? ack_now32Time : 0, (uint8_t)ack_len);
#endif
#if (OT_PORT_CSL_TX_LEAD_BASE_US > 0)
            if (sCslTxTimedOut)
            {
                uint32_t toAck = ack_now32Time - sCslTxSend;

                sCslTxTimedOut = false;
                if (toAck < 100000)
                {
                    sCslAckSum += toAck;
                    sCslAckN++;
                    if (toAck < sCslAckMin)
                    {
                        sCslAckMin = toAck;
                    }
                    if (toAck > sCslAckMax)
                    {
                        sCslAckMax = toAck;
                    }
                    if (sCslTxLogOpen >= 0)
                    {
                        sCslTxLog[sCslTxLogOpen].to_ack = toAck;
                    }
                }
                sCslTxLogOpen = -1;
            }
#endif

            /* 3 = FCF + sequence number */
            if (ack_len < 3 || ack_len > OTRADIO_MAX_PSDU)
            {
                OT_NOTIFY(OT_SYSTEM_EVENT_RADIO_TX_NO_ACK);
            }
            else
            {
                memcpy(otRadio_var.pAckFrame->mPsdu, ack_buf, ack_len);
                otRadio_var.pAckFrame->mLength = ack_len;
                /* ack_rssi is the RSSI magnitude (40 means -40 dBm).
                 * 127: not filled by the HAL, 0: not reported. */
                if (ack_rssi == 0 || ack_rssi >= 127)
                {
                    otRadio_var.pAckFrame->mInfo.mRxInfo.mRssi = OT_RADIO_RSSI_INVALID;
                    otRadio_var.pAckFrame->mInfo.mRxInfo.mLqi = 0;
                }
                else
                {
                    uint8_t mag = (ack_rssi > RAFAEL_RECEIVE_SENSITIVITY) ? RAFAEL_RECEIVE_SENSITIVITY : ack_rssi;

                    otRadio_var.pAckFrame->mInfo.mRxInfo.mRssi = -(int8_t)ack_rssi;
                    otRadio_var.pAckFrame->mInfo.mRxInfo.mLqi = ((RAFAEL_RECEIVE_SENSITIVITY - mag) * 0xFF) / RAFAEL_RECEIVE_SENSITIVITY;
                }
                otRadio_var.pAckFrame->mInfo.mRxInfo.mTimestamp = otPortTimeExtend(ack_now32Time);
#if defined(CONFIG_OT_BAND_SUBG_915)
                otRadio_var.pAckFrame->mInfo.mRxInfo.mTimestamp -= OT_BAND_ACK_TS_ADJUST_US(otRadio_var.pAckFrame->mLength);
#elif defined(CONFIG_OT_BAND_2P4G)
                otRadio_var.pAckFrame->mInfo.mRxInfo.mTimestamp -= (130 + (otRadio_var.pAckFrame->mLength + 1) * 32);
#endif

                OT_NOTIFY(OT_SYSTEM_EVENT_RADIO_TX_ACKED);
                // otPlatRadioTxDone(otRadio_var.aInstance, txframe, otRadio_var.pAckFrame, OT_ERROR_NONE);
            }
        }
        hosal_lpm_ioctrl(HOSAL_LPM_SET_POWER_LEVEL, HOSAL_LOW_POWER_LEVEL_SLEEP0);
    }
    else 
    {
        //log_error("lmac154_txDoneEvent, %ld, invalid", tx_status);
    }
}

/**
 * @brief
 *
 * @param packet_length
 * @param rx_data_address
 * @param crc_status
 * @param rssi
 * @param snr
 */
static void _RxDoneEvent(uint16_t packet_length, uint8_t *rx_data_address,
                           uint8_t crc_status, uint8_t rssi, uint8_t snr)
{
    otRadio_rxFrame_t *p = NULL;
    uint32_t rx_now32Time = 0U;
    static uint8_t rx_done_cnt = 0;
    uint8_t pending_bit_status = 0;


#if defined(CONFIG_OT_BAND_SUBG_915)
    /* Sub-G O-QPSK: the RUCI rx control field has rssi = 0. The RSSI is the last
     * byte of the event, signed dBm (the PSDU is packet_length - 9 bytes after the
     * 8 byte header, one byte follows it). Keep the magnitude, like the code below.
     * Found by dumping raw events; not from a specification. */
    if (rssi == 0 && packet_length > 9)
    {
        int8_t dbm = (int8_t)rx_data_address[packet_length - 1];
        rssi       = (dbm < 0) ? (uint8_t)(-dbm) : 0;
    }
#endif

    /* packet_length = 8 byte header + PSDU + 1; drop anything that would
     * underflow the copy below or overrun the RX buffer. Checked here, not
     * with an early return, so that rx_done_cnt below still advances. */
    if (crc_status == 0 && packet_length >= 9 + IEEE802154_MIN_LENGTH &&
        packet_length <= 9 + OTRADIO_MAX_PSDU)
    {
        OT_ENTER_CRITICAL();
        if (!utils_dlist_empty(&otRadio_var.frameList))
        {
            p = (otRadio_rxFrame_t *)otRadio_var.frameList.next;
            otRadio_var.dbgFrameNum --;
            utils_dlist_del(&p->dlist);
        }
        OT_EXIT_CRITICAL();

        if (p) 
        {
            lmac15p4_rx_rtc_time_read(rx_done_cnt, &rx_now32Time);
            rx_now32Time = otPortRtcRawToCor(rx_now32Time); /* radio time -> corrected */
#if (OT_PORT_CSL_TX_LEAD_BASE_US > 0)
            sLastRxCor   = rx_now32Time;
#endif
            // rx_now32Time = otPlatAlarmMicroGetNow();
            // rx_now32Time = otPlatTimeGet() - (255 *10);
            p->frame.mInfo.mRxInfo.mTimestamp = otPortTimeExtend(rx_now32Time);
            // log_info("rx time %ld", p->frame.mInfo.mRxInfo.mTimestamp);
            memcpy(p->frame.mPsdu, (rx_data_address + 8), (packet_length-9));
            p->frame.mLength = (packet_length-9);
            p->frame.mChannel = sCurrentChannel;
            p->frame.mInfo.mRxInfo.mRssi = -rssi;
            {
                /* rssi weaker than the sensitivity gives LQI 0, not a wrapped value */
                uint8_t mag = (rssi > RAFAEL_RECEIVE_SENSITIVITY) ? RAFAEL_RECEIVE_SENSITIVITY : rssi;
                p->frame.mInfo.mRxInfo.mLqi = ((RAFAEL_RECEIVE_SENSITIVITY - mag) * 0xFF) / RAFAEL_RECEIVE_SENSITIVITY;
            }

#if defined(CONFIG_OT_DEVICE_TYPE_RCP) && !defined(CONFIG_OT_BAND_SUBG_915)
            p->frame.mInfo.mRxInfo.mTimestamp -= (2500);
#else
#if defined(CONFIG_OT_BAND_SUBG_915)
            p->frame.mInfo.mRxInfo.mTimestamp -= OT_BAND_RX_TS_ADJUST_US(p->frame.mLength);
#elif defined(CONFIG_OT_BAND_2P4G)
            p->frame.mInfo.mRxInfo.mTimestamp -= (50 + (p->frame.mLength + 1) * 32);
#endif
#endif
            p->frame.mInfo.mRxInfo.mAckedWithFramePending = false;
            pending_bit_status = (((*(rx_data_address + 8 + p->frame.mLength + 3)) & 0x20) >> 5);
            if( 
#if OPENTHREAD_CONFIG_THREAD_VERSION >= OT_THREAD_VERSION_1_2                
            ((otMacFrameIsVersion2015(&p->frame) && otMacFrameIsCommand(&p->frame)) ||
              /*otMacFrameIsData(&p->frame) || */otMacFrameIsDataRequest(&p->frame))  
#else
            otMacFrameIsDataRequest(&p->frame)
#endif              
            && pending_bit_status)  //&& hasFramePending(&p->frame))
            {
                p->frame.mInfo.mRxInfo.mAckedWithFramePending = true;
            }

#if OPENTHREAD_CONFIG_THREAD_VERSION >= OT_THREAD_VERSION_1_2
        if (otMacFrameIsVersion2015(&p->frame) &&
            otMacFrameIsAckRequested(&p->frame))
        {
            p->frame.mInfo.mRxInfo.mAckedWithSecEnhAck = true;
            p->frame.mInfo.mRxInfo.mAckFrameCounter = ++sMacFrameCounter;
        }
#endif // OPENTHREAD_CONFIG_THREAD_VERSION >= OT_THREAD_VERSION_1_2

            OT_ENTER_CRITICAL();
            utils_dlist_add_tail(&p->dlist, &otRadio_var.rxFrameList);
            otRadio_var.dbgRxFrameNum ++;
            if (otRadio_var.dbgMaxPendingFrameNum < otRadio_var.dbgRxFrameNum) 
            {
                otRadio_var.dbgMaxPendingFrameNum = otRadio_var.dbgRxFrameNum;
            }
            OT_EXIT_CRITICAL();

            OT_NOTIFY(OT_SYSTEM_EVENT_RADIO_RX_DONE);
        }
        else
        {
            OT_NOTIFY(OT_SYSTEM_EVENT_RADIO_RX_NO_BUFF);
        }
    }

    ++rx_done_cnt > 4 ? rx_done_cnt = 0 : rx_done_cnt;
}
#endif
void ot_radio_short_addr_ctrl(uint8_t ctrl_type, uint8_t *short_addr)
{
    lmac15p4_src_match_short_entry(ctrl_type, short_addr);
}

void ot_radio_extend_addr_ctrl(uint8_t ctrl_type, uint8_t *extend_addr)
{
    lmac15p4_src_match_extended_entry(ctrl_type, extend_addr);
}

void rafael_radio_cca_threshold_set(uint8_t cca_threshold)
{
    if (sCCAThreshold != cca_threshold)
    {
        sCCAThreshold = cca_threshold;
    }
}

void rafael_radio_mac_read_config_set(uint8_t mode)
{
    sMacAddrReadMode = mode;
}

static void rafael_otp_mac_addr(uint8_t *addr)
{
    uint8_t  temp[256];
    flash_read_sec_register((uint32_t)temp, 0x1100);
    memcpy(addr, temp + OT_EXT_ADDRESS_SIZE, OT_EXT_ADDRESS_SIZE);
}

void ot_radioInit()
{
    lmac15p4_callback_t mac_cb;
    uint8_t ieeeAddr[OT_EXT_ADDRESS_SIZE] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    otRadio_rxFrame_t *pframe = NULL;

    if (sMacAddrReadMode == 1)
    {
        rafael_otp_mac_addr(sIEEE_EUI64Addr);

        if (!memcmp(ieeeAddr, sIEEE_EUI64Addr, OT_EXT_ADDRESS_SIZE))
        {
            flash_get_unique_id((uint32_t)sIEEE_EUI64Addr, OT_EXT_ADDRESS_SIZE);
        }
    }
    else
    {
        flash_get_unique_id((uint32_t)sIEEE_EUI64Addr, OT_EXT_ADDRESS_SIZE);
    }

    
    memset(&otRadio_var, 0, offsetof(otRadio_t, buffPool));
    otRadio_var.pAckFrame = (otRadioFrame *)(otRadio_var.buffPool + TOTAL_RX_FRAME_SIZE);
    otRadio_var.pAckFrame->mPsdu = ((uint8_t *)otRadio_var.pAckFrame) + ALIGNED_RX_FRAME_SIZE;

    OT_ENTER_CRITICAL();
    utils_dlist_init(&otRadio_var.frameList);
    utils_dlist_init(&otRadio_var.rxFrameList);

    for (int i = 0; i < OTRADIO_RX_FRAME_BUFFER_NUM; i ++) {
        pframe = (otRadio_rxFrame_t *) (otRadio_var.buffPool + TOTAL_RX_FRAME_SIZE * (i + 2));
        pframe->frame.mPsdu = ((uint8_t *)pframe) + ALIGNED_RX_FRAME_SIZE;
        utils_dlist_add_tail(&pframe->dlist, &otRadio_var.frameList);
    }

    otRadio_var.dbgFrameNum = OTRADIO_RX_FRAME_BUFFER_NUM;
    OT_EXIT_CRITICAL();
    mac_cb.rx_cb = _RxDoneEvent;
    mac_cb.tx_cb = _TxDoneEvent;
    lmac15p4_cb_set(0, &mac_cb);

#if defined(CONFIG_OT_BAND_SUBG_915)
    ot_radio_subg_frequency_set(OT_BAND_FREQUENCY_KHZ(sCurrentChannel)); /* kHz */
#elif defined(CONFIG_OT_BAND_2P4G)
    lmac15p4_channel_set((lmac154_channel_t)(sCurrentChannel - kMinChannel));  
#endif
    /* Auto ACK */
    lmac15p4_auto_ack_set(true);
    /* Auto State */
    lmac15p4_auto_state_set(sAuto_State_Set);

    lmac15p4_src_match_ctrl(0, true);
    lmac15p4_src_match_short_entry(0, NULL);
    lmac15p4_src_match_short_entry(0, NULL);
}

static int _cli_cmd_mac_csma(int argc, char **argv, cb_shell_out_t log_out, void *pExtra)
{
    uint8_t max_be, min_be, backoffs;

    do
    {    
        if(argc < 4)
        {
            log_out("mac_csma max_be min_be backoffs\r\n");
            break;
        }
        max_be = utility_strtol(argv[1], 0);
        min_be = utility_strtol(argv[2], 0);
        backoffs = utility_strtol(argv[3], 0);
        /* code */
        lmac15p4_mac_pib_set(MAC_PIB_UNIT_BACKOFF_PERIOD,
                            MAC_PIB_MAC_ACK_WAIT_DURATION,
                            max_be,
                            backoffs,
                            MAC_PIB_MAC_MAX_FRAME_TOTAL_WAIT_TIME,
                            OT_PORT_RF_FRAME_RETRIES,
                            min_be);
        log_out("Set csma parameter[%d %d %d] done\r\n",max_be, min_be, backoffs);
        
    } while (0);
    
  
    return 0;
}


const sh_cmd_t g_cli_cmd_mac_csma STATIC_CLI_CMD_ATTRIBUTE =
{ 
    .pCmd_name    = "mac_csma", 
    .pDescription = "Setting MAC CSMA parameter", 
    .cmd_exec     = _cli_cmd_mac_csma,
};