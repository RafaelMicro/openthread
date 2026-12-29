#include <string.h>

#include <openthread/platform/settings.h>
#include "EnhancedFlashDataset.h"


#define OT_MAX_KEY_LEN              20
#define OT_MAX_ENTRY_NUM            512
#define OT_MAX_ENTRY_BITMAP         ((OT_MAX_ENTRY_NUM + 31) / 32) 

/* aIndex of the OpenThread API counts the stored values of a key (0, 1, 2, ...),
 * while the bitmap may have holes after a delete. Return the slot of the
 * aIndex-th used bit, or -1 if there are not that many. */
static int otPlatSettingsFindSlot(const uint32_t *bitmapArray, int aIndex)
{
    for (int slot = 0; aIndex >= 0 && slot < OT_MAX_ENTRY_NUM; slot++) {
        if ((bitmapArray[slot >> 5] & (1u << (slot & 0x1f))) && aIndex-- == 0) {
            return slot;
        }
    }
    return -1;
}

/* Delete the value record of every slot set in bitmapArray except keep (-1: all),
 * so a Set or a Delete of the whole key leaves no orphan records in flash. */
static void otPlatSettingsDelSlots(uint16_t aKey, const uint32_t *bitmapArray, int keep)
{
    char key[OT_MAX_KEY_LEN];

    for (int slot = 0; slot < OT_MAX_ENTRY_NUM; slot++) {
        if ((bitmapArray[slot >> 5] & (1u << (slot & 0x1f))) && slot != keep) {
            sprintf(key, "ot-%x-%x", aKey, slot);
            efd_del_env(key);
        }
    }
}

void otPlatSettingsInit(otInstance *aInstance, const uint16_t *aSensitiveKeys, uint16_t aSensitiveKeysLength)
{
}

void otPlatSettingsSetCriticalKeys(otInstance *aInstance, const uint16_t *aKeys, uint16_t aKeysLength) {}

otError otPlatSettingsGet(otInstance *aInstance, uint16_t aKey, int aIndex, uint8_t *aValue, uint16_t *aValueLength)
{
    char            key[OT_MAX_KEY_LEN];
    uint32_t        bitmapArray[OT_MAX_ENTRY_BITMAP];
    int             slot;
    size_t          valueLength = 0;
    otError         ret = OT_ERROR_NONE;
    struct env_node_obj obj;

    efd_port_env_lock();

    do {
        if (aIndex < 0) {
            ret = OT_ERROR_NOT_FOUND;
            break;
        }

        sprintf(key, "ot-bm-%x", aKey);
        efd_get_env_blob(key, bitmapArray, OT_MAX_ENTRY_BITMAP * 4, (size_t *)&valueLength);
        if (valueLength != OT_MAX_ENTRY_BITMAP * 4) {
            ret = OT_ERROR_NOT_FOUND;
            break;
        }

        slot = otPlatSettingsFindSlot(bitmapArray, aIndex);
        if (slot < 0) {
            ret = OT_ERROR_NOT_FOUND;
            break;
        }

        sprintf(key, "ot-%x-%x", aKey, slot);
        if (!efd_get_env_obj(key, &obj)) {

            sprintf(key, "ot-bm-%x", aKey);
            bitmapArray[slot >> 5] &= ~(1u << (slot & 0x1f));

            efd_set_env_blob(key, bitmapArray, OT_MAX_ENTRY_BITMAP * 4);
            ret = OT_ERROR_NOT_FOUND;
            break;
        }

        if (aValueLength) {
            if (aValue) {
                efd_get_env_blob(key, aValue, *aValueLength, (size_t *)&valueLength);
                memcpy(aValueLength, &valueLength, sizeof(uint16_t));
            }
            else {
                memcpy(aValueLength, &obj.value_len, sizeof(uint16_t));
            }
        }
    } while (0);

    efd_port_env_unlock();

    return ret;
}

static otError otPlatSettingsSet_raw(otInstance *aInstance, uint16_t aKey, const uint8_t *aValue, uint16_t aValueLength, 
    int index, char * key, uint32_t * bitmapArray) 
{
    EfErrCode   ret;
    uint32_t i = index >> 5;
    uint32_t j = index & 0x1f;

    bitmapArray[i] = bitmapArray[i] | (1u << j);

    efd_port_env_lock();
    do {
        sprintf(key, "ot-%x-%x", aKey, index);
        ret = efd_set_env_blob(key, aValue, aValueLength);

        if (EFD_NO_ERR == ret) {
            sprintf(key, "ot-bm-%x", aKey);
            ret = efd_set_env_blob(key, bitmapArray, OT_MAX_ENTRY_BITMAP * 4);
        }
    } while (0);
    efd_port_env_unlock();

    return EFD_NO_ERR == ret? OT_ERROR_NONE : OT_ERROR_FAILED;
}

otError otPlatSettingsSet(otInstance *aInstance, uint16_t aKey, const uint8_t *aValue, uint16_t aValueLength)
{
    char            key[OT_MAX_KEY_LEN];
    uint32_t        bitmapArray[OT_MAX_ENTRY_BITMAP];
    size_t          len = 0;

    /* Set replaces every value of the key: drop the old slots other than 0 */
    efd_port_env_lock();
    sprintf(key, "ot-bm-%x", aKey);
    efd_get_env_blob(key, bitmapArray, OT_MAX_ENTRY_BITMAP * 4, (size_t *)&len);
    if (len == OT_MAX_ENTRY_BITMAP * 4) {
        otPlatSettingsDelSlots(aKey, bitmapArray, 0);
    }
    efd_port_env_unlock();

    memset(bitmapArray, 0, OT_MAX_ENTRY_BITMAP * 4);
    return otPlatSettingsSet_raw(aInstance, aKey, aValue, aValueLength, 0, key, bitmapArray);
}

otError otPlatSettingsAdd(otInstance *aInstance, uint16_t aKey, const uint8_t *aValue, uint16_t aValueLength)
{
    char        key[OT_MAX_KEY_LEN];
    uint32_t    bitmapArray[OT_MAX_ENTRY_BITMAP];
    size_t      len = 0, index = 0, i, j, entryNum;
    otError     ret = OT_ERROR_NONE;

    efd_port_env_lock();

    do {
        sprintf(key, "ot-bm-%x", aKey);
        efd_get_env_blob(key, bitmapArray, OT_MAX_ENTRY_BITMAP * 4, (size_t *)&len);
        if (len != OT_MAX_ENTRY_BITMAP * 4) {
            memset(bitmapArray, 0, OT_MAX_ENTRY_BITMAP * 4);
            ret = otPlatSettingsSet_raw(aInstance, aKey, aValue, aValueLength, 0, key, bitmapArray);
        }
        else {
            entryNum = len * 8;
            for (index = 0; index < entryNum; index ++) {
                i = index >> 5;
                j = index & 0x1f;
                if ((bitmapArray[i] & (1u << j)) == 0) {
                    break;
                }
            }

            if (index == entryNum) {
                ret = OT_ERROR_NO_BUFS;
                break;
            }

            ret = otPlatSettingsSet_raw(aInstance, aKey, aValue, aValueLength, index, key, bitmapArray);
        }
    } while (0);

    efd_port_env_unlock();

    return ret;
}

otError otPlatSettingsDelete(otInstance *aInstance, uint16_t aKey, int aIndex)
{
    char        key[OT_MAX_KEY_LEN];
    uint32_t    bitmapArray[OT_MAX_ENTRY_BITMAP];
    size_t      len;
    int         slot;
    otError     ret = OT_ERROR_NONE;

    efd_port_env_lock();

    sprintf(key, "ot-bm-%x", aKey);
    do {

        if (aIndex < 0) {
            efd_get_env_blob(key, bitmapArray, OT_MAX_ENTRY_BITMAP * 4, (size_t *)&len);
            if (len == OT_MAX_ENTRY_BITMAP * 4) {
                otPlatSettingsDelSlots(aKey, bitmapArray, -1);
            }
            sprintf(key, "ot-bm-%x", aKey);
            efd_del_env(key);
            break;
        }

        efd_get_env_blob(key, bitmapArray, OT_MAX_ENTRY_BITMAP * 4, (size_t *)&len);
        if (len != OT_MAX_ENTRY_BITMAP * 4) {
            ret = OT_ERROR_NOT_FOUND;
            break;
        }

        slot = otPlatSettingsFindSlot(bitmapArray, aIndex);
        if (slot < 0) {
            ret = OT_ERROR_NOT_FOUND;
            break;
        }

        bitmapArray[slot >> 5] &= ~(1u << (slot & 0x1f));

        sprintf(key, "ot-bm-%x", aKey);
        efd_set_env_blob(key, bitmapArray, OT_MAX_ENTRY_BITMAP * 4);

        sprintf(key, "ot-%x-%x", aKey, slot);
        efd_del_env(key);

    } while (0);

    efd_port_env_unlock();

    return ret;
}

void otPlatSettingsWipe(otInstance *aInstance)
{
    /** reset all */
    efd_env_set_default();
}
