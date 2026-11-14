/*
 * Lethe stub -- lock_quota.h
 *
 * Shared VirtualLock wrapper. Include it AFTER any per-file VirtualLock fault
 * seam so stress builds still force the failure path.
 */
#ifndef LETHE_LOCK_QUOTA_H
#define LETHE_LOCK_QUOTA_H

/* Lock a decrypted-plaintext scratch buffer out of the pagefile.
 *
 * The number of pages a process may lock is bounded by its MINIMUM
 * working-set size, which is small by default (about 200 KiB). The loader
 * holds the metadata buffers locked while it locks each section scratch, so a
 * large image (big relocation/import recipe or big sections) exceeds that
 * floor and VirtualLock fails with ERROR_WORKING_SET_QUOTA, rejecting a
 * perfectly valid image. On that error only, raise the floor by this buffer's
 * page-rounded size plus slack -- on top of the current floor, so buffers that
 * are already locked keep their share -- and retry once. Any other failure,
 * or a lock that still fails, returns FALSE and startup is still rejected. */
static BOOL lethe_virtual_lock(void *address, SIZE_T size)
{
    SIZE_T ws_min = 0, ws_max = 0, grow, new_min, new_max;

    if (VirtualLock(address, size))
        return TRUE;
    if (GetLastError() != ERROR_WORKING_SET_QUOTA)
        return FALSE;
    if (!GetProcessWorkingSetSize(GetCurrentProcess(), &ws_min, &ws_max))
        return FALSE;
    grow = ((size + (SIZE_T)0xFFFu) & ~(SIZE_T)0xFFFu) + (SIZE_T)0x40000u;
    if (grow < size || ws_min > ~(SIZE_T)0 - grow - (SIZE_T)0x100000u)
        return FALSE;
    new_min = ws_min + grow;
    new_max = ws_max;
    if (new_max < new_min + (SIZE_T)0x100000u)
        new_max = new_min + (SIZE_T)0x100000u;
    if (!SetProcessWorkingSetSize(GetCurrentProcess(), new_min, new_max))
        return FALSE;
    return VirtualLock(address, size);
}

#endif /* LETHE_LOCK_QUOTA_H */
