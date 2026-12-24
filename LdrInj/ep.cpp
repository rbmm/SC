#include "stdafx.h"

//#define _PRINT_CPP_NAMES_
#include "../ScEntry/address.h"

struct DLL_NOTIFICATION_ENTRY : LIST_ENTRY
{
	PLDR_DLL_NOTIFICATION_FUNCTION NotificationFunction;
	PVOID Context;
};

VOID NTAPI LdrNotificationFunction(
	_In_ LDR_DLL_NOTIFICATION_REASON /*NotificationReason*/,
	_In_ PCLDR_DLL_NOTIFICATION_DATA /*NotificationData*/,
	_In_opt_ PVOID /*Context*/
)
{
}

UINT_PTR RandomI(UINT_PTR& random_val) {
#ifdef _WIN64
	_rdrand64_step
#else
	_rdrand32_step
#endif
		(&random_val);
	return random_val;
}

PVOID GetNtBase();

PVOID GetLdrpDllNotificationList()
{
	union {
		DLL_NOTIFICATION_ENTRY* entry;
		PVOID cookie;
	};

	PVOID ctx = (PVOID)RandomI((UINT_PTR&)ctx);
	PVOID nt = GetNtBase();

	ULONG i = 8;
	PVOID pvLdrpDllNotificationList = 0;
	do
	{
		if (0 <= LdrRegisterDllNotification(0, _Y(LdrNotificationFunction), ctx, &cookie))
		{
			if (entry->Context == ctx && entry->NotificationFunction == _Y(LdrNotificationFunction))
			{
				PVOID pv, pc = entry->Flink;
				if (RtlPcToFileHeader(pc, &pv) == nt)
				{
					pvLdrpDllNotificationList = pc;
				}
			}
			else
			{
				i = 1;
			}
			LdrUnregisterDllNotification(cookie);
		}
		else
		{
			break;
		}

		if (pvLdrpDllNotificationList)
		{
			return pvLdrpDllNotificationList;
		}
	} while (--i);

	return 0;
}

#ifndef ROUND_TO_PAGES
#define ROUND_TO_PAGES(Size) (((ULONG_PTR)(Size) + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1))
#endif

NTSTATUS WINAPI ep(HANDLE hProcess, PVOID pv, ULONG cb, PVOID Context)
{
    CPP_FUNCTION;

	if (PVOID pvLdrpDllNotificationList = GetLdrpDllNotificationList())
	{
		PVOID BaseAddress = 0;
		ULONG ofs = ROUND_TO_PAGES(cb);
		SIZE_T s = ofs + sizeof(DLL_NOTIFICATION_ENTRY);
		ULONG op;
		NTSTATUS status;
		if (0 <= (status = ZwAllocateVirtualMemory(hProcess, &BaseAddress, 0, &s, MEM_COMMIT, PAGE_READWRITE)))
		{
			DLL_NOTIFICATION_ENTRY* plde = (DLL_NOTIFICATION_ENTRY*)RtlOffsetToPointer(pv, ofs);
			plde->Flink = (PLIST_ENTRY)pvLdrpDllNotificationList;
			plde->Blink = (PLIST_ENTRY)pvLdrpDllNotificationList;
			plde->NotificationFunction = (PLDR_DLL_NOTIFICATION_FUNCTION)BaseAddress;
			plde->Context = Context;

			LIST_ENTRY LdrpDllNotificationList = {
				(PLIST_ENTRY)RtlOffsetToPointer(BaseAddress, ofs),
				LdrpDllNotificationList.Flink
			};

			0 <= (status = ZwWriteVirtualMemory(hProcess, BaseAddress, pv, ofs + sizeof(DLL_NOTIFICATION_ENTRY), &s)) &&
				0 <= (status = ZwProtectVirtualMemory(hProcess, &BaseAddress, &(s = cb), PAGE_EXECUTE_READ, &op)) &&
				0 <= (status = ZwWriteVirtualMemory(hProcess, pvLdrpDllNotificationList,
					&LdrpDllNotificationList, sizeof(LdrpDllNotificationList), &s));

			return status;
		}
	}

	return STATUS_NOT_FOUND;
}