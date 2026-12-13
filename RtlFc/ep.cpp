#include "stdafx.h"

//
//#define _PRINT_CPP_NAMES_
#include "../ScEntry/address.h"
#include "log.h"

struct DLL_NOTIFICATION_ENTRY : LIST_ENTRY
{
	PLDR_DLL_NOTIFICATION_FUNCTION NotificationFunction;
	PVOID Context;
};

EXTERN_C_START
extern DLL_NOTIFICATION_ENTRY g_LdrNE;
extern UCHAR guz;
extern BOOLEAN g_init;
EXTERN_C_END

void SetHook();
void Init2();

VOID NTAPI LdrNotificationFunction(
	_In_ LDR_DLL_NOTIFICATION_REASON /*NotificationReason*/,
	_In_ PCLDR_DLL_NOTIFICATION_DATA /*NotificationData*/,
	_In_opt_ PVOID /*Context*/
)
{
	CPP_FUNCTION;

	if (!g_init)
	{
		g_init = TRUE;

		InitLog(&CONTAINING_RECORD(NtCurrentTeb()->ProcessEnvironmentBlock->Ldr->InLoadOrderModuleList.Flink,
			LDR_DATA_TABLE_ENTRY, InLoadOrderLinks)->BaseDllName,
			(ULONG)(ULONG_PTR)NtCurrentTeb()->ClientId.UniqueProcess);

		Init2();
	}
}

ULONG_PTR WINAPI ep(ULONG_PTR from)
{
	CPP_FUNCTION;

	PEB_LDR_DATA* Ldr = NtCurrentTeb()->ProcessEnvironmentBlock->Ldr;

	ULONG rel = Ldr->Length;
	PLIST_ENTRY LdrpDllNotificationList = (PLIST_ENTRY)Ldr->SsHandle, Entry = _Y(&g_LdrNE);

	g_LdrNE.Flink = LdrpDllNotificationList;
	g_LdrNE.Blink = LdrpDllNotificationList;
	g_LdrNE.NotificationFunction = _Y(LdrNotificationFunction);
	g_LdrNE.Context = 0;

	LdrpDllNotificationList->Blink = Entry;
	LdrpDllNotificationList->Flink = Entry;

	ULONG_PTR target = from + rel;
	PVOID BaseAddress = (PVOID)(from -= sizeof(ULONG));
	SIZE_T RegionSize = sizeof(ULONG);
	ULONG op;
	if (0 > ZwProtectVirtualMemory(NtCurrentProcess(), &BaseAddress, &RegionSize, PAGE_READWRITE, &op))
	{
		__debugbreak();
	}

	*(LONG*)from = rel;

	if (0 > ZwProtectVirtualMemory(NtCurrentProcess(), &BaseAddress, &RegionSize, op, &op))
	{
		__debugbreak();
	}

	SetHook();

	return target;
}