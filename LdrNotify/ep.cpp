#include "stdafx.h"


//#define _PRINT_CPP_NAMES_

#include "../ScEntry/address.h"
#include "log.h"

extern BOOLEAN g_init;

void protect()ASM_FUNCTION;

VOID NTAPI LdrNotificationFunction(
	_In_ LDR_DLL_NOTIFICATION_REASON NotificationReason,
	_In_ PCLDR_DLL_NOTIFICATION_DATA NotificationData,
	_In_opt_ PVOID Context
)
{
	CPP_FUNCTION;

	if (!g_init)
	{
		protect();

		if (0 <= InitLog(&CONTAINING_RECORD(NtCurrentTeb()->ProcessEnvironmentBlock->Ldr->InLoadOrderModuleList.Flink,
			LDR_DATA_TABLE_ENTRY, InLoadOrderLinks)->BaseDllName,
			(ULONG)(ULONG_PTR)NtCurrentTeb()->ClientId.UniqueProcess))
		{
			DbgPrint("Context=%p\r\n", Context);
		}

		g_init = TRUE;
	}

	DbgPrint(_YA("%x %p %08x %wZ\r\n"), 
		NotificationReason, NotificationData->DllBase, 
		NotificationData->SizeOfImage, NotificationData->FullDllName);
}