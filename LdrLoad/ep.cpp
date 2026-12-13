#include "stdafx.h"

_NT_BEGIN

#include "log.h"
#include "zip.h"

extern const UCHAR HK_begin[], HK_end[];

HMODULE GetNTDLL();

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

PVOID GetLdrpDllNotificationList()
{
	union {
		DLL_NOTIFICATION_ENTRY* entry;
		PVOID cookie;
	};

	PVOID ctx = (PVOID)RandomI((UINT_PTR&)ctx);
	PVOID nt = GetNTDLL();

	ULONG i = 8;
	PVOID pvLdrpDllNotificationList = 0;
	do
	{
		if (0 <= LdrRegisterDllNotification(0, LdrNotificationFunction, ctx, &cookie))
		{
			if (entry->Context == ctx && entry->NotificationFunction == LdrNotificationFunction)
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

HRESULT StartWithHook(_In_ PVOID pvLdrpDllNotificationList,
	_In_opt_ PCWSTR lpApplicationName,
	_Inout_opt_ PCWSTR lpCommandLine,
	_In_opt_ PVOID Context = 0)
{
	PVOID pv;
	ULONG cb;
	NTSTATUS status;

	DbgPrint("%hs(\"%ws\", \"%ws\")\r\n", __FUNCTION__, lpApplicationName, lpCommandLine);

	if (!(status = Unzip(HK_begin, RtlPointerToOffset(HK_begin, HK_end), &pv, &cb, 0, 0, PAGE_SIZE + sizeof(DLL_NOTIFICATION_ENTRY))))
	{
		STARTUPINFOW si = { sizeof(si) };
		PROCESS_INFORMATION pi;
		if (HR(status, CreateProcessW(lpApplicationName, const_cast<PWSTR>(lpCommandLine), 0, 0, 0, CREATE_SUSPENDED, 0, 0, &si, &pi)))
		{
			PVOID BaseAddress = 0;
			ULONG ofs = ROUND_TO_PAGES(cb);
			SIZE_T s = ofs + sizeof(DLL_NOTIFICATION_ENTRY);
			ULONG op;

			if (0 <= (status = ZwAllocateVirtualMemory(pi.hProcess, &BaseAddress, 0, &s, MEM_COMMIT, PAGE_READWRITE)))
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

				if (0 <= (status = ZwWriteVirtualMemory(pi.hProcess, BaseAddress, pv, ofs + sizeof(DLL_NOTIFICATION_ENTRY), &s)) &&
					0 <= (status = ZwProtectVirtualMemory(pi.hProcess, &BaseAddress, &(s = cb), PAGE_EXECUTE_READ, &op)) &&
					0 <= (status = ZwWriteVirtualMemory(pi.hProcess, pvLdrpDllNotificationList,
						&LdrpDllNotificationList, sizeof(LdrpDllNotificationList), &s)))
				{
					status = ZwResumeThread(pi.hThread, 0);
				}
			}

			NtClose(pi.hThread);
			if (0 > status)
			{
				ZwTerminateProcess(pi.hProcess, status);
			}
			NtClose(pi.hProcess);
		}
		LocalFree(pv);
	}

	return status;
}

void WINAPI ep(void*)
{
	InitLog(L"LdrLoad.log");
	if (PWSTR lpApplicationName = wcschr(GetCommandLineW(), '*'))
	{
		if (PWSTR lpCommandLine = wcschr(++lpApplicationName, '*'))
		{
			*lpCommandLine++ = 0;

			if (PVOID pvLdrpDllNotificationList = GetLdrpDllNotificationList())
			{
				DbgPrint("LdrpDllNotificationList at %p\r\n", pvLdrpDllNotificationList);

				LogError("StartWithHook", StartWithHook(pvLdrpDllNotificationList, lpApplicationName,
					*lpCommandLine ? lpCommandLine : 0, (PVOID)0xfedcba9876543210));
			}
		}
	}
	DestroyLog();
	ExitProcess(0);
}

_NT_END