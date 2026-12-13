#include "stdafx.h"

_NT_BEGIN
#include "../inc/rtlframe.h"
#include "log.h"
#include "zip.h"

extern const UCHAR HK_begin[], HK_end[];

struct TD : CONTEXT
{
	ULONG_PTR pc = 0, sp = 0;
};

#define TRACE_FLAG 0x100

LONG NTAPI VeX(::PEXCEPTION_POINTERS ExceptionInfo)
{
	if (STATUS_SINGLE_STEP == ExceptionInfo->ExceptionRecord->ExceptionCode)
	{
		if (TD* ctx = RTL_FRAME<TD>::get())
		{
			::PCONTEXT ContextRecord = ExceptionInfo->ContextRecord;

			ContextRecord->EFlags |= TRACE_FLAG;

			if (ctx->pc &&
				ContextRecord->Rsp + sizeof(PVOID) == ctx->sp &&
				ctx->pc + 5 == *reinterpret_cast<ULONG_PTR*>(ContextRecord->Rsp) &&
				0xE8 == *(PBYTE)ctx->pc)
			{
				memcpy(ContextRecord, static_cast<CONTEXT*>(ctx), sizeof(CONTEXT));
			}
			else
			{
				ctx->pc = ContextRecord->Rip;
				ctx->sp = ContextRecord->Rsp;
			}

			return EXCEPTION_CONTINUE_EXECUTION;
		}
	}

	return EXCEPTION_CONTINUE_SEARCH;
}

EXTERN_C void sbt(PCONTEXT);

NTSTATUS AllocPlace(_In_ HANDLE ProcessHandle, _Out_ void** BaseAddress, ULONG_PTR pc, SIZE_T RegionSize)
{
	NTSTATUS status;
	SYSTEM_BASIC_INFORMATION sbi;
	if (0 <= (status = NtQuerySystemInformation(SystemBasicInformation, &sbi, sizeof(sbi), 0)))
	{
		LONG_PTR LowestStartingAddress = pc - 0x80000000;
		ULONG_PTR HighestEndingAddress = pc + 0x80000000;

		if (sbi.MaximumUserModeAddress < HighestEndingAddress)
		{
			HighestEndingAddress = sbi.MaximumUserModeAddress;
		}

		if ((LONG_PTR)sbi.MinimumUserModeAddress > LowestStartingAddress)
		{
			LowestStartingAddress = sbi.MinimumUserModeAddress;
		}

		ULONG_PTR mask = ~(ULONG_PTR)--sbi.AllocationGranularity;

		MEM_ADDRESS_REQUIREMENTS mar = {
			(PVOID)((LowestStartingAddress + sbi.AllocationGranularity) & mask),
			(PVOID)((HighestEndingAddress & mask) - 1),
			sbi.AllocationGranularity + 1
		};

		MEM_EXTENDED_PARAMETER mep = {
			{ MemExtendedParameterAddressRequirements }, { (ULONG64)&mar }
		};

		return ZwAllocateVirtualMemoryEx(ProcessHandle, BaseAddress, &RegionSize,
			MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE, &mep, 1);
	}

	return status;
}

ULONG64 ft2()
{
	if (PVOID vex = RtlAddVectoredExceptionHandler(TRUE, VeX))
	{
		RTL_FRAME<TD> frame;

		RtlCaptureContext(&frame);

		if (&frame == (PCONTEXT)frame.Rcx)
		{
			frame.Rcx = 0;
			sbt(&frame);
		}

		RtlRemoveVectoredExceptionHandler(vex);

		DbgPrint(">> %p\r\n", frame.pc);

		return frame.pc;
	}

	return 0;
}

NTSTATUS
NTAPI
MyAllocateVirtualMemoryEx(
	_In_ HANDLE ProcessHandle,
	_Inout_ PVOID* BaseAddress,
	_Inout_ PSIZE_T RegionSize,
	_In_ ULONG AllocationType,
	_In_ ULONG PageProtection,
	_Inout_updates_opt_(ExtendedParameterCount) PMEM_EXTENDED_PARAMETER ExtendedParameters,
	_In_ ULONG ExtendedParameterCount
)
{
	if (1 != ExtendedParameterCount || MemExtendedParameterAddressRequirements != ExtendedParameters->Type)
	{
		return STATUS_INVALID_PARAMETER_MIX;
	}

	const ULONG AllocationGranularity = 0x10000;

	PMEM_ADDRESS_REQUIREMENTS mar = reinterpret_cast<PMEM_ADDRESS_REQUIREMENTS>(ExtendedParameters->Pointer);
	ULONG_PTR addr, add = AllocationGranularity - 1, mask = ~add;

	NTSTATUS status;
	MEMORY_BASIC_INFORMATION mbi;
	ULONG_PTR LowestStartingAddress = (ULONG_PTR)mar->LowestStartingAddress;
	ULONG_PTR HighestEndingAddress = (ULONG_PTR)mar->HighestEndingAddress;

	do
	{
		if (0 > (status = NtQueryVirtualMemory(ProcessHandle,
			(void*)LowestStartingAddress, MemoryBasicInformation, &mbi, sizeof(mbi), 0))) return status;

		LowestStartingAddress = (UINT_PTR)mbi.BaseAddress + mbi.RegionSize;

		if (mbi.State == MEM_FREE)
		{
			addr = ((UINT_PTR)mbi.BaseAddress + add) & mask;

			if (addr < LowestStartingAddress && AllocationGranularity <= (LowestStartingAddress - addr))
			{
				switch (status = NtAllocateVirtualMemory(ProcessHandle, (void**)&addr, 0,
					RegionSize, AllocationType, PageProtection))
				{
				case STATUS_CONFLICTING_ADDRESSES:
					LowestStartingAddress = (UINT_PTR)mbi.BaseAddress;
					break;
				case STATUS_SUCCESS:
					*BaseAddress = (PVOID)addr;
					return STATUS_SUCCESS;
				default:
					return status;
				}
			}
		}

	} while (LowestStartingAddress < HighestEndingAddress);

	return STATUS_NOT_FOUND;
}

EXTERN_C PVOID __imp_LdrInitializeThunk = 0;
EXTERN_C PVOID __imp_ZwAllocateVirtualMemoryEx = MyAllocateVirtualMemoryEx;

ULONG* __fastcall findDWORD(SIZE_T, const ULONG*, ULONG);

PVOID GetNtBase()
{
	return CONTAINING_RECORD(reinterpret_cast<_TEB*>(NtCurrentTeb())->
		ProcessEnvironmentBlock->Ldr->InInitializationOrderModuleList.Flink,
		_LDR_DATA_TABLE_ENTRY, InInitializationOrderLinks)->DllBase;
}

NTSTATUS SetFakeLdr(HANDLE hProcess, PVOID DllBase, PVOID pvLdrpDllNotificationList, ULONG rel)
{
	_PEB_LDR_DATA fLdr = {};
	_PEB_LDR_DATA* Ldr = reinterpret_cast<_TEB*>(NtCurrentTeb())->ProcessEnvironmentBlock->Ldr;
	_LDR_DATA_TABLE_ENTRY* ldte = (_LDR_DATA_TABLE_ENTRY*)&Ldr->SsHandle;
	_LDR_DATA_TABLE_ENTRY* fldte = (_LDR_DATA_TABLE_ENTRY*)&fLdr.SsHandle;

	fldte->DllBase = DllBase;
	fLdr.InInitializationOrderModuleList.Flink = &ldte->InInitializationOrderLinks;
	fLdr.SsHandle = pvLdrpDllNotificationList;
	fLdr.Length = rel;

	SIZE_T s;
	PROCESS_BASIC_INFORMATION pbi;
	NTSTATUS status;
	if (0 <= (status = NtQueryInformationProcess(hProcess, ProcessBasicInformation, &pbi, sizeof(pbi), 0)) &&
		0 <= (status = ZwWriteVirtualMemory(hProcess, Ldr, &fLdr, sizeof(fLdr), &s)))
	{
		status = ZwWriteVirtualMemory(hProcess, &reinterpret_cast<_PEB*>(pbi.PebBaseAddress)->Ldr, &Ldr, sizeof(Ldr), &s);
	}

	return status;
}

HRESULT StartWithHook(_In_ PVOID pvLdrpDllNotificationList,
	_In_opt_ PCWSTR lpApplicationName,
	_Inout_opt_ PCWSTR lpCommandLine)
{
	PVOID pv;
	ULONG cb;
	HMODULE hnt = (HMODULE)GetNtBase();
	NTSTATUS status;
	
	if (__imp_LdrInitializeThunk = HR(status, GetProcAddress(hnt, "LdrInitializeThunk")))
	{
		status = STATUS_NOT_FOUND;

		if (ULONG_PTR pc = ft2())
		{
			if (!(status = Unzip(HK_begin, RtlPointerToOffset(HK_begin, HK_end), &pv, &cb)))
			{
				STARTUPINFOW si = { sizeof(si) };
				PROCESS_INFORMATION pi;
				if (HR(status, CreateProcessW(lpApplicationName, const_cast<PWSTR>(lpCommandLine), 0, 0, 0, CREATE_SUSPENDED, 0, 0, &si, &pi)))
				{
					PVOID BaseAddress = 0;

					if (0 <= (status = SetFakeLdr(pi.hProcess, hnt, pvLdrpDllNotificationList, *(ULONG*)++pc)))
					{
						if (0 <= (status = AllocPlace(pi.hProcess, &BaseAddress, pc + sizeof(ULONG), cb)))
						{
							SIZE_T s;
							if (0 <= (status = ZwWriteVirtualMemory(pi.hProcess, BaseAddress, pv, cb, &s)))
							{
								LONG disp = (LONG)((LONG_PTR)BaseAddress - (pc + sizeof(ULONG)));
								ULONG op;

								PVOID hook = (PVOID)pc;
								if (0 <= (status = ZwProtectVirtualMemory(pi.hProcess, &BaseAddress, &(s = cb), PAGE_EXECUTE_READ, &op)) &&
									0 <= (status = ZwProtectVirtualMemory(pi.hProcess, &hook, &(s = sizeof(ULONG)), PAGE_READWRITE, &op)) &&
									0 <= (status = ZwWriteVirtualMemory(pi.hProcess, (PVOID)pc, &disp, sizeof(disp), &s)) &&
									0 <= (status = ZwProtectVirtualMemory(pi.hProcess, &hook, &s, op, &op)))
								{
									status = ZwResumeThread(pi.hThread, 0);
								}
							}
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
		}
	}

	return status;
}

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
	PVOID nt = GetNtBase();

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

void InitMemEx()
{
	PVOID pv;
	ANSI_STRING FunctionName;
	RtlInitString(&FunctionName, "ZwAllocateVirtualMemoryEx");

	if (0 <= LdrGetProcedureAddress((HMODULE)GetNtBase(), &FunctionName, 0, &pv))
	{
		DbgPrint("ZwAllocateVirtualMemoryEx at %p\r\n", pv);
		__imp_ZwAllocateVirtualMemoryEx = pv;
	}
}

void WINAPI ep(void*)
{
	InitLog(L"FcLoad.log");
	if (PWSTR lpApplicationName = wcschr(GetCommandLineW(), '*'))
	{
		if (PWSTR lpCommandLine = wcschr(++lpApplicationName, '*'))
		{
			*lpCommandLine++ = 0;

			if (PVOID pvLdrpDllNotificationList = GetLdrpDllNotificationList())
			{
				DbgPrint("LdrpDllNotificationList at %p\r\n", pvLdrpDllNotificationList);

				InitMemEx();

				LogError("StartWithHook", StartWithHook(pvLdrpDllNotificationList, lpApplicationName,
					*lpCommandLine ? lpCommandLine : 0));
			}
		}
		ExitProcess(0);
	}
	DestroyLog();
	ExitProcess(0);
}

_NT_END