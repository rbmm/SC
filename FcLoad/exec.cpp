#include "stdafx.h"

_NT_BEGIN
#include "../inc/rtlframe.h"
#include "log.h"
#include "zip.h"
#include "util.h"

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

PVOID GetNtBase()
{
	return CONTAINING_RECORD(reinterpret_cast<_TEB*>(NtCurrentTeb())->
		ProcessEnvironmentBlock->Ldr->InInitializationOrderModuleList.Flink,
		_LDR_DATA_TABLE_ENTRY, InInitializationOrderLinks)->DllBase;
}

EXTERN_C PVOID __imp_LdrInitializeThunk = 0;

ULONG_PTR ft2()
{
	if (__imp_LdrInitializeThunk = GetProcAddress((HMODULE)GetNtBase(), "LdrInitializeThunk"))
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

			return frame.pc;
		}
	}

	return 0;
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
	_In_ ULONG_PTR pc,
	_In_opt_ HANDLE hToken,
	_In_opt_ PSECURITY_ATTRIBUTES psa,
	_In_ PCWSTR lpApplicationName,
	_In_ PCWSTR lpCommandLine,
	_In_ PCWSTR lpCurrentDirectory)
{
	PVOID pv;
	ULONG cb;
	HMODULE hnt = (HMODULE)GetNtBase();
	NTSTATUS status;

	if (!(status = Unzip(HK_begin, RtlPointerToOffset(HK_begin, HK_end), &pv, &cb)))
	{
		STARTUPINFOW si = { sizeof(si) };
		PROCESS_INFORMATION pi;

		if (HR(status, CreateProcessAsUserW(hToken, lpApplicationName,
			*lpCommandLine ? const_cast<PWSTR>(lpCommandLine) : 0,
			psa, psa, FALSE, CREATE_SUSPENDED, 0,
			*lpCurrentDirectory ? lpCurrentDirectory : 0,
			&si, &pi)))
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

	return status;
}

HRESULT StartWithHook(_In_ PVOID pvLdrpDllNotificationList,
	_In_ ULONG_PTR pc,
	_In_ ULONG dwRid,
	_In_ PCWSTR lpApplicationName,
	_In_ PCWSTR lpCommandLine,
	_In_ PCWSTR lpCurrentDirectory)
{
	switch (dwRid)
	{
	case SECURITY_MANDATORY_HIGH_RID:
		return StartWithHook(pvLdrpDllNotificationList, pc, nullptr, 0, lpApplicationName, lpCommandLine, lpCurrentDirectory);
	}

	HANDLE hToken, hMyToken;
	NTSTATUS status;
	if (0 <= (status = NtOpenProcessToken(NtCurrentProcess(), TOKEN_ALL_ACCESS, &hMyToken)))
	{
		status = NtFilterToken(hMyToken, LUA_TOKEN, 0, 0, 0, &hToken);
		NtClose(hMyToken);
		if (0 <= status)
		{
			SID ms = { SID_REVISION, 1, SECURITY_MANDATORY_LABEL_AUTHORITY, { dwRid } };
			TOKEN_MANDATORY_LABEL tml = { {&ms} };

			if (0 <= (status = NtSetInformationToken(hToken, TokenIntegrityLevel, &tml, sizeof(tml))))
			{
				union {
					PVOID buf;
					PTOKEN_GROUPS ptg;
					PTOKEN_USER ptu;
					PSID Sid;
				};

				const static TOKEN_INFORMATION_CLASS tic[] = {
					TokenLogonSid, TokenUser
				};

				PSID UserSid = 0, LogonSid = 0;
				ULONG cbDacl = sizeof(ACL) + 3*FIELD_OFFSET(ACCESS_ALLOWED_ACE, SidStart) + SECURITY_SID_SIZE(1);

				int i = _countof(tic);
				do 
				{
					TOKEN_INFORMATION_CLASS t = tic[--i];
					PVOID stack = alloca(guz);
					ULONG cb = 0, rcb = 0x40;
					do
					{
						if (cb < rcb)
						{
							cb = RtlPointerToOffset(buf = alloca(rcb - cb), stack);
						}

						status = NtQueryInformationToken(hToken, t, buf, cb, &rcb);

					} while (STATUS_BUFFER_TOO_SMALL == status);

					if (0 > status)
					{
						break;
					}

					switch (i)
					{
					case 0:
						if (1 == ptg->GroupCount && (ptg->Groups->Attributes & SE_GROUP_LOGON_ID))
						{
							Sid = LogonSid = ptg->Groups->Sid;
							break;
						}
						status = STATUS_NOT_FOUND;
						break;
					case 1:
						Sid = UserSid = ptu->User.Sid;
						break;
					}

					cbDacl += RtlLengthSid(Sid);

				} while (i);

				if (0 <= status)
				{
					SECURITY_DESCRIPTOR sd;
					SECURITY_ATTRIBUTES sa = { sizeof(sa), &sd };
					enum { as = sizeof(ACL) + sizeof(SYSTEM_MANDATORY_LABEL_ACE) + sizeof(SID) };
					PACL Acl = (PACL)alloca(as);

					SID SystemSid = { SID_REVISION, 1, SECURITY_NT_AUTHORITY, { SECURITY_LOCAL_SYSTEM_RID } };
					TOKEN_DEFAULT_DACL tdd = {(PACL)alloca(cbDacl)};

					if (0 <= (status = RtlCreateSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION)) &&
						0 <= (status = RtlCreateAcl(tdd.DefaultDacl, cbDacl, ACL_REVISION)) &&
						0 <= (status = RtlAddAccessAllowedAce(tdd.DefaultDacl, ACL_REVISION, GENERIC_ALL, UserSid)) &&
						0 <= (status = RtlAddAccessAllowedAce(tdd.DefaultDacl, ACL_REVISION, GENERIC_ALL, &SystemSid)) &&
						0 <= (status = RtlAddAccessAllowedAce(tdd.DefaultDacl, ACL_REVISION, GENERIC_READ|GENERIC_EXECUTE, LogonSid)) &&
						0 <= (status = RtlSetDaclSecurityDescriptor(&sd, TRUE, tdd.DefaultDacl, FALSE)) &&
						0 <= (status = NtSetInformationToken(hToken, TokenDefaultDacl, &tdd, sizeof(tdd))) &&
						0 <= (status = RtlCreateAcl(Acl, as, ACL_REVISION)) &&
						0 <= (status = RtlAddMandatoryAce(Acl, ACL_REVISION, 0,
							&ms, SYSTEM_MANDATORY_LABEL_ACE_TYPE, SYSTEM_MANDATORY_LABEL_NO_WRITE_UP)) &&
						0 <= (status = RtlSetSaclSecurityDescriptor(&sd, TRUE, Acl, FALSE)) &&
						0 <= (status = NtSetSecurityObject(hToken, DACL_SECURITY_INFORMATION|LABEL_SECURITY_INFORMATION, &sd)))
					{
						status = StartWithHook(pvLdrpDllNotificationList, pc, hToken, 
							&sa, lpApplicationName, lpCommandLine, lpCurrentDirectory);
					}
				}

			}
			NtClose(hToken);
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

_NT_END