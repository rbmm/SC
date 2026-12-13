#include "stdafx.h"

_NT_BEGIN

#include "log.h"
#include "../inc/initterm.h"
#include "kiosk.h"

void StartKiosk(HANDLE hEvent, PCWSTR name, eKioskInteractionMode mode);

void CALLBACK ep(_PEB* /*peb*/)
{
#ifdef _SIMULATION_TEST_
	if (IsDebuggerPresent()) __debugbreak();
#endif//_SIMULATION_TEST_

	union {
		eKioskInteractionMode mode;
		ULONG v;
	};

	PWSTR psz = GetCommandLineW();
	switch (*psz)
	{
	case '\n':

		v = wcstoul(psz + 1, &psz, 16);

		if ('\r' == *psz && v < KIM_MAX)
		{
			static const WCHAR name[] = L"Local\\{0E3F78CA-74284EB4-820CC98A29139782}";

			if (HANDLE hEvent = CreateEventW(0, FALSE, FALSE, name))
			{
				if (NOERROR == GetLastError())
				{
					if (0 <= CoInitializeEx(0, COINIT_APARTMENTTHREADED|COINIT_DISABLE_OLE1DDE))
					{
						InitLog(L"kiosk.log");

						initterm();

						StartKiosk(hEvent, name, mode);

						destroyterm();

						DestroyLog();

						CoUninitialize();
					}
				}

				NtClose(hEvent);
			}
		}
		break;
	}

	ExitProcess(0);
}

BOOLEAN CALLBACK DllMain(HMODULE DllHandle, DWORD Reason, PVOID ImageBaseAddress)
{
	if (DLL_PROCESS_ATTACH == Reason)
	{
		LdrDisableThreadCalloutsForDll(DllHandle);

		CONTEXT ctx = {};
		RtlCaptureContext(&ctx);

		_PEB* peb = RtlGetCurrentPeb(); // 2 parameter
		ImageBaseAddress = peb->ImageBaseAddress;

		if (PIMAGE_NT_HEADERS pinth = RtlImageNtHeader(ImageBaseAddress))
		{
			(ULONG_PTR&)ImageBaseAddress += pinth->OptionalHeader.AddressOfEntryPoint; // 1 parameter

			if (PVOID Rip = GetProcAddress(GetModuleHandle(L"ntdll"), "RtlUserThreadStart"))
			{
				PNT_TIB Tib = reinterpret_cast<PNT_TIB>(NtCurrentTeb());
				union {
					PCONTEXT pctx;
					ULONG_PTR StackBase;
				};
				for (StackBase = (ULONG_PTR)Tib->StackBase - sizeof(CONTEXT);
					&ctx < pctx;
					StackBase -= __alignof(CONTEXT))
				{
					if (pctx->Rcx == (ULONG_PTR)ImageBaseAddress &&
						pctx->Rdx == (ULONG_PTR)peb &&
						pctx->Rip == (ULONG_PTR)Rip &&
						pctx->SegCs == ctx.SegCs &&
						pctx->SegSs == ctx.SegSs)
					{
						pctx->Rcx = (ULONG_PTR)ep;
						return TRUE;
					}
				}
			}
		}
	}

	return FALSE;
}

_NT_END