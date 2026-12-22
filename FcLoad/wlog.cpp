#include "stdafx.h"

_NT_BEGIN

#include "wlog.h"

void WLog::Paste(HWND hwnd)
{
	if (OpenClipboard(hwnd))
	{
		SIZE_T s = _Ptr * sizeof(WCHAR);
		if (HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, s))
		{
			if (PVOID pv = GlobalLock(hg))
			{
				memcpy(pv, _BaseAddress, s);
				GlobalUnlock(hg);
				if (SetClipboardData(CF_UNICODETEXT, hg))
				{
					hg = 0;
				}
			}
			GlobalFree(hg);
		}
		CloseClipboard();
	}
}

void WLog::operator >> (HWND hwnd)
{
	PVOID pv = (PVOID)SendMessage(hwnd, EM_GETHANDLE, 0, 0);
	SendMessage(hwnd, EM_SETHANDLE, (WPARAM)_BaseAddress, 0);
	_BaseAddress = 0, _Ptr = 0;
	if (pv)
	{
		LocalFree(pv);
	}
}

ULONG WLog::Init(SIZE_T RegionSize)
{
	if (_BaseAddress = LocalAlloc(0, RegionSize))
	{
		*(WCHAR*)_BaseAddress = 0;
		_MaxPtr = (ULONG)RegionSize / sizeof(WCHAR), _Ptr = 0;
		return NOERROR;
	}
	return GetLastError();
}

WLog& WLog::operator ()(PCWSTR format, ...)
{
	va_list args;
	va_start(args, format);

	int len = vswprintf_s(_buf(), _cch(), format, args);

	if (0 < len)
	{
		_Ptr += len;
	}

	va_end(args);

	return *this;
}

_NT_END