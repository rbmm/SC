#pragma once

class WLog
{
	PVOID _BaseAddress;
	ULONG _MaxPtr, _Ptr;

	PWSTR _buf()
	{
		return (PWSTR)_BaseAddress + _Ptr;
	}

	ULONG _cch()
	{
		return _MaxPtr - _Ptr;
	}
	SRWLOCK _lock = {};

public:
	void operator >> (HWND hwnd);

	ULONG Init(SIZE_T RegionSize);

	~WLog()
	{
		if (_BaseAddress)
		{
			LocalFree(_BaseAddress);
		}
	}

	WLog(WLog&&) = delete;
	WLog(WLog&) = delete;
	WLog() : _BaseAddress(0) {}

	operator PCWSTR()
	{
		return (PCWSTR)_BaseAddress;
	}

	WLog& operator ()(PCWSTR format, ...);

	void Paste(HWND hwnd);
};

