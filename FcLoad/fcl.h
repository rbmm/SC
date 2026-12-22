#pragma once

struct NAI
{
	ULONG name;
	ULONG id;

	static int __cdecl compare(const void* p, const void* q);
};

inline PVOID RtlGetProcessHeap()
{
	return reinterpret_cast<_TEB*>(NtCurrentTeb())->ProcessEnvironmentBlock->ProcessHeap;
}

struct FCL
{
	FCL* next = 0;
	ULONG n, m;
	NAI buf[];

	void* operator new(size_t s, ULONG cb)
	{
		return RtlAllocateHeap(RtlGetProcessHeap(), 0, s + cb);
	}

	void operator delete(void* pv)
	{
		RtlFreeHeap(RtlGetProcessHeap(), 0, pv);
	}

	static PCSTR byid(FCL* next, ULONG id, BOOLEAN bHash = FALSE);

	static ULONG byid(FCL* next, PCSTR pcsz, ULONG len = 0)
	{
		return (ULONG)(ULONG_PTR)byid(next, RtlComputeCrc32(0, pcsz, len ? len : (ULONG)strlen(pcsz)), TRUE);
	}

	FCL* Duplicate();
};

FCL* FtInit();
FCL* LoadFromFile();
