#include "stdafx.h"
#include <ntintsafe.h>
//
//#define _PRINT_CPP_NAMES_
#include "../ScEntry/address.h"
#include "log.h"

NTSTATUS GetRegDword(_In_ HANDLE hKey, _In_ PCWSTR pcszValue, _Out_ ULONG* value)
{
	union {
		ULONG64 align;
		KEY_VALUE_PARTIAL_INFORMATION_ALIGN64 kvpi;
	};
	UNICODE_STRING ValueName;
	RtlInitUnicodeString(&ValueName, pcszValue);
	ULONG Length;
	NTSTATUS status = ZwQueryValueKey(hKey, &ValueName, KeyValuePartialInformationAlign64, &kvpi, sizeof(kvpi), &Length);

	if (0 <= status)
	{
		if (sizeof(DWORD) == kvpi.DataLength && REG_DWORD == kvpi.Type)
		{
			*value = *(ULONG*)kvpi.Data;

			return STATUS_SUCCESS;
		}

		return STATUS_OBJECT_TYPE_MISMATCH;
	}

	return status;
}

NTSTATUS AccessRcId(_In_ PVOID hmod, _In_ ULONG id, _Out_ PVOID* Resource, _Out_ PULONG Size)
{
	PCWSTR a[3] = { RT_RCDATA, MAKEINTRESOURCEW(id) };
	PIMAGE_RESOURCE_DATA_ENTRY pirde;
	NTSTATUS status;
	if (0 <= (status = LdrFindResource_U(hmod, a, _countof(a), &pirde)))
	{
		status = LdrAccessResource(hmod, pirde, Resource, Size);
	}

	return status;
}

struct NAI
{
	ULONG name;
	ULONG id;

	static int __cdecl compare(const void* p, const void* q)
	{
		ULONG a = reinterpret_cast<const NAI*>(p)->id, b = reinterpret_cast<const NAI*>(q)->id;
		if (a < b) return -1;
		if (a > b) return +1;
		return 0;
	}
};

PVOID RtlGetProcessHeap()
{
	return NtCurrentTeb()->ProcessEnvironmentBlock->ProcessHeap;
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

	static PCSTR byid(FCL* next, ULONG id)
	{
		if (next) do
		{
			SIZE_T a = 0, b = next->n, o;
			do
			{
				NAI* p = &next->buf[o = (a + b) >> 1];
				ULONG v = p->id;

				if (v == id)
				{
					return RtlOffsetToPointer(next->buf, p->name);
				}

				v < id ? a = o + 1 : b = o;

			} while (a < b);
		} while (next = next->next);

		return 0;
	}
};

void unlink(FCL* first, FCL* item)
{
	for (;;)
	{
		FCL* next = first->next;
		if (next == item)
		{
			first->next = item->next;
			delete item;
			return;
		}
		first = next;
	}
}

ULONG getmin(FCL* first, ULONG prev_min, FCL* out, ULONG& ofs)
{
	if (FCL* next = first->next)
	{
		ULONG min = MAXULONG;
		PCSTR pcsz = 0;
		FCL* p = 0;
		NAI* buf;
		do
		{
			ULONG i = next->m;

			buf = &next->buf[next->n - i];

			ULONG id = buf->id;

			if (id < prev_min)
			{
				__debugbreak();
			}

			while (id == prev_min)
			{
				if (!--next->m)
				{
					FCL* item = next;
					next = next->next;
					unlink(first, item);
					goto __0;
				}

				id = (++buf)->id;
			}

			if (id < min)
			{
				min = id;
				pcsz = RtlOffsetToPointer(next->buf, buf->name);
				p = next;
			}

			next = next->next;
__0:
		} while (next);

		if (p)
		{
			buf = &out->buf[out->n++];
			buf->id = min;
			buf->name = ofs;
			strcpy(RtlOffsetToPointer(out->buf, ofs), pcsz);

			ofs += (ULONG)strlen(pcsz) + 1;

			if (!--p->m)
			{
				unlink(first, p);
			}

			return min;
		}
	}

	return 0;
}

FCL* merge(FCL* p, ULONG n, ULONG s)
{
	if (FCL* out = new(s) FCL)
	{
		out->n = 0, out->m = 0, out->next = 0;
		ULONG min = 0, ofs = n * sizeof(NAI);

		FCL* first = CONTAINING_RECORD(&p, FCL, next);
		while (min = getmin(first, min, out, ofs));

		return out;
	}
	return 0;
}

ULONG parsejson(PCSTR psz, ULONG len, ULONG n, NAI* p, PULONG pofs)
{
	PCSTR end = psz + len;
	if (!len || '{' != *psz || '}' != *--end || '\"' != *--end)
	{
		return false;
	}

	PSTR buf = (PSTR)(p + n), pe;
	ULONG ofs = RtlPointerToOffset(p, buf), m = 0;
	// "id":"name",
	do
	{
		if ('\"' != *++psz)
		{
			return false;
		}
		ULONG id = strtoul(psz + 1, const_cast<char**>(&psz), 10);
		if ('\"' != *psz || ':' != *++psz || '\"' != *++psz)
		{
			return false;
		}

		PCSTR name = psz + 1;
		if (name == end)
		{
			return false;
		}
		PCSTR pc = strchr(name, '\"');
		if (!memcmp(name, "Feature_", _countof("Feature")))
		{
			name += _countof("Feature");
		}

		ULONG nid = strtoul(name, &pe, 10);

		if (!nid || pe != pc || id != nid)
		{
			len = RtlPointerToOffset(name, pc);
			memcpy(buf, name, len);
			buf += len;
			*buf++ = 0;
			p->id = id, p++->name = ofs, m++;
			ofs += len + 1;
		}
		else
		{
			__nop();
		}

		if (pc == end)
		{
			*pofs += ofs;
			return m;
		}

		if (',' != *++pc)
		{
			return false;
		}

		psz = pc;
	} while (--n);

	return 0;
}

NTSTATUS MapImage(_In_ PCWSTR pszName, _Out_ void** BaseAddress)
{
	NTSTATUS status;
	UNICODE_STRING ObjectName;
	if (0 <= (status = RtlDosPathNameToNtPathName_U_WithStatus(pszName, &ObjectName, 0, 0)))
	{
		HANDLE hFile, hSection;
		SIZE_T ViewSize = 0;
		IO_STATUS_BLOCK iosb;
		OBJECT_ATTRIBUTES oa = { sizeof(oa), 0, &ObjectName };

		status = NtOpenFile(&hFile, FILE_GENERIC_READ, &oa, &iosb, FILE_SHARE_READ, FILE_SYNCHRONOUS_IO_NONALERT);

		RtlFreeUnicodeString(&ObjectName);

		if (0 <= status)
		{
			status = NtCreateSection(&hSection, SECTION_MAP_READ, 0, 0, PAGE_READONLY, SEC_IMAGE, hFile);
			NtClose(hFile);

			if (0 <= status)
			{
				status = ZwMapViewOfSection(hSection, NtCurrentProcess(), BaseAddress, 0, 0, 0,
					&ViewSize, ViewUnmap, MEM_TOP_DOWN, PAGE_READONLY);

				NtClose(hSection);
			}
		}
	}

	return status;
}

FCL* FtInit(_Out_ PULONG pN, _Out_ PULONG ps)
{
	FCL* first = 0;
	union {
		ULONG64 align;
		KEY_BASIC_INFORMATION kni;
		KEY_VALUE_PARTIAL_INFORMATION_ALIGN64 kvpi;
		WCHAR buf[MAX_PATH];
	};

	static const WCHAR FeatureManagement[] = _YW(L"SYSTEM\\CurrentControlSet\\Control\\FeatureManagement");
	static const WCHAR Registry[] = _YW(L"\\Registry\\MACHINE\\");
	static const WCHAR FeatureInventory[] = _YW(L"\\FeatureInventory");
	static const WCHAR ResId[] = _YW(L"MetadataResId");
	static const WCHAR DllRes[] = _YW(L"DllRes");

	NTSTATUS status;
	ULONG Length, N = 0, s = 0;

	if (0 <= (status = RtlGetPersistedStateLocation(FeatureManagement + _countof("SYSTEM\\CurrentControlSet\\Control"), 0,
		FeatureManagement, LocationTypeRegistry, buf + _countof(Registry) - 1,
		sizeof(buf) - sizeof(FeatureInventory) - sizeof(Registry) + 2 * sizeof(WCHAR), &Length)))
	{
		memcpy(buf, Registry, sizeof(Registry) - sizeof(WCHAR));
		memcpy((PBYTE)buf + sizeof(Registry) + Length - 2 * sizeof(WCHAR), FeatureInventory, sizeof(FeatureInventory));

		UNICODE_STRING ObjectName = {
			(USHORT)(Length + sizeof(Registry) + sizeof(FeatureInventory) - 3 * sizeof(WCHAR)),
			(USHORT)(Length + sizeof(Registry) + sizeof(FeatureInventory) - 2 * sizeof(WCHAR)), buf
		};
		OBJECT_ATTRIBUTES oa = { sizeof(oa), 0, &ObjectName, OBJ_CASE_INSENSITIVE };
		if (0 <= (status = ZwOpenKey(&oa.RootDirectory, KEY_READ, &oa)))
		{
			ULONG Index = 0;
			do
			{
				if (0 <= (status = ZwEnumerateKey(oa.RootDirectory, Index++, KeyBasicInformation, &kni, sizeof(buf), &Length)))
				{
					ObjectName.Buffer = kni.Name;
					ObjectName.MaximumLength = ObjectName.Length = (USHORT)kni.NameLength;
					HANDLE hKey;
					if (0 <= ZwOpenKey(&hKey, KEY_READ, &oa))
					{
						ULONG MetadataResId, DataResId;
						if (0 <= GetRegDword(hKey, ResId, &MetadataResId) &&
							0 <= GetRegDword(hKey, ResId + _countof("Meta") - 1, &DataResId))
						{
							RtlInitUnicodeString(&ObjectName, DllRes);

							if (0 <= ZwQueryValueKey(hKey, &ObjectName, KeyValuePartialInformationAlign64,
								&kvpi, sizeof(buf), &Length))
							{
								if (REG_SZ == kvpi.Type &&
									sizeof(WCHAR) < kvpi.DataLength &&
									!(kvpi.DataLength & (sizeof(WCHAR) - 1)) &&
									!*(WCHAR*)RtlOffsetToPointer(kvpi.Data, kvpi.DataLength - sizeof(WCHAR)))
								{
									PVOID hmod = 0;
									if (0 <= MapImage((PWSTR)kvpi.Data, &hmod))
									{
										struct FH {
											ULONG version;
											ULONG hash;//??
											ULONG idCount;
											ULONG u;
											ULONG id[];
										};
										union {
											FH* ph;
											PVOID pvDataResId;
										};
										union {
											PCSTR json;
											PVOID pvMetadataResId;
										};

										if (0 <= AccessRcId(hmod, DataResId, &pvDataResId, &DataResId) &&
											sizeof(FH) < DataResId &&
											sizeof(FH) + ph->idCount * 2 * sizeof(ULONG) <= DataResId &&
											0 <= AccessRcId(hmod, MetadataResId, &pvMetadataResId, &MetadataResId))
										{
											if (FCL* p = new(MetadataResId) FCL)
											{
												p->m = ph->idCount;
												if (ULONG n = parsejson((PCSTR)pvMetadataResId, MetadataResId, ph->idCount, p->buf, &Length))
												{
													qsort(p->buf, n, sizeof(NAI), NAI::compare);

													N += n;

													s += Length - (p->m - n) * sizeof(NAI);

													p->m = n;
													p->n = n;
													p->next = first;
													first = p;
												}
												else
												{
													delete p;
												}
											}
										}
										ZwUnmapViewOfSection(NtCurrentProcess(), hmod);
									}
								}
							}

						}
						NtClose(hKey);
					}
				}
			} while (STATUS_NO_MORE_ENTRIES != status);

			NtClose(oa.RootDirectory);
		}
	}

	*pN = N, * ps = s;
	return first;
}

FCL* FtInit()
{
	ULONG N, S;
	if (FCL* p = FtInit(&N, &S))
	{
		return merge(p, N, S);
	}
	return 0;
}

struct CER 
{
	ULONG FeatureId;
	RTL_FEATURE_CONFIGURATION_TYPE FeatureType;
	NTSTATUS status;
	ULONG EnabledState;
};

EXTERN_C_START
extern FCL* g_p;
extern CER* g_pcr;
extern PVOID g_buf;
extern ULONG g_n;
EXTERN_C_END

enum class RTL_FEATURE_ENABLED_STATE
{
	Default,
	Disabled,
	Enabled
};

enum class RTL_FEATURE_CONFIGURATION_PRIORITY
{
	ImageDefault,
	EKB,
	Safeguard,
	ImageDefaultEditionOverride,
	Service,
	Dynamic = 6,
	User = 8,
	Security,
	UserPolicy,
	Test = 12,
	ImageOverride = 15
};

enum class RTL_FEATURE_VARIANT_PAYLOAD_KIND
{
	None,
	Resident,
	External
};

enum class RTL_FEATURE_CONFIGURATION_OPERATION
{
	None,
	FeatureState,
	VariantState,
	ResetState
};

enum class RTL_FEATURE_ENABLED_STATE_OPTIONS
{
	None,
	WexpConfig
};

enum BSD_FEATURE_CONFIGURATION_STATE
{
	Uninitialized,
	BootPending,
	LKGPending,
	RollbackPending,
	Committed
};

PCSTR GetEnabledState(RTL_FEATURE_ENABLED_STATE EnabledState)
{
	switch (EnabledState)
	{
	case RTL_FEATURE_ENABLED_STATE::Default: return _YA("DEF");
	case RTL_FEATURE_ENABLED_STATE::Disabled: return _YA("OFF");
	case RTL_FEATURE_ENABLED_STATE::Enabled: return _YA("ON");
	}

	return _YA("UNK");
}

void LogFc(_In_ ULONG FeatureId,
	_In_ RTL_FEATURE_CONFIGURATION_TYPE FeatureType,
	_In_ RTL_FEATURE_ENABLED_STATE EnabledState,
	_In_ NTSTATUS status
)
{
	PCSTR pszEnabledState = GetEnabledState(EnabledState);

	PCSTR name = FCL::byid(g_p, FeatureId);

	if (!name) name = _YA("");
	DbgPrint(_YA("FC(%x %u(%hs) %hs)=%x\r\n"), FeatureType, FeatureId, name, pszEnabledState, status);
}

NTSTATUS
NTAPI
hook_RtlQueryFeatureConfiguration(
	_In_ ULONG FeatureId,
	_In_ RTL_FEATURE_CONFIGURATION_TYPE FeatureType,
	_Inout_ PULONGLONG ChangeStamp,
	_In_ PRTL_FEATURE_CONFIGURATION FeatureConfiguration
)
{
	NTSTATUS status = RtlQueryFeatureConfiguration(FeatureId, FeatureType, ChangeStamp, FeatureConfiguration);

	if (g_pcr)
	{
		if (g_n)
		{
			g_pcr->EnabledState = FeatureConfiguration->EnabledState;
			g_pcr->FeatureId = FeatureId;
			g_pcr->FeatureType = FeatureType;
			g_pcr++->status = status;
			--g_n;
		}
	}
	else
	{
		LogFc(FeatureId, FeatureType, (RTL_FEATURE_ENABLED_STATE)FeatureConfiguration->EnabledState, status);
	}
	return status;
}

EXTERN_C extern PVOID __imp_RtlQueryFeatureConfiguration;

PVOID GetNtBase();
PVOID __fastcall GetFuncAddressEx(PIMAGE_DOS_HEADER pidh, PCSTR ProcedureName);

#include "../detour/detour.h"

ULONG GetLineCount(PSTR psz, ULONG* ps)
{
	ULONG n = 0, s = 0;
	PSTR name;
	while ((psz = strchr(psz, ':')) && ' ' == *++psz && (psz = strchr(name = psz, '\r')) && '\n' == *++psz)
	{
		s += RtlPointerToOffset(name, psz);
		++psz, n++;
	}

	*ps = s;
	return n;
}

FCL* parse(PSTR psz)
{
	ULONG s;
	if (ULONG n = GetLineCount(psz, &s))
	{
		ULONG name = n * sizeof(NAI);
		if (FCL* out = new(s + name) FCL)
		{
			NAI* p = out->buf;
			PSTR buf = (PSTR)(p + n), pc;
			n = 0;
			while (ULONG id = strtoul(psz, &psz, 10))
			{
				if (':' == *psz++ && ' ' == *psz++)
				{
					p->id = id;
					p->name = name;
					if ((psz = strchr(pc = psz, '\r')))
					{
						ULONG len = RtlPointerToOffset(pc, psz);
						if ('\n' == *++psz)
						{
							memcpy(buf, pc, len);
							buf += len;
							*buf++ = 0;
							name += len + 1;
							++psz, n++, p++;
						}
					}
				}
			}

			if (n)
			{
				out->n = n;
				out->m = n;
				return out;
			}

			delete out;
		}
	}

	return 0;
}

NTSTATUS ReadFromFile(_In_ HANDLE hFile, _Out_ PBYTE* ppb, _Out_ ULONG* pcb, _In_ ULONG _cb = 0, _In_ ULONG cb_ = 0)
{
	NTSTATUS status;
	FILE_STANDARD_INFORMATION fsi;
	IO_STATUS_BLOCK iosb;

	if (0 <= (status = NtQueryInformationFile(hFile, &iosb, &fsi, sizeof(fsi), FileStandardInformation)))
	{
		if (fsi.EndOfFile.QuadPart > 0x10000000)
		{
			status = STATUS_FILE_TOO_LARGE;
		}
		else
		{		
			if (PVOID pb = RtlAllocateHeap(RtlGetProcessHeap(), 0, _cb + fsi.EndOfFile.LowPart + cb_))
			{
				if (0 > (status = NtReadFile(hFile, 0, 0, 0, &iosb, (PBYTE)pb + _cb, fsi.EndOfFile.LowPart, 0, 0)))
				{
					RtlFreeHeap(RtlGetProcessHeap(), 0, pb);
				}
				else
				{
					*ppb = (PBYTE)pb;
					*pcb = (ULONG)iosb.Information;
				}
			}
			else
			{
				status = STATUS_NO_MEMORY;
			}
		}
	}

	return status;
}

NTSTATUS ReadFromFile(_In_ PUNICODE_STRING ObjectName, _Out_ PBYTE* ppb, _Out_ ULONG* pcb, _In_ ULONG _cb /*= 0*/, _In_ ULONG cb_ /*= 0*/)
{
	OBJECT_ATTRIBUTES oa = { sizeof(oa), 0, ObjectName, OBJ_CASE_INSENSITIVE };

	NTSTATUS status;

	HANDLE hFile;
	IO_STATUS_BLOCK iosb;

	if (0 <= (status = NtOpenFile(&hFile, FILE_GENERIC_READ, &oa, &iosb,
		FILE_SHARE_READ, FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE)))
	{
		status = ReadFromFile(hFile, ppb, pcb, _cb, cb_);
		NtClose(hFile);
	}

	return status;
}

FCL* LoadFromFile()
{
	PBYTE pb;
	ULONG cb;
	UNICODE_STRING ObjectName;
	RtlInitUnicodeString(&ObjectName, _YW(L"\\BaseNamedObjects\\Restricted\\featurestaging.txt"));
	
	if (!ReadFromFile(&ObjectName, &pb, &cb, 0, 1))
	{
		pb[cb] = 0;
		FCL* out = parse((PSTR)pb);
		RtlFreeHeap(RtlGetProcessHeap(), 0, pb);
		return out;
	}

	return 0;
}

void Init2()
{
	(g_p = LoadFromFile()) || (g_p = FtInit());

	if (g_buf)
	{
		if (ULONG n = (ULONG)(g_pcr - (CER*)g_buf))
		{
			CER* pcr = (CER*)g_buf;
			do
			{
				LogFc(pcr->FeatureId, pcr->FeatureType, (RTL_FEATURE_ENABLED_STATE)pcr->EnabledState, pcr->status);
			} while (pcr++, --n);
		}

		SIZE_T s = 0;
		ZwFreeVirtualMemory(NtCurrentProcess(), &g_buf, &s, MEM_RELEASE);
		g_buf = 0;
		g_pcr = 0;
	}
}

void SetHook()
{
	if (__imp_RtlQueryFeatureConfiguration = 
		GetFuncAddressEx((PIMAGE_DOS_HEADER)GetNtBase(), _YA("RtlQueryFeatureConfiguration")))
	{
		PVOID pv = 0;
		SIZE_T s = 0x10000;
		if (0 <= ZwAllocateVirtualMemory(NtCurrentProcess(), &pv, 0, &s, MEM_COMMIT, PAGE_READWRITE))
		{
			g_buf = pv;
			g_pcr = (CER*)pv;
			g_n = 0x10000 / sizeof(CER);
			DetourInit();
			TrHook(&__imp_RtlQueryFeatureConfiguration, _Y(hook_RtlQueryFeatureConfiguration));
		}
	}
}
