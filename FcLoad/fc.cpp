#include "stdafx.h"

_NT_BEGIN

#include "wlog.h"
#include "rtlfc.h"

PCSTR GetPriority(RTL_FEATURE_CONFIGURATION_PRIORITY Priority, PSTR buf, ULONG cch)
{
#define FCP(x) case RTL_FEATURE_CONFIGURATION_PRIORITY::x: return #x
	switch (Priority)
	{
		FCP(ImageDefault);
		FCP(EKB);
		FCP(Safeguard);
		FCP(ImageDefaultEditionOverride);
		FCP(Service);
		FCP(Dynamic);
		FCP(User);
		FCP(Security);
		FCP(UserPolicy);
		FCP(Test);
		FCP(ImageOverride);
	}

	sprintf_s(buf, cch, "%x", Priority);
	return buf;
}

PCSTR GetEnabledState(RTL_FEATURE_ENABLED_STATE EnabledState)
{
	switch (EnabledState)
	{
	case RTL_FEATURE_ENABLED_STATE::Default: return ("DEF");
	case RTL_FEATURE_ENABLED_STATE::Disabled: return ("OFF");
	case RTL_FEATURE_ENABLED_STATE::Enabled: return ("ON");
	}

	return ("UNK");
}

PCSTR GetPayloadKind(RTL_FEATURE_VARIANT_PAYLOAD_KIND PayloadKind)
{
#define FCK(x) case RTL_FEATURE_VARIANT_PAYLOAD_KIND::x: return #x
	switch (PayloadKind)
	{
		FCK(None);
		FCK(Resident);
		FCK(External);
	}

	return ("UNK");
}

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
	return reinterpret_cast<_TEB*>(NtCurrentTeb())->ProcessEnvironmentBlock->ProcessHeap;
}

struct FCL
{
	FCL* next;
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

	PSTR buf = (PSTR)(p + n);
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
		len = RtlPointerToOffset(name, pc);
		memcpy(buf, name, len);
		buf += len;
		*buf++ = 0;
		p->id = id, p++->name = ofs, m++;
		ofs += len + 1;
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

	static const WCHAR FeatureManagement[] = (L"SYSTEM\\CurrentControlSet\\Control\\FeatureManagement");
	static const WCHAR Registry[] = (L"\\Registry\\MACHINE\\");
	static const WCHAR FeatureInventory[] = (L"\\FeatureInventory");
	static const WCHAR ResId[] = (L"MetadataResId");
	static const WCHAR DllRes[] = (L"DllRes");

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
												if (ULONG n = parsejson((PCSTR)pvMetadataResId, MetadataResId, ph->idCount, p->buf, &s))
												{
													qsort(p->buf, n, sizeof(NAI), NAI::compare);

													N += n;

													s -= (p->m - n) * sizeof(NAI);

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

NTSTATUS QueryAllFeatureConfigurations(WLog& log, _In_ FCL* out)
{
	ULONGLONG ChangeStamp;
	PRTL_FEATURE_CONFIGURATION FeatureConfigurations = 0;
	SIZE_T FeatureConfigurationCount = 0;
	NTSTATUS status;
	do
	{
		if (FeatureConfigurationCount && !(FeatureConfigurations = new RTL_FEATURE_CONFIGURATION[FeatureConfigurationCount]))
		{
			status = STATUS_NO_MEMORY;
			break;
		}

		if (0 <= (status = RtlQueryAllFeatureConfigurations(RtlFeatureConfigurationRuntime, &ChangeStamp,
			FeatureConfigurations, &FeatureConfigurationCount)))
		{
			if (FeatureConfigurationCount)
			{
				FeatureConfigurations += FeatureConfigurationCount;
				do
				{
					--FeatureConfigurations;
					ULONG FeatureId = FeatureConfigurations->FeatureId;

					PCSTR name = FCL::byid(out, FeatureId);

					char tmp[16];
					log(L"%u(%hs): %4hs %x %x %x %hs %hs\r\n", FeatureId,
						name ? name : "",
						GetEnabledState(FeatureConfigurations->EnabledState),
						FeatureConfigurations->IsWexpConfiguration, FeatureConfigurations->HasSubscriptions,
						FeatureConfigurations->Variant,
						GetPriority(FeatureConfigurations->Priority, tmp, _countof(tmp)),
						GetPayloadKind(FeatureConfigurations->VariantPayloadKind));

				} while (--FeatureConfigurationCount);
			}
		}

		delete[] FeatureConfigurations;

	} while (STATUS_BUFFER_OVERFLOW == status);

	return status;
}

NTSTATUS QueryAllFeatureConfigurations(WLog& log)
{
	if (FCL * out = FtInit())
	{
		NTSTATUS status = QueryAllFeatureConfigurations(log, out);
		delete out;
		return status;
	}

	return STATUS_UNSUCCESSFUL;
}

_NT_END