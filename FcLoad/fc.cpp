#include "stdafx.h"

_NT_BEGIN

#include "wlog.h"
#include "rtlfc.h"
#include "util.h"
#include "key.h"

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

#include "fcl.h"

int __cdecl NAI::compare(const void* p, const void* q)
{
	ULONG a = reinterpret_cast<const NAI*>(p)->id, b = reinterpret_cast<const NAI*>(q)->id;
	if (a < b) return -1;
	if (a > b) return +1;
	return 0;
}

PCSTR FCL::byid(FCL* next, ULONG id, BOOLEAN bHash /*= FALSE*/)
{
	if (next)
	{
		do
		{
			SIZE_T a = 0, b = next->n, o;

			if (b)
			{
				do
				{
					NAI* p = &next->buf[o = (a + b) >> 1];
					ULONG v = p->id;

					if (v == id)
					{
						v = p->name;
						return bHash ? (PCSTR)(ULONG_PTR)v : RtlOffsetToPointer(next->buf, v);
					}

					v < id ? a = o + 1 : b = o;

				} while (a < b);
			}
		} while (next = next->next);
	}

	return 0;
}

FCL* FCL::Duplicate()
{
	if (ULONG i = n)
	{
		if (FCL* out = new(i * sizeof(NAI)) FCL)
		{
			out->n = i, out->m = i;

			NAI* pn = buf, * qn = out->buf;
			PVOID p = buf;
			do
			{
				PCSTR name = RtlOffsetToPointer(p, pn->name);
				qn->id = RtlComputeCrc32(0, name, (ULONG)strlen(name));
				qn++->name = pn++->id;
			} while (--i);

			qsort(out->buf, n, sizeof(NAI), NAI::compare);
			return out;
		}
	}

	return 0;
}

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

struct Inventory : public RKE
{
	FCL** m_first;
	ULONG m_N = 0, m_S = 0;

	virtual BOOLEAN OnKey(HANDLE hKey, PUNICODE_STRING KeyName, PVOID buf, ULONG cb)
	{
		static const WCHAR szMetadataResId[] = L"MetadataResId";
		ULONG MetadataResId, DataResId;
		if (0 <= GetRegDword(hKey, szMetadataResId, &MetadataResId) &&
			0 <= GetRegDword(hKey, szMetadataResId + _countof("Meta") - 1, &DataResId))
		{
			RtlInitUnicodeString(KeyName, L"DllRes");

			if (0 <= ZwQueryValueKey(hKey, KeyName, KeyValuePartialInformationAlign64, buf, cb, &cb))
			{
				if (REG_SZ == reinterpret_cast<KEY_VALUE_PARTIAL_INFORMATION_ALIGN64*>(buf)->Type &&
					sizeof(WCHAR) < (cb = reinterpret_cast<KEY_VALUE_PARTIAL_INFORMATION_ALIGN64*>(buf)->DataLength) &&
					!(cb & (sizeof(WCHAR) - 1)) &&
					!*(WCHAR*)RtlOffsetToPointer(reinterpret_cast<KEY_VALUE_PARTIAL_INFORMATION_ALIGN64*>(buf)->Data, cb - sizeof(WCHAR)))
				{
					PVOID hmod = 0;
					if (0 <= MapImage((PWSTR)reinterpret_cast<KEY_VALUE_PARTIAL_INFORMATION_ALIGN64*>(buf)->Data, &hmod))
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
								if (ULONG n = parsejson((PCSTR)pvMetadataResId, MetadataResId, ph->idCount, p->buf, &cb))
								{
									qsort(p->buf, n, sizeof(NAI), NAI::compare);

									m_N += n;

									m_S += cb - (p->m - n) * sizeof(NAI);

									p->m = n;
									p->n = n;
									p->next = *m_first;
									*m_first = p;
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

		return FALSE;
	}

	Inventory(FCL** first) : m_first(first)
	{
	}
};

FCL* FtInit(_Out_ PULONG pN, _Out_ PULONG ps)
{
	FCL* first = 0;
	union {
		ULONG64 align;
		WCHAR buf[MAX_PATH];
	};

	static const WCHAR FeatureInventory[] = L"\\FeatureInventory";

	HANDLE hKey;
	if (0 <= OpenFeatureSubKey(&hKey, FeatureInventory, sizeof(FeatureInventory), buf, sizeof(buf)))
	{
		Inventory inv(&first);
		inv.Enum(hKey, buf, sizeof(buf), KEY_READ, 0);
		NtClose(hKey);
		*pN = inv.m_N, * ps = inv.m_S;
	}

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

#include "msgbox.h"

FCL* LoadFromFile()
{
	FCL* out = 0;
	PBYTE pb;
	ULONG cb;
	UNICODE_STRING ObjectName;
	if (0 <= RtlDosPathNameToNtPathName_U_WithStatus(L"FeatureInventory.txt", &ObjectName, 0, 0))
	{
		if (!ReadFromFile(&ObjectName, &pb, &cb, 0, 1))
		{
			pb[cb] = 0;
			out = parse((PSTR)pb);
			LocalFree(pb);
			if (out)
			{
				HANDLE hLink;
				static const SECURITY_DESCRIPTOR sd = { SECURITY_DESCRIPTOR_REVISION, 0, SE_DACL_PRESENT };
				STATIC_OBJECT_ATTRIBUTES_EX(soa, "\\BaseNamedObjects\\Restricted\\featurestaging.txt",
					OBJ_CASE_INSENSITIVE, const_cast<SECURITY_DESCRIPTOR*>(&sd), 0);

				if (NTSTATUS status = ZwCreateSymbolicLinkObject(&hLink, SYMBOLIC_LINK_ALL_ACCESS, &soa, &ObjectName))
				{
					ShowErrorBox(0, status, L"CreateSymbolicLink");
				}
			}
		}
		RtlFreeUnicodeString(&ObjectName);
	}

	return out;
}

ULONG ObfuscateFeatureId(ULONG featureId)
{
	return _lrotl(_byteswap_ulong(featureId ^ 0x74161A4E) ^ 0x8FB23D4F, 1) ^ 0x833EA8FF;
}

ULONG DeobfuscateFeatureId(ULONG featureId)
{
	return _byteswap_ulong(_lrotr((featureId) ^ 0x833EA8FF, 1) ^ 0x8FB23D4F) ^ 0x74161A4E;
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

		if (0 <= (status = RtlQueryAllFeatureConfigurations(RTL_FEATURE_CONFIGURATION_TYPE::Runtime, &ChangeStamp,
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
					log(L"%u(\"%hs\"): %4hs %x %x %x %hs %hs\r\n", FeatureId, name ? name : "",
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

NTSTATUS DumpAllNames(WLog& log, _In_ FCL* out)
{
	if (ULONG n = out->n)
	{
		NAI* q = out->buf, * e = q;
		do
		{
			log(L"%10u: %hs\r\n", q->id, RtlOffsetToPointer(e, q->name));
		} while (q++, --n);
	}
	return STATUS_SUCCESS;
}

STATIC_UNICODE_STRING(g_EnabledState, "EnabledState\0#");
STATIC_UNICODE_STRING(g_EnabledStateOptions, "EnabledStateOptions");

struct RKE_FID : public RKE
{
	WLog& m_log;
	FCL* m_out;
	RTL_FEATURE_CONFIGURATION_PRIORITY m_Priority;
	BOOLEAN m_bRevert;

	virtual BOOLEAN OnKey(HANDLE hKey, PUNICODE_STRING KeyName, PVOID /*buf*/, ULONG /*cb*/)
	{
		ULONG FeatureId;
		if (0 <= RtlUnicodeStringToInteger(KeyName, 10, &FeatureId))
		{
			FeatureId = DeobfuscateFeatureId(FeatureId);

			ULONG _value, value;
			if (0 <= GetRegDword(hKey, &g_EnabledState, &_value))
			{
				ULONG EnabledStateOptions = (_value >> 8) & 15;
				_value &= 0xFF;

				if (0 > GetRegDword(hKey, g_EnabledState.Buffer, &value))
				{
					value = MAXDWORD;
				}
				char tmp[16];
				PCSTR name = FCL::byid(m_out, FeatureId);
				m_log(L"%u(%hs): %hs(%hs) %hs\r\n", FeatureId, name ? name : "",
					MAXDWORD == value ? "?" : GetEnabledState((RTL_FEATURE_ENABLED_STATE)value),
					0 > (LONG)_value ? "NOT EXIST" : GetEnabledState((RTL_FEATURE_ENABLED_STATE)_value),
					GetPriority(m_Priority, tmp, _countof(tmp)));

				if (m_bRevert)
				{
					switch (_value)
					{
					case MAXULONG: // key not exist
						return 0 <= ZwDeleteKey(hKey);
					case MINLONG: // value not exist
						RtlInitUnicodeString(KeyName, g_EnabledState.Buffer);
						ZwDeleteValueKey(hKey, KeyName);
						break;
					default:
						if (_value != value)
						{
							SetRegDword(hKey, &g_EnabledStateOptions, EnabledStateOptions);

							if (NTSTATUS status = SetRegDword(hKey, g_EnabledState.Buffer, _value))
							{
								m_log(L"\t!! %x\r\n", status);
							}
						}
						break;
					}
					ZwDeleteValueKey(hKey, &g_EnabledState);
				}
			}
		}

		return FALSE;
	}

	RKE_FID(WLog& log, FCL* out, RTL_FEATURE_CONFIGURATION_PRIORITY Priority, BOOLEAN bRevert) 
		: m_Priority(Priority), m_out(out), m_bRevert(bRevert), m_log(log)
	{
	}
};

struct RKE_P : public RKE
{
	WLog& m_log;
	FCL* m_out;
	BOOLEAN m_bRevert;

	virtual BOOLEAN OnKey(HANDLE hKey, PUNICODE_STRING KeyName, PVOID buf, ULONG cb)
	{
		ULONG Priority;
		if (0 <= RtlUnicodeStringToInteger(KeyName, 10, &Priority))
		{
			RKE_FID fid(m_log, m_out, (RTL_FEATURE_CONFIGURATION_PRIORITY)Priority, m_bRevert);

			fid.Enum(hKey, buf, cb, KEY_ALL_ACCESS, REG_OPTION_BACKUP_RESTORE);
		}
		return FALSE;
	}

	RKE_P(WLog& log, FCL* out, BOOLEAN bRevert) : m_out(out), m_bRevert(bRevert), m_log(log)
	{
	}
};

static const WCHAR Overrides[] = L"\\Overrides";

NTSTATUS FullReset(WLog& log, FCL* out)
{
	BOOLEAN bRevert = (ULONG_PTR)out & 1;
	(ULONG_PTR&)out &= ~1;

	HANDLE hKey;
	union {
		ULONG64 align;
		UCHAR buf[sizeof(KEY_BASIC_INFORMATION) + 0x100 * sizeof(WCHAR)];
	};

	if (0 <= OpenFeatureSubKey(&hKey, Overrides, sizeof(Overrides), buf, sizeof(buf)))
	{
		RKE_P pp(log, out, bRevert);
		pp.Enum(hKey, buf, sizeof(buf));

		NtClose(hKey);
	}

	return 0;
}

NTSTATUS SetFeatureConfigurationsInRegistry(ULONG FeatureId,
	RTL_FEATURE_CONFIGURATION_PRIORITY Priority,
	RTL_FEATURE_ENABLED_STATE State,
	RTL_FEATURE_ENABLED_STATE_OPTIONS StateOptions,
	BOOLEAN bReset = FALSE)
{
	UNICODE_STRING ObjectName;
	OBJECT_ATTRIBUTES oa = { sizeof(oa), 0, &ObjectName, OBJ_CASE_INSENSITIVE };
	NTSTATUS status;
	WCHAR buf[MAX_PATH];
	if (0 <= (status = OpenFeatureSubKey(&oa.RootDirectory, Overrides, sizeof(Overrides),
		buf, sizeof(buf), KEY_READ | KEY_WRITE, REG_OPTION_BACKUP_RESTORE)))
	{
		swprintf_s(buf, _countof(buf), L"%u", Priority);
		RtlInitUnicodeString(&ObjectName, buf);
		HANDLE hKey;
		status = ZwCreateKey(&hKey, KEY_WRITE, &oa, 0, 0, REG_OPTION_BACKUP_RESTORE, 0);
		NtClose(oa.RootDirectory);
		if (0 <= status)
		{
			oa.RootDirectory = hKey;
			swprintf_s(buf, _countof(buf), L"%u", ObfuscateFeatureId(FeatureId));
			RtlInitUnicodeString(&ObjectName, buf);

			ULONG d;
			status = ZwCreateKey(&hKey, KEY_ALL_ACCESS, &oa, 0, 0, REG_OPTION_BACKUP_RESTORE, &d);
			NtClose(oa.RootDirectory);

			if (0 <= status)
			{
				ULONG state, so = 0;
				BOOLEAN bSaveState = TRUE;

				if (REG_OPENED_EXISTING_KEY != d)
				{
					state = MAXULONG;
				}
				else
				{
					if (0 <= (status = GetRegDword(hKey, &g_EnabledState, &state)))
					{
						if (bReset)
						{
							switch (state)
							{
							case MAXULONG: // key not exist
								status = ZwDeleteKey(hKey);
								break;
							case MINLONG: // value not exist
								RtlInitUnicodeString(&ObjectName, g_EnabledState.Buffer);
								status = ZwDeleteValueKey(hKey, &ObjectName);
								break;
							default:
								SetRegDword(hKey, &g_EnabledStateOptions, (state >> 8) & 15);
								status = SetRegDword(hKey, g_EnabledState.Buffer, state & 0xFF);
								break;
							}
							ZwDeleteValueKey(hKey, &g_EnabledState);
							return status;
						}

						bSaveState = FALSE;
					}

					if (bReset)
					{
						return status;
					}

					if (0 > GetRegDword(hKey, g_EnabledState.Buffer, &state))
					{
						state = MINLONG;
					}

					if (0 <= GetRegDword(hKey, &g_EnabledStateOptions, &so))
					{
						state |= (so &= 15) << 8;
					}
				}

				if (state != static_cast<ULONG>(State))
				{
					if (bSaveState)
					{
						SetRegDword(hKey, &g_EnabledState, state);
					}

					if (so != static_cast<ULONG>(StateOptions))
					{
						SetRegDword(hKey, &g_EnabledStateOptions, static_cast<ULONG>(StateOptions));
					}
					status = SetRegDword(hKey, g_EnabledState.Buffer, static_cast<ULONG>(State));
				}
				else
				{
					status = HRESULT_FROM_NT(STATUS_ALREADY_COMPLETE);
				}

				NtClose(hKey);
			}
		}
	}

	return status;
}

_NT_END