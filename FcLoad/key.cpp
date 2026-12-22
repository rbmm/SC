#include "stdafx.h"

_NT_BEGIN

#include "key.h"

NTSTATUS GetRegDword(_In_ HANDLE hKey, _In_ PCUNICODE_STRING ValueName, _Out_ ULONG* value)
{
	union {
		ULONG64 align;
		KEY_VALUE_PARTIAL_INFORMATION_ALIGN64 kvpi;
	};

	ULONG Length;
	NTSTATUS status = ZwQueryValueKey(hKey, ValueName, KeyValuePartialInformationAlign64, &kvpi, sizeof(kvpi), &Length);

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

NTSTATUS GetRegDword(_In_ HANDLE hKey, _In_ PCWSTR pcszValue, _Out_ ULONG* value)
{
	UNICODE_STRING ValueName;
	RtlInitUnicodeString(&ValueName, pcszValue);

	return GetRegDword(hKey, &ValueName, value);
}

NTSTATUS OpenFeatureSubKey(_Out_ PHANDLE KeyHandle, _In_ PCWSTR pcszKey, _In_ ULONG cbKey, PVOID buf, ULONG cb, ACCESS_MASK DesiredAccess, ULONG options)
{
	static const WCHAR FeatureManagement[] = L"SYSTEM\\CurrentControlSet\\Control\\FeatureManagement";
	static const WCHAR Registry[] = L"\\Registry\\MACHINE\\";

	NTSTATUS status;
	ULONG Length;

	if (cb < cbKey + sizeof(Registry))
	{
		return STATUS_BUFFER_TOO_SMALL;
	}

	if (0 <= (status = RtlGetPersistedStateLocation(FeatureManagement + _countof("SYSTEM\\CurrentControlSet\\Control"), 0, 
		FeatureManagement, LocationTypeRegistry, (PWSTR)buf + _countof(Registry) - 1, 
		cb - cbKey - sizeof(Registry) + 2 * sizeof(WCHAR), &Length)))
	{
		memcpy(buf, Registry, sizeof(Registry) - sizeof(WCHAR));
		memcpy((PBYTE)buf + sizeof(Registry) + Length - 2 * sizeof(WCHAR), pcszKey, cbKey);

		UNICODE_STRING ObjectName = {
			(USHORT)(Length + sizeof(Registry) + cbKey - 3*sizeof(WCHAR)), 
			(USHORT)(Length + sizeof(Registry) + cbKey - 2*sizeof(WCHAR)), 
			(PWSTR)buf 
		};

		OBJECT_ATTRIBUTES oa = { sizeof(oa), 0, &ObjectName, OBJ_CASE_INSENSITIVE };
		return ZwOpenKeyEx(KeyHandle, DesiredAccess, &oa, options);
	}

	return status;
}

NTSTATUS RKE::Enum(HANDLE hKey, PVOID buf, ULONG cb, ACCESS_MASK DesiredAccess, ULONG options)
{
	UNICODE_STRING ObjectName;
	OBJECT_ATTRIBUTES oa = { sizeof(oa), hKey, &ObjectName, OBJ_CASE_INSENSITIVE };
	NTSTATUS status;

	ULONG Index = 0, rcb;
	do 
	{
		if (0 <= (status = ZwEnumerateKey(oa.RootDirectory, Index++, KeyBasicInformation, buf, cb, &rcb)))
		{
			ObjectName.Buffer = reinterpret_cast<KEY_BASIC_INFORMATION*>(buf)->Name;
			ObjectName.MaximumLength = ObjectName.Length = (USHORT)reinterpret_cast<KEY_BASIC_INFORMATION*>(buf)->NameLength;

			if (0 <= ZwOpenKeyEx(&hKey, DesiredAccess, &oa, options))
			{
				if (OnKey(hKey, &ObjectName, buf, cb))
				{
					Index--;
				}

				NtClose(hKey);
			}
		}
	} while (0 <= status);

	return STATUS_NO_MORE_ENTRIES == status ? STATUS_SUCCESS : status;
}

NTSTATUS RKE::Enum(HANDLE hKey, ACCESS_MASK DesiredAccess, ULONG options)
{
	union {
		ULONG64 align;
		UCHAR buf[sizeof(KEY_BASIC_INFORMATION) + 0x100*sizeof(WCHAR)];
	};

	return Enum(hKey, buf, sizeof(buf), DesiredAccess, options);
}

_NT_END