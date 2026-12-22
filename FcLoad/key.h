#pragma once

NTSTATUS OpenFeatureSubKey(_Out_ PHANDLE KeyHandle, _In_ PCWSTR pcszKey, _In_ ULONG cbKey, PVOID buf, ULONG cb, ACCESS_MASK DesiredAccess = KEY_READ, ULONG options = 0);

struct __declspec(novtable) RKE 
{
	virtual BOOLEAN OnKey(HANDLE hKey, PUNICODE_STRING KeyName, PVOID buf, ULONG cb) = 0;

	NTSTATUS Enum(HANDLE hKey, ACCESS_MASK DesiredAccess = KEY_READ, ULONG options = 0);
	NTSTATUS Enum(HANDLE hKey, PVOID buf, ULONG cb, ACCESS_MASK DesiredAccess = KEY_READ, ULONG options = 0);
};

NTSTATUS GetRegDword(_In_ HANDLE hKey, _In_ PCUNICODE_STRING ValueName, _Out_ ULONG* value);

NTSTATUS GetRegDword(_In_ HANDLE hKey, _In_ PCWSTR pcszValue, _Out_ ULONG* value);

inline NTSTATUS SetRegDword(_In_ HANDLE hKey, _In_ PCUNICODE_STRING ValueName, _In_ ULONG value)
{
	return ZwSetValueKey(hKey, ValueName, 0, REG_DWORD, &value, sizeof(ULONG));
}

inline NTSTATUS SetRegDword(_In_ HANDLE hKey, _In_ PCWSTR pcszValue, _In_ ULONG value)
{
	UNICODE_STRING ValueName;
	RtlInitUnicodeString(&ValueName, pcszValue);
	return ZwSetValueKey(hKey, &ValueName, 0, REG_DWORD, &value, sizeof(ULONG));
}