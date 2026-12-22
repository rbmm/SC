#include "stdafx.h"

_NT_BEGIN

#include "util.h"
#include "log.h"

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
			if (PVOID pb = LocalAlloc(LMEM_FIXED, _cb + fsi.EndOfFile.LowPart + cb_))
			{
				if (0 > (status = NtReadFile(hFile, 0, 0, 0, &iosb, (PBYTE)pb + _cb, fsi.EndOfFile.LowPart, 0, 0)))
				{
					LocalFree(pb);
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

NTSTATUS ReadFromFile(_In_ PCWSTR lpFileName, _Out_ PBYTE* ppb, _Out_ ULONG* pcb, _In_ ULONG _cb /*= 0*/, _In_ ULONG cb_ /*= 0*/)
{
	UNICODE_STRING ObjectName;

	NTSTATUS status = RtlDosPathNameToNtPathName_U_WithStatus(lpFileName, &ObjectName, 0, 0);

	if (0 <= status)
	{
		status = ReadFromFile(&ObjectName, ppb, pcb, _cb, cb_);

		RtlFreeUnicodeString(&ObjectName);

	}

	return status;
}

NTSTATUS SaveToFile(_In_ POBJECT_ATTRIBUTES poa, _In_ const void* lpBuffer, _In_ ULONG nNumberOfBytesToWrite)
{
	LARGE_INTEGER AllocationSize = { nNumberOfBytesToWrite };

	HANDLE hFile;
	IO_STATUS_BLOCK iosb;
	NTSTATUS status = NtCreateFile(&hFile, FILE_APPEND_DATA | SYNCHRONIZE, poa, &iosb, &AllocationSize,
		0, 0, FILE_OVERWRITE_IF, FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE, 0, 0);

	if (!poa->RootDirectory) RtlFreeUnicodeString(poa->ObjectName);

	if (0 <= status)
	{
		status = NtWriteFile(hFile, 0, 0, 0, &iosb, const_cast<void*>(lpBuffer), nNumberOfBytesToWrite, 0, 0);
		NtClose(hFile);
	}

	return status ? HRESULT_FROM_NT(status) : S_OK;
}

NTSTATUS SaveToFile(_In_ HANDLE hRoot, _In_ PCWSTR lpFileName, _In_ const void* lpBuffer, _In_ ULONG nNumberOfBytesToWrite)
{
	UNICODE_STRING ObjectName;
	RtlInitUnicodeString(&ObjectName, lpFileName);
	OBJECT_ATTRIBUTES oa = { sizeof(oa), hRoot, &ObjectName, OBJ_CASE_INSENSITIVE };
	return SaveToFile(&oa, lpBuffer, nNumberOfBytesToWrite);
}

NTSTATUS SaveToFile(_In_ PCWSTR lpFileName, _In_ const void* lpBuffer, _In_ ULONG nNumberOfBytesToWrite)
{
	UNICODE_STRING ObjectName;

	NTSTATUS status = RtlDosPathNameToNtPathName_U_WithStatus(lpFileName, &ObjectName, 0, 0);

	if (0 > status)
	{
		return status;
	}
	OBJECT_ATTRIBUTES oa = { sizeof(oa), 0, &ObjectName, OBJ_CASE_INSENSITIVE };
	return SaveToFile(&oa, lpBuffer, nNumberOfBytesToWrite);
}

EXTERN_C
NTSYSAPI
NTSTATUS
NTAPI
RtlAddMandatoryAce(
	_Inout_ PACL Acl,
	_In_ ULONG AceRevision,
	_In_ ULONG AceFlags,
	_In_ PSID Sid,
	_In_ UCHAR AceType,
	_In_ ACCESS_MASK AccessMask
);
EXTERN_C
NTSYSAPI
NTSTATUS
NTAPI
RtlSetSaclSecurityDescriptor(
	_Inout_ PSECURITY_DESCRIPTOR SecurityDescriptor,
	_In_ BOOLEAN SaclPresent,
	_In_opt_ PACL Sacl,
	_In_ BOOLEAN SaclDefaulted
);

extern const volatile UCHAR guz = 0;

NTSTATUS CreateLow()
{
	if (PCWSTR tmp = GetTmpPath())
	{
		NTSTATUS status;
		UNICODE_STRING ObjectName;
		if (0 <= (status = RtlDosPathNameToNtPathName_U_WithStatus(tmp, &ObjectName, 0, 0)))
		{
			IO_STATUS_BLOCK iosb;
			SECURITY_DESCRIPTOR sd;
			RtlCreateSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
			OBJECT_ATTRIBUTES oa = { sizeof(oa), 0, &ObjectName, OBJ_CASE_INSENSITIVE, &sd };

			status = NtOpenFile(&oa.RootDirectory, READ_CONTROL | FILE_ADD_SUBDIRECTORY, &oa, &iosb,
				FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_DIRECTORY_FILE);

			RtlFreeUnicodeString(&ObjectName);

			if (0 <= status)
			{
				RtlInitUnicodeString(&ObjectName, L"Low");

				PVOID buf = 0, stack = alloca(guz);

				ULONG cb = 0, rcb = 0x100;
				do
				{
					if (cb < rcb)
					{
						cb = RtlPointerToOffset(buf = alloca(rcb - cb), stack);
					}

					status = NtQuerySecurityObject(oa.RootDirectory,
						DACL_SECURITY_INFORMATION | OWNER_SECURITY_INFORMATION, buf, cb, &rcb);
				} while (STATUS_BUFFER_TOO_SMALL == status);

				if (0 <= status)
				{
					enum { as = sizeof(ACL) + sizeof(SYSTEM_MANDATORY_LABEL_ACE) + sizeof(SID) };
					PACL acl = (PACL)alloca(as);
					BOOLEAN bp, bd;
					SID LowSid = { SID_REVISION, 1, SECURITY_MANDATORY_LABEL_AUTHORITY, {SECURITY_MANDATORY_LOW_RID} };

					if (0 <= (status = RtlCreateAcl(acl, as, ACL_REVISION)) &&
						0 <= (status = RtlAddMandatoryAce(acl, ACL_REVISION, OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
							&LowSid, SYSTEM_MANDATORY_LABEL_ACE_TYPE, SYSTEM_MANDATORY_LABEL_NO_WRITE_UP)) &&
						0 <= (status = RtlGetDaclSecurityDescriptor(buf, &bp, &sd.Dacl, &bd)) &&
						0 <= (status = RtlSetDaclSecurityDescriptor(&sd, bp, sd.Dacl, bd)) &&
						0 <= (status = RtlGetOwnerSecurityDescriptor(buf, &sd.Owner, &bd)) &&
						0 <= (status = RtlSetOwnerSecurityDescriptor(&sd, sd.Owner, bd)) &&
						0 <= (status = RtlSetSaclSecurityDescriptor(&sd, TRUE, acl, FALSE)))
					{

						HANDLE hFile;
						if (0 <= (status = NtCreateFile(&hFile, SYNCHRONIZE, &oa, &iosb, 0, FILE_ATTRIBUTE_DIRECTORY,
							FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_OPEN_IF, FILE_DIRECTORY_FILE, 0, 0)))
						{
							NtClose(hFile);
						}
					}
				}

				NtClose(oa.RootDirectory);
			}
		}
		return status;
	}

	return STATUS_VARIABLE_NOT_FOUND;
}

_NT_END