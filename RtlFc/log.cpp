#include "stdafx.h"

//#define _PRINT_CPP_NAMES_
#include "../ScEntry/address.h"

#include "log.h"

PCWSTR GetVarString(PCWSTR Environment, PCUNICODE_STRING pus)
{
	while (*Environment)
	{
		UNICODE_STRING str;
		RtlInitUnicodeString(&str, Environment);
		if (RtlPrefixUnicodeString(pus, &str, TRUE))
		{
			return (PCWSTR)RtlOffsetToPointer(Environment, pus->Length);
		}

		Environment += wcslen(Environment) + 1;
	}

	return 0;
}

PCWSTR GetTmpPath()
{
	UNICODE_STRING TMP;
	RtlInitUnicodeString(&TMP, _YW(L"TMP="));
	return GetVarString((PCWSTR)NtCurrentTeb()->ProcessEnvironmentBlock->ProcessParameters->Environment, &TMP);
}

NTSTATUS FormatTempFilePath(_Out_ PUNICODE_STRING ObjectName, _In_ PUNICODE_STRING name, _In_ ULONG n)
{
	if (PCWSTR path = GetTmpPath())
	{
		PWSTR psz = 0;
		int len = 0;

		PCWSTR fmt = _Y(L"%ws/%wZ.%x.log");

		ULONG cb;
		PTOKEN_MANDATORY_LABEL ptml = (PTOKEN_MANDATORY_LABEL)alloca(sizeof(TOKEN_MANDATORY_LABEL) + sizeof(SID));
		if (0 <= NtQueryInformationToken(NtCurrentProcessToken(), TokenIntegrityLevel,
			ptml, sizeof(TOKEN_MANDATORY_LABEL) + sizeof(SID), &cb))
		{
			PSID Sid = ptml->Label.Sid;
			if (1 == *RtlSubAuthorityCountSid(Sid))
			{
				if (*RtlSubAuthoritySid(Sid, 0) < SECURITY_MANDATORY_MEDIUM_RID)
				{
					fmt = _YW(L"%ws/Low/%wZ.%x.log");
				}
			}
		}

		while (0 < (len = _snwprintf(psz, len, fmt, path, name, n)))
		{
			if (psz)
			{
				return RtlDosPathNameToNtPathName_U_WithStatus(psz, ObjectName, 0, 0);
			}

			psz = (PWSTR)alloca(++len * sizeof(WCHAR));
		}

		return STATUS_INTERNAL_ERROR;
	}

	return STATUS_VARIABLE_NOT_FOUND;
}

EXTERN_C extern HANDLE _S_hLog;

NTSTATUS InitLog(_In_ PUNICODE_STRING name, _In_ ULONG n)
{
	UNICODE_STRING ObjectName;
	OBJECT_ATTRIBUTES oa = { sizeof(oa), 0, &ObjectName, OBJ_CASE_INSENSITIVE };

	NTSTATUS status = FormatTempFilePath(&ObjectName, name, n);

	if (0 <= status)
	{
		IO_STATUS_BLOCK iosb;

		status = NtCreateFile(&_S_hLog, SYNCHRONIZE | FILE_APPEND_DATA, &oa, &iosb, 0, 0,
				FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_OVERWRITE_IF, FILE_SYNCHRONOUS_IO_NONALERT, 0, 0);

		RtlFreeUnicodeString(&ObjectName);
	}

	return status;
}

void logwrite(const void* buf, ULONG cb)
{
	if (_S_hLog)
	{
		IO_STATUS_BLOCK iosb;
		NtWriteFile(_S_hLog, 0, 0, 0, &iosb, const_cast<void*>(buf), cb, 0, 0);
	}
}

void LogOutputNT(_In_ PCWSTR format, ...)
{
	LARGE_INTEGER time;
	NtQuerySystemTime(&time);
	TIME_FIELDS tf;
	RtlTimeToTimeFields(&time, &tf);

	va_list ap;
	va_start(ap, format);

	union {
		PWSTR buf = 0;
		PSTR psz;
	};
	int len = 0, l = 0;
	PWSTR pwz = 0;

	while (0 < (len = _vsnwprintf(pwz, len, format, ap)))
	{
		if (buf)
		{
			ULONG cb = (l + len) * sizeof(WCHAR);
			if (0 <= RtlUnicodeToUTF8N(psz, cb, &cb, buf, cb))
			{
				if (NtCurrentTeb()->ProcessEnvironmentBlock->BeingDebugged)
				{
					EXCEPTION_RECORD ExceptionRecord = { DBG_PRINTEXCEPTION_C, 0, 0, _Y(LogOutputNT), 2, {cb, (ULONG_PTR)psz}};
					RtlRaiseException(&ExceptionRecord);
				}

				logwrite(psz, cb);
			}

			break;
		}

		if ('\f' == *format)
		{
			format++;
			pwz = buf = (PWSTR)alloca(len * sizeof(WCHAR));
			continue;
		}

		enum { tl = _countof("[yyyy-mm-dd hh:mm:ss] ") };

		buf = (PWSTR)alloca((2 + len++ + tl) * sizeof(WCHAR));

		if (0 >= (l = swprintf_s(buf, tl, L"[%04u-%02u-%02u %02u:%02u:%02u] ",
			tf.Year, tf.Month, tf.Day, tf.Hour, tf.Minute, tf.Second)))
		{
			break;
		}

		pwz = buf + l;
	}
}