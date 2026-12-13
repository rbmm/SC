#pragma once

HRESULT GetLastHresult(ULONG dwError = GetLastError());

inline HRESULT GetLastHresult(BOOL fOk)
{
	return fOk ? S_OK : GetLastHresult();
}

template <typename T> T HR(HRESULT& hr, T t)
{
	hr = t ? NOERROR : GetLastHresult(GetLastError());
	return t;
}

HMODULE GetNTDLL();

PCWSTR GetVarString(_In_ PCUNICODE_STRING pus);

extern UNICODE_STRING TMP;

NTSTATUS FormatTempFilePath(_Out_ PUNICODE_STRING ObjectName, _In_ PCWSTR name);

NTSTATUS FormatTempFilePath(_Out_ PUNICODE_STRING ObjectName, _In_ PCUNICODE_STRING name);

BOOLEAN IsFileExist(_In_ PCWSTR FileName);

NTSTATUS InitLog(PCWSTR name, BOOL bUseFolder = FALSE);

void DestroyLog();

void LogOutputNT(_In_ PCWSTR format, ...);

HRESULT I_LogError(WCHAR c, const void* prefix, HRESULT dwError);

inline HRESULT LogError(PCSTR prefix, HRESULT dwError = GetLastHresult())
{
	return I_LogError('h', prefix, dwError);
}

inline HRESULT LogError(PCWSTR prefix, HRESULT dwError = GetLastHresult())
{
	return I_LogError('w', prefix, dwError);
}

#define DbgPrint(fmt, ...) LogOutputNT(_CRT_WIDE(fmt), __VA_ARGS__ )

// in case single log
void ShowLogInNotepad(PCWSTR name);

#pragma message("!!! LOG >>>>>>")