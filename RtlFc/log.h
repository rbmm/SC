#pragma once

LONG InitLog(_In_ PUNICODE_STRING name, _In_ ULONG n);
void logwrite(const void* buf, ULONG cb);
void LogOutputNT(_In_ PCWSTR format, ...);

#define DbgPrint(format, ...) LogOutputNT(_CRT_WIDE(format), __VA_ARGS__ )