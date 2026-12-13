#pragma once

HRESULT Unzip(_In_ LPCVOID CompressedData,
			  _In_ ULONG CompressedDataSize,
			  _Out_ PVOID* pUncompressedBuffer,
			  _Out_ ULONG* pUncompressedDataSize,
			  _Out_opt_ void** pbuf = 0,
			  _In_opt_ ULONG cbBefore = 0,
			  _In_opt_ ULONG cbAfter = 0);
