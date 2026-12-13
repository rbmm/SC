#include "stdafx.h"
#include <compressapi.h>

_NT_BEGIN
#include "zip.h"

HRESULT Unzip(_In_ LPCVOID CompressedData,
			  _In_ ULONG CompressedDataSize,
			  _Out_ PVOID* pUncompressedBuffer,
			  _Out_ ULONG* pUncompressedDataSize,
			  _Out_opt_ void** pbuf /*= 0*/,
			  _In_opt_ ULONG cbBefore /*= 0*/,
			  _In_opt_ ULONG cbAfter /*= 0*/)
{
	ULONG dwError;
	COMPRESSOR_HANDLE DecompressorHandle;

	if (NOERROR == (dwError = BOOL_TO_ERROR(CreateDecompressor(COMPRESS_ALGORITHM_MSZIP, 0, &DecompressorHandle))))
	{
		SIZE_T UncompressedBufferSize = 0;
		PVOID UncompressedBuffer = 0;
		PVOID buf = 0;

		while (ERROR_INSUFFICIENT_BUFFER == (dwError = BOOL_TO_ERROR(Decompress(
			DecompressorHandle, CompressedData, CompressedDataSize, 
			UncompressedBuffer, UncompressedBufferSize, &UncompressedBufferSize))) && !buf)
		{
			if (!(buf = LocalAlloc(LMEM_FIXED, cbBefore + UncompressedBufferSize + cbAfter)))
			{
				dwError = ERROR_OUTOFMEMORY;
				break;
			}

			UncompressedBuffer = (PBYTE)buf + cbBefore;
		}

		if (NOERROR == dwError)
		{
			if (buf)
			{
				if (pbuf) *pbuf = buf;
				*pUncompressedDataSize = (ULONG)UncompressedBufferSize;
				*pUncompressedBuffer = UncompressedBuffer;
				buf = 0;
			}
			else
			{
				dwError = ERROR_INTERNAL_ERROR;
			}
		}

		if (buf)
		{
			LocalFree(buf);
		}

		CloseDecompressor(DecompressorHandle);
	}

	return HRESULT_FROM_WIN32(dwError);
}

_NT_END