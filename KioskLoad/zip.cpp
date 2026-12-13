#include "stdafx.h"
#include <compressapi.h>

_NT_BEGIN

ULONG Decompress2(_In_ DECOMPRESSOR_HANDLE DecompressorHandle,
	_In_reads_bytes_opt_(CompressedDataSize1) LPCVOID CompressedData1,
	_In_ SIZE_T CompressedDataSize1,
	_Out_writes_bytes_opt_(UncompressedBufferSize1) PVOID UncompressedBuffer1,
	_In_ SIZE_T UncompressedBufferSize1,
	_Out_opt_ PSIZE_T UncompressedDataSize1,
	_In_reads_bytes_opt_(CompressedDataSize2) LPCVOID CompressedData2,
	_In_ SIZE_T CompressedDataSize2,
	_Out_writes_bytes_opt_(UncompressedBufferSize2) PVOID UncompressedBuffer2,
	_In_ SIZE_T UncompressedBufferSize2,
	_Out_opt_ PSIZE_T UncompressedDataSize2)
{
	ULONG dwError1 = BOOL_TO_ERROR(Decompress(
		DecompressorHandle, CompressedData1, CompressedDataSize1,
		UncompressedBuffer1, UncompressedBufferSize1, UncompressedDataSize1));

	ULONG dwError2 = BOOL_TO_ERROR(Decompress(
		DecompressorHandle, CompressedData2, CompressedDataSize2,
		UncompressedBuffer2, UncompressedBufferSize2, UncompressedDataSize2));

	if (dwError1 == dwError2)
	{
		return dwError1;
	}

	return ERROR_INTERNAL_ERROR;
}

HRESULT Unzip2(_In_ LPCVOID CompressedData1,
	_In_ ULONG CompressedDataSize1,
	_In_ LPCVOID CompressedData2,
	_In_ ULONG CompressedDataSize2,
	_Out_ PVOID* pUncompressedBuffer1,
	_Out_ ULONG* pUncompressedDataSize1,
	_Out_ PVOID* pUncompressedBuffer2,
	_Out_ ULONG* pUncompressedDataSize2)
{
	ULONG dwError;
	COMPRESSOR_HANDLE DecompressorHandle;

	if (NOERROR == (dwError = BOOL_TO_ERROR(CreateDecompressor(COMPRESS_ALGORITHM_MSZIP, 0, &DecompressorHandle))))
	{
		SIZE_T UncompressedBufferSize1 = 0, UncompressedBufferSize2 = 0;
		PVOID UncompressedBuffer1 = 0, UncompressedBuffer2 = 0;
		PVOID buf = 0;

		while (ERROR_INSUFFICIENT_BUFFER == (dwError = Decompress2(DecompressorHandle,
			CompressedData1, CompressedDataSize1, UncompressedBuffer1, UncompressedBufferSize1, &UncompressedBufferSize1,
			CompressedData2, CompressedDataSize2, UncompressedBuffer2, UncompressedBufferSize2, &UncompressedBufferSize2)) && !buf)
		{
			if (!(buf = LocalAlloc(LMEM_FIXED, UncompressedBufferSize2 + UncompressedBufferSize1)))
			{
				dwError = ERROR_OUTOFMEMORY;
				break;
			}

			UncompressedBuffer1 = (PBYTE)buf;
			UncompressedBuffer2 = (PBYTE)buf + UncompressedBufferSize1;
		}

		if (NOERROR == dwError)
		{
			if (buf)
			{
				*pUncompressedDataSize1 = (ULONG)UncompressedBufferSize1;
				*pUncompressedBuffer1 = UncompressedBuffer1;
				*pUncompressedDataSize2 = (ULONG)UncompressedBufferSize2;
				*pUncompressedBuffer2 = UncompressedBuffer2;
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