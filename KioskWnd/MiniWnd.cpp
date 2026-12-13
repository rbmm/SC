#include "stdafx.h"

_NT_BEGIN
#include "MiniWnd.h"

LRESULT YWnd::WindowProc(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam)
{
	switch (uMsg)
	{
	case WM_NCDESTROY:
		_bittestandreset(&_dwCallCount, 31);
		break;
	}

	return DefWinProc(hwnd, uMsg, wParam, lParam);
}

LRESULT YWnd::WrapperWindowProc(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam)
{
	_dwCallCount++;
	lParam = WindowProc(hwnd, uMsg, wParam, lParam);
	if (!--_dwCallCount)
	{
		AfterLastMessage();
		Release();
	}
	return lParam;
}

LRESULT WINAPI YWnd::_WindowProc(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam)
{
	return reinterpret_cast<YWnd*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA))->WrapperWindowProc(hwnd, uMsg, wParam, lParam);
}

LRESULT WINAPI YWnd::StartWindowProc(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam)
{
	if (uMsg == WM_NCCREATE)
	{
		YWnd* This = reinterpret_cast<YWnd*>(reinterpret_cast<CREATESTRUCT*>(lParam)->lpCreateParams);
		SetWindowLongPtrW(hwnd, GWLP_USERDATA, (LONG_PTR)This);
		SetWindowLongPtrW(hwnd, GWLP_WNDPROC, (LONG_PTR)_WindowProc);
		This->AddRef();
		This->_dwCallCount = 1 << 31;
		return This->WrapperWindowProc(hwnd, uMsg, wParam, lParam);
	}

	return DefWindowProcW(hwnd, uMsg, wParam, lParam);
}

EXTERN_C { PVOID __imp_CreateWindowInBand = 0; }

#pragma comment(linker, "/INCLUDE:__imp_CreateWindowInBand")

HWND YWnd::Create(
	DWORD dwExStyle,
	PCWSTR lpWindowName,
	DWORD dwStyle,
	int x,
	int y,
	int nWidth,
	int nHeight,
	HWND hWndParent,
	HMENU hMenu,
	_In_opt_ ZBID dwBand
)
{
	if (dwBand)
	{
		if (__imp_CreateWindowInBand || 
			(__imp_CreateWindowInBand = GetProcAddress(GetModuleHandleW(L"user32"), "CreateWindowInBand")))
		{
			if (HWND hwnd = CreateWindowInBand(dwExStyle, MAKEINTRESOURCEW(s_atom), lpWindowName, dwStyle, 
				x, y, nWidth, nHeight, hWndParent, hMenu, (HINSTANCE)&__ImageBase, this, dwBand))
			{
				return hwnd;
			}

			if (GetLastError() != ERROR_ACCESS_DENIED)
			{
				return 0;
			}
		}

		dwExStyle |= WS_EX_TOPMOST;
	}

	return CreateWindowExW(dwExStyle, MAKEINTRESOURCEW(s_atom), lpWindowName, dwStyle, x, y,
		nWidth, nHeight, hWndParent, hMenu, (HINSTANCE)&__ImageBase, this);
}

ULONG YWnd::Register(PCWSTR lpszClassName)
{
	WNDCLASSW cls = {
		0, StartWindowProc, 0, 0, (HINSTANCE)&__ImageBase, 0, 0, 0, 0, lpszClassName
	};

	return (s_atom = RegisterClassW(&cls)) ? NOERROR : GetLastError();
}

void YWnd::Unregister()
{
	if (!UnregisterClassW(MAKEINTRESOURCEW(s_atom), (HINSTANCE)&__ImageBase)) __debugbreak();
}

_NT_END