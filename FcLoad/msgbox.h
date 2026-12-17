#pragma once

int CustomMessageBox(HWND hWnd, PCWSTR lpText, PCWSTR lpszCaption, UINT uType, _In_opt_ SUBCLASSPROC pfnSubclass = 0, _In_ DWORD_PTR dwRefData = 0);
int ShowErrorBox(HWND hwnd, HRESULT dwError, PCWSTR lpCaption, UINT uType = 0, _In_opt_ SUBCLASSPROC pfnSubclass = 0, _In_ DWORD_PTR dwRefData = 0);