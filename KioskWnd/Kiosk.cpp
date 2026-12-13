#include "StdAfx.h"

_NT_BEGIN

#include "log.h"
#include "wic.h"
#include "MiniWnd.h"
#include "kiosk.h"

struct CScreen : LIST_ENTRY
{
	ULONG64 _M_nTime;
	HDC _hMemDC;
	HGDIOBJ _ho;
	HCURSOR _hcur;
	UINT _cx, _cy;
	LONG _M_nWndCount;
	eKioskInteractionMode _M_mode;

	void OnDisplayChanged();
	void DumpWindows();


	CScreen(eKioskInteractionMode mode)
	{
		RtlZeroMemory(this, sizeof(*this));

		_M_mode = mode;

		InitializeListHead(this);

		LIC cc { 0, MAXDWORD, MAXDWORD };

		if (0 <= cc.CreateBMPFromPNG(MAKEINTRESOURCEW(1)))
		{
			if (_hMemDC = CreateCompatibleDC(0))
			{
				_cx = cc._cx, _cy = cc._cy;
				_ho = SelectObject(_hMemDC, cc._hbmp);
			}
			DeleteObject(cc._hbmp);
		}

		_hcur = LoadCursorW(0, IDC_NO);
	}

	~CScreen()
	{
		if (_hcur)
		{
			DestroyCursor(_hcur);
		}

		if (_hMemDC)
		{
			SelectObject(_hMemDC, _ho);
			DeleteDC(_hMemDC);
		}
	}

	void OnPaint(HWND hwnd)
	{
		PAINTSTRUCT ps;
		if (BeginPaint(hwnd, &ps))
		{
			FillRect(ps.hdc, &ps.rcPaint, (HBRUSH)(1 + COLOR_BACKGROUND));

			if (_hMemDC && GetClientRect(hwnd, &ps.rcPaint))
			{
				UINT cx = _cx, cy = _cy;

				static const BLENDFUNCTION bf = { AC_SRC_OVER, 0, 255, AC_SRC_ALPHA };
				GdiAlphaBlend(ps.hdc, (ps.rcPaint.right - cx) >> 1, 
					(ps.rcPaint.bottom - cy) >> 1, cx, cy, _hMemDC, 0, 0, cx, cy, bf);

			}
			EndPaint(hwnd, &ps);
		}
	}
};

class KioskWnd : public YWnd, public LIST_ENTRY, public RECT
{
	HWND _M_hwnd;
	CScreen* _M_pmd;

public:
	BOOLEAN _M_bInProcess = FALSE;
private:
	BOOLEAN _M_bTimerSet = FALSE;

	enum { nIDEvent };

	void DestroyAll()
	{
		PLIST_ENTRY head = _M_pmd, entry = head->Flink;

		while (head != entry)
		{
			KioskWnd* pWnd = static_cast<KioskWnd*>(entry);

			entry = entry->Flink;

			if (HWND hwnd = pWnd->GetHwnd())
			{
				DestroyWindow(hwnd);
			}
		}
	}

	BOOL OnUserAction(HWND /*hwnd*/)
	{
		switch (_M_pmd->_M_mode)
		{
		case KIM_DisabledLockWorkstationOnInteraction:
			LockWorkStation();
		case KIM_Enabled:
		case KIM_Test:
			DestroyAll();
		case KIM_Disabled:
			return TRUE;
		}

		return FALSE;
	}

	virtual LRESULT WindowProc(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam)
	{
		switch (uMsg)
		{
		case WM_NCDESTROY:
			_M_hwnd = 0;
			RemoveEntryList(this);
			if (!--_M_pmd->_M_nWndCount) PostQuitMessage(0);
			break;

		case WM_NCCREATE:
			_M_hwnd = hwnd;
			InsertHeadList(_M_pmd, this);
			_M_pmd->_M_nWndCount++;
			break;

		case WM_ERASEBKGND:
			return TRUE;

		case WM_CHAR:
			switch (wParam)
			{
			case VK_ESCAPE:
				OnUserAction(hwnd);
				break;
			}
			break;

		case WM_LBUTTONDOWN:
		case WM_CLOSE:
			if (OnUserAction(hwnd))
			{
				return 0;
			}
			break;

		case WM_PAINT:
			_M_pmd->OnPaint(hwnd);
			break;

		case WM_SETCURSOR:
			SetCursor(_M_pmd->_hcur);
			return TRUE;

		case WM_DPICHANGED:
		case WM_DISPLAYCHANGE:
			DbgPrint("WM_DISPLAYCHANGE: %p(%x)\r\n", hwnd, uMsg);
			_M_pmd->_M_nTime = GetTickCount64() + 1000;
			if (!_M_bTimerSet && SetTimer(hwnd, nIDEvent, 1000, 0))
			{
				_M_bTimerSet = TRUE;
			}
			break;

		case WM_TIMER:
			switch (wParam)
			{
			case nIDEvent:
				if (_M_pmd->_M_nTime < GetTickCount64())
				{
					KillTimer(hwnd, nIDEvent);
					_M_bTimerSet = FALSE;
					if (_M_pmd->_M_nTime)
					{
						_M_pmd->_M_nTime = 0;
						_M_pmd->OnDisplayChanged();
					}
				}
				break;
			}
			break;
		}

		return __super::WindowProc(hwnd, uMsg, wParam, lParam);
	}

	~KioskWnd()
	{
		DbgPrint("\t-- %hs<%p>\r\n", __FUNCTION__, this);
	}

public:

	KioskWnd(CScreen* pmd) : _M_pmd(pmd)
	{
		DbgPrint("\t++ %hs<%p>\r\n", __FUNCTION__, this);
	}

	HWND GetHwnd()
	{
		return _M_hwnd;
	}
};

BOOL CALLBACK MonitorEnumProc(
							  HMONITOR /*hMonitor*/,  // handle to display monitor
							  HDC /*hdcMonitor*/,     // handle to monitor DC
							  PRECT lprcMonitor, // monitor intersection rectangle
							  LPARAM dwData       // data
							  )
{
	int cx = lprcMonitor->right - lprcMonitor->left, cy = lprcMonitor->bottom - lprcMonitor->top;

	DbgPrint("\t>> monitor( %4dx%3d [%4ux%3u] )\r\n", lprcMonitor->left, lprcMonitor->top, cx, cy);

	if (!cx || !cy)
	{
		return TRUE;
	}

	PLIST_ENTRY head = reinterpret_cast<CScreen*>(dwData), entry = head;

	KioskWnd* _pWnd = 0;

	while (head != (entry = entry->Flink))
	{
		KioskWnd* pWnd = static_cast<KioskWnd*>(entry);

		RECT rc, rcin;
		if (HWND hwnd = pWnd->GetHwnd())
		{
			GetWindowRect(pWnd->GetHwnd(), &rc);
		}

		if (pWnd->_M_bInProcess)
		{
			if (EqualRect(&rc, lprcMonitor))
			{
				pWnd->_M_bInProcess = FALSE;
				break;
			}

			if (IntersectRect(&rcin, &rc, lprcMonitor))
			{
				_pWnd = pWnd;
			}
		}
	}

	if (head == entry)
	{
		if (_pWnd)
		{
			if (HWND hwnd = _pWnd->GetHwnd())
			{
				MoveWindow(hwnd, lprcMonitor->left, lprcMonitor->top, cx, cy, TRUE);
				InvalidateRect(hwnd, 0, TRUE);
			}

			_pWnd->_M_bInProcess = FALSE;
		}
		else
		{
			if (_pWnd = new KioskWnd(reinterpret_cast<CScreen*>(dwData)))
			{
				ULONG M;
				RtlGetNtVersionNumbers(&M, 0, 0);

				_pWnd->Create(WS_EX_TOPMOST, 0, WS_POPUP|WS_VISIBLE, 
					lprcMonitor->left, lprcMonitor->top, cx, cy, 0, 0, M < 10 ? ZBID_SYSTEM_TOOLS : ZBID_ABOVELOCK_UX);

				_pWnd->Release();
			}
		}
	}

	return TRUE;
}

void CScreen::OnDisplayChanged()
{
	DbgPrint("CScreen::OnDisplayChanged()\r\n");

	PLIST_ENTRY head = this, entry = head;

	while (head != (entry = entry->Flink))
	{
		static_cast<KioskWnd*>(entry)->_M_bInProcess = TRUE;
	}

	{
		EnumDisplayMonitors(0, 0, MonitorEnumProc, (LPARAM)this);
	}

	entry = head->Flink;

	while (head != entry)
	{
		KioskWnd* pWnd = static_cast<KioskWnd*>(entry);
		entry = entry->Flink;

		if (pWnd->_M_bInProcess)
		{
			if (HWND hwnd = pWnd->GetHwnd())
			{
				DestroyWindow(hwnd);
			}
		}
	}

	DumpWindows();

}

void CScreen::DumpWindows()
{
	DbgPrint("\fWindows : ");

	PLIST_ENTRY head = this, entry = head;

	while (head != (entry = entry->Blink))
	{
		KioskWnd* pWnd = static_cast<KioskWnd*>(entry);

		if (pWnd->_M_bInProcess)
		{
			__debugbreak();
		}

		RECT rc={};
		if (HWND hwnd = pWnd->GetHwnd())
		{
			GetWindowRect(hwnd, &rc);
		}

		DbgPrint("\f (%4d, %3d) [%4ux%3u]", rc.left, rc.top, rc.right - rc.left, rc.bottom - rc.top);
	}

	DbgPrint("\f\r\n");
}

void RunUiLoop(HANDLE hEvent, PLIST_ENTRY head)
{
__loop:
	switch (ULONG r = MsgWaitForMultipleObjectsEx(1, &hEvent, INFINITE, QS_ALLINPUT, MWMO_INPUTAVAILABLE| MWMO_ALERTABLE))
	{
	case WAIT_OBJECT_0:
		DbgPrint("Shutdown Event\r\n");

		{
			PLIST_ENTRY entry = head->Flink;
			while (head != entry)
			{
				KioskWnd* pWnd = static_cast<KioskWnd*>(entry);
				entry = entry->Flink;
				DestroyWindow(pWnd->GetHwnd());
			}
		}
		goto __loop;

	case WAIT_OBJECT_0 + 1:

		MSG msg;
		while (PeekMessageW(&msg, 0, 0, 0, PM_REMOVE))
		{
			switch (msg.message)
			{
			case WM_QUIT:
				return ;
			default:
				TranslateMessage(&msg);
				DispatchMessageW(&msg);
			}
		}
	case WAIT_IO_COMPLETION:
		goto __loop;

	default:
		DbgPrint("Wait = %x\r\n", r);
		return ;
	}
}

void SetDPIAware()
{
	union {
		PVOID pv;
		BOOL (WINAPI * IsValidDpiAwarenessContext)( _In_ DPI_AWARENESS_CONTEXT value);
		DPI_AWARENESS_CONTEXT (WINAPI * SetProcessDpiAwarenessContext)( _In_ DPI_AWARENESS_CONTEXT dpiContext);
	};

	if (HMODULE hmod = GetModuleHandleW(L"user32"))
	{
		if (pv = GetProcAddress(hmod, "IsValidDpiAwarenessContext"))
		{
			DPI_AWARENESS_CONTEXT dpiContext = DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2;

			if (IsValidDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) ||
				IsValidDpiAwarenessContext(dpiContext = DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE))
			{
				if (pv = GetProcAddress(hmod, "SetProcessDpiAwarenessContext"))
				{
					SetProcessDpiAwarenessContext(dpiContext);
					return;
				}
			}
		}
	}

	SetProcessDPIAware();
}

void StartKiosk(HANDLE hEvent, PCWSTR name, eKioskInteractionMode mode)
{
	SetDPIAware();

	if (!YWnd::Register(name))
	{
		CScreen mdc(mode);

		EnumDisplayMonitors(0, 0, MonitorEnumProc, (LPARAM)&mdc);

		if (mdc._M_nWndCount)
		{
			RunUiLoop(hEvent, &mdc);
		}

		YWnd::Unregister();
	}
}

_NT_END