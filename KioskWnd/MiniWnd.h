#pragma once

enum ZBID
{
	ZBID_DEFAULT = 0,
	ZBID_DESKTOP = 1,
	ZBID_UIACCESS = 2,
	ZBID_IMMERSIVE_IHM = 3,
	ZBID_IMMERSIVE_NOTIFICATION = 4,
	ZBID_IMMERSIVE_APPCHROME = 5,
	ZBID_IMMERSIVE_MOGO = 6,
	ZBID_IMMERSIVE_EDGY = 7,
	ZBID_IMMERSIVE_INACTIVEMOBODY = 8,
	ZBID_IMMERSIVE_INACTIVEDOCK = 9,
	ZBID_IMMERSIVE_ACTIVEMOBODY = 10,
	ZBID_IMMERSIVE_ACTIVEDOCK = 11,
	ZBID_IMMERSIVE_BACKGROUND = 12,
	ZBID_IMMERSIVE_SEARCH = 13,
	ZBID_GENUINE_WINDOWS = 14,
	ZBID_IMMERSIVE_RESTRICTED = 15,
	ZBID_SYSTEM_TOOLS = 16,

	//Windows 10+
	ZBID_LOCK = 17,
	ZBID_ABOVELOCK_UX = 18
};

EXTERN_C
WINUSERAPI
HWND
WINAPI
CreateWindowInBand(
				   _In_ DWORD dwExStyle,
				   _In_opt_ LPCWSTR lpClassName,
				   _In_opt_ LPCWSTR lpWindowName,
				   _In_ DWORD dwStyle,
				   _In_ int X,
				   _In_ int Y,
				   _In_ int nWidth,
				   _In_ int nHeight,
				   _In_opt_ HWND hWndParent,
				   _In_opt_ HMENU hMenu,
				   _In_opt_ HINSTANCE hInstance,
				   _In_opt_ LPVOID lpParam,
				   _In_opt_ ZBID dwBand);


class __declspec(novtable) YWnd
{
	LONG _dwRefCount = 1;
	LONG _dwCallCount = 0;

	inline static ATOM s_atom;

	virtual void AfterLastMessage()
	{
	}

	LRESULT WrapperWindowProc(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam);

	static LRESULT WINAPI _WindowProc(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam);

	static LRESULT WINAPI StartWindowProc(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam);

protected:

	virtual ~YWnd() = default;

	virtual LRESULT WindowProc(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam);

	virtual LRESULT DefWinProc(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam)
	{
		return DefWindowProc(hwnd, uMsg, wParam, lParam);
	}

public:

	void AddRef()
	{
		InterlockedIncrementNoFence(&_dwRefCount);
	}

	void Release()
	{
		if (!InterlockedDecrement(&_dwRefCount))
		{
			delete this;
		}
	}

	HWND Create(
		DWORD dwExStyle,
		PCWSTR lpWindowName,
		DWORD dwStyle,
		int x,
		int y,
		int nWidth,
		int nHeight,
		HWND hWndParent,
		HMENU hMenu,
		_In_opt_ ZBID dwBand = ZBID_DEFAULT
	);

	static ULONG Register(PCWSTR lpszClassName);

	static void Unregister();
};


