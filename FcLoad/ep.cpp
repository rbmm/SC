#include "stdafx.h"

_NT_BEGIN
#include "log.h"
#include "MiniWnd.h"
#include "resource.h"
#include "msgbox.h"
#include "wlog.h"
#include "rtlfc.h"
#include "fcl.h"
#include "util.h"

HRESULT StartWithHook(
	_In_ PVOID pvLdrpDllNotificationList,
	_In_ ULONG_PTR pc,
	_In_ ULONG dwRid,
	_In_ PCWSTR lpApplicationName,
	_In_ PCWSTR lpCommandLine,
	_In_ PCWSTR lpCurrentDirectory);

PVOID GetLdrpDllNotificationList();
ULONG_PTR ft2();

NTSTATUS QueryAllFeatureConfigurations(WLog& log, _In_ FCL* out);

NTSTATUS DumpAllNames(WLog& log, _In_ FCL* out);

NTSTATUS FullReset(WLog& log, _In_ FCL* out);

NTSTATUS SetFeatureConfigurationsInRegistry(ULONG FeatureId,
	RTL_FEATURE_CONFIGURATION_PRIORITY Priority,
	RTL_FEATURE_ENABLED_STATE State,
	RTL_FEATURE_ENABLED_STATE_OPTIONS StateOptions,
	BOOLEAN bReset = FALSE);

NTSTATUS
NTAPI
MyAllocateVirtualMemoryEx(
	_In_ HANDLE ProcessHandle,
	_Inout_ PVOID* BaseAddress,
	_Inout_ PSIZE_T RegionSize,
	_In_ ULONG AllocationType,
	_In_ ULONG PageProtection,
	_Inout_updates_opt_(ExtendedParameterCount) PMEM_EXTENDED_PARAMETER ExtendedParameters,
	_In_ ULONG ExtendedParameterCount
)
{
	if (1 != ExtendedParameterCount || MemExtendedParameterAddressRequirements != ExtendedParameters->Type)
	{
		return STATUS_INVALID_PARAMETER_MIX;
	}

	const ULONG AllocationGranularity = 0x10000;

	PMEM_ADDRESS_REQUIREMENTS mar = reinterpret_cast<PMEM_ADDRESS_REQUIREMENTS>(ExtendedParameters->Pointer);
	ULONG_PTR addr, add = AllocationGranularity - 1, mask = ~add;

	NTSTATUS status;
	MEMORY_BASIC_INFORMATION mbi;
	ULONG_PTR LowestStartingAddress = (ULONG_PTR)mar->LowestStartingAddress;
	ULONG_PTR HighestEndingAddress = (ULONG_PTR)mar->HighestEndingAddress;

	do
	{
		if (0 > (status = NtQueryVirtualMemory(ProcessHandle,
			(void*)LowestStartingAddress, MemoryBasicInformation, &mbi, sizeof(mbi), 0))) return status;

		LowestStartingAddress = (UINT_PTR)mbi.BaseAddress + mbi.RegionSize;

		if (mbi.State == MEM_FREE)
		{
			addr = ((UINT_PTR)mbi.BaseAddress + add) & mask;

			if (addr < LowestStartingAddress && AllocationGranularity <= (LowestStartingAddress - addr))
			{
				switch (status = NtAllocateVirtualMemory(ProcessHandle, (void**)&addr, 0,
					RegionSize, AllocationType, PageProtection))
				{
				case STATUS_CONFLICTING_ADDRESSES:
					LowestStartingAddress = (UINT_PTR)mbi.BaseAddress;
					break;
				case STATUS_SUCCESS:
					*BaseAddress = (PVOID)addr;
					return STATUS_SUCCESS;
				default:
					return status;
				}
			}
		}

	} while (LowestStartingAddress < HighestEndingAddress);

	return STATUS_NOT_FOUND;
}

EXTERN_C PVOID __imp_ZwAllocateVirtualMemoryEx = MyAllocateVirtualMemoryEx;

PVOID GetNtBase();

void InitMemEx()
{
	PVOID pv;
	ANSI_STRING FunctionName;
	RtlInitString(&FunctionName, "ZwAllocateVirtualMemoryEx");

	if (0 <= LdrGetProcedureAddress((HMODULE)GetNtBase(), &FunctionName, 0, &pv))
	{
		DbgPrint("ZwAllocateVirtualMemoryEx at %p\r\n", pv);
		__imp_ZwAllocateVirtualMemoryEx = pv;
	}
}

BOOLEAN InitCombo(HWND hwnd, ULONG id, const PCWSTR strings[], ULONG n, ULONG m)
{
	if (hwnd = GetDlgItem(hwnd, id))
	{
		do
		{
			if (0 > SendMessageW(hwnd, CB_ADDSTRING, 0, (LPARAM)*strings++))
			{
				return FALSE;
			}
		} while (--n);

		return 0 <= SendMessageW(hwnd, CB_SETCURSEL, m, 0);
	}

	return FALSE;
}

ULONG DeobfuscateFeatureId(ULONG featureId);

ULONG GetFeatureId(HWND hwnd, FCL* p)
{
	char txt[0x100], * pc = 0;
	ULONG FeatureId = 0;

	if (ULONG len = GetDlgItemTextA(hwnd, IDC_EDIT1, txt, _countof(txt)))
	{
		BOOLEAN b = FALSE;
		if ('#' == *txt)
		{
			b = TRUE;
		}
		if (FeatureId = strtoul(txt + b, &pc, 10))
		{
			p = 0;
			if (*pc)
			{
				FeatureId = 0;
			}
			else if (b)
			{
				FeatureId = DeobfuscateFeatureId(FeatureId);
			}
		}
		else if (p)
		{
			FeatureId = FCL::byid(p, txt, len);
		}
	}

	if (!FeatureId)
	{
		ShowErrorBox(hwnd, p ? STATUS_NOT_FOUND : STATUS_INVALID_PARAMETER, L"Invalid Feature Name");
	}

	return FeatureId;
}

class __declspec(novtable) FeatureDlg : public YDlg
{
	HICON m_hi;
	FCL* m_out, * m_rev;

	virtual void OnOk(HWND hwnd, ULONG FeatureId, PCWSTR caption) = 0;

	void OnOk(HWND hwnd)
	{
		if (ULONG FeatureId = GetFeatureId(hwnd, m_rev))
		{
			PWSTR caption = 0;
			if (PCSTR psz = FCL::byid(m_out, FeatureId))
			{
				ULONG cb = 0, len = (ULONG)strlen(psz) + 1;
				while (0 <= RtlUTF8ToUnicodeN(caption, cb, &cb, psz, len))
				{
					if (caption)
					{
						break;
					}

					caption = (PWSTR)alloca(cb);
				}
			}
			else
			{
				int len = 0;
				while (0 < (len = _snwprintf(caption, len, L"%u", FeatureId)))
				{
					if (caption)
					{
						break;
					}

					caption = (PWSTR)alloca(++len * sizeof(WCHAR));
				}
			}

			OnOk(hwnd, FeatureId, caption);
		}
	}

	virtual INT_PTR DlgProc(HWND hwnd, UINT umsg, WPARAM wParam, LPARAM lParam)
	{
		switch (umsg)
		{
		case WM_COMMAND:
			switch (wParam)
			{
			case IDCANCEL:
				EndDialog(hwnd, 0);
				break;
			case IDOK:
				OnOk(hwnd);
				break;
			}
			break;
		case WM_DESTROY:
			if (m_hi)
			{
				DestroyIcon(m_hi);
			}
			break;
		}

		return YDlg::DlgProc(hwnd, umsg, wParam, lParam);
	}
protected:
	virtual BOOL OnInitDialog(HWND hwnd)
	{
		HICON hi;
		if (0 <= LoadIconWithScaleDown(0, IDI_SHIELD,
			GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), &hi))
		{
			SendMessageW(hwnd, WM_SETICON, ICON_SMALL, (LPARAM)hi);
			m_hi = hi;
		}

		return TRUE;
	}
public:
	FeatureDlg(FCL* out, FCL* rev) : m_out(out), m_rev(rev)
	{
	}
};

class QueryFeatureDlg : public FeatureDlg
{
	using FeatureDlg::FeatureDlg;

	virtual void OnOk(HWND hwnd, ULONG FeatureId, PCWSTR caption)
	{
		RTL_FEATURE_CONFIGURATION rfc;
		RTL_FEATURE_CHANGE_STAMP ChangeStamp;

		if (NTSTATUS status = RtlQueryFeatureConfiguration(FeatureId,
			IsDlgButtonChecked(hwnd, IDC_CHECK3) == BST_CHECKED ?
			RTL_FEATURE_CONFIGURATION_TYPE::Boot : RTL_FEATURE_CONFIGURATION_TYPE::Runtime, &ChangeStamp, &rfc))
		{
			ShowErrorBox(hwnd, status, caption, MB_OK);
		}
		else
		{
			char b[16];
			WCHAR buf[0x80];
			swprintf_s(buf, _countof(buf), L"%hs: %hs %hs %hs", GetEnabledState(rfc.EnabledState),
				GetPriority(rfc.Priority, b, _countof(b)), GetPayloadKind(rfc.VariantPayloadKind),
				rfc.IsWexpConfiguration ? "wexpc" : "");
			CustomMessageBox(hwnd, buf, caption, MB_OK | MB_ICONINFORMATION);
		}
	}
};

BOOLEAN RtlpIsImmutableFeatureConfigurationPriority(RTL_FEATURE_CONFIGURATION_PRIORITY Priority)
{
	switch (Priority)
	{
	case RTL_FEATURE_CONFIGURATION_PRIORITY::ImageDefault:
	case RTL_FEATURE_CONFIGURATION_PRIORITY::EKB:
	case RTL_FEATURE_CONFIGURATION_PRIORITY::ImageDefaultEditionOverride:
	case RTL_FEATURE_CONFIGURATION_PRIORITY::Security:
	case RTL_FEATURE_CONFIGURATION_PRIORITY::ImageOverride:
		return TRUE;
	}
	return FALSE;
}

class SetFeatureDlg : public FeatureDlg
{
	using FeatureDlg::FeatureDlg;

	virtual BOOL OnInitDialog(HWND hwnd)
	{
		static const PCWSTR ss[] = {
			L"ImageDefault",
			L"EKB",
			L"Persistent",
			L"ImageDefaultEditionOverride",
			L"Service",
			L"5",
			L"Dynamic",
			L"7",
			L"User",
			L"Security",
			L"UserPolicy",
			L"11",
			L"Test",
			L"13",
			L"14",
			L"ImageOverride",
		};

		static const PCWSTR zs[] = {
			L"DEF",
			L"OFF",
			L"ON",
		};

		return InitCombo(hwnd, IDC_COMBO1, ss, _countof(ss), 8) &&
			InitCombo(hwnd, IDC_COMBO2, zs, _countof(zs), 2) &&
			FeatureDlg::OnInitDialog(hwnd);
	}

	virtual void OnOk(HWND hwnd, ULONG FeatureId, PCWSTR caption)
	{
		RTL_FEATURE_CONFIGURATION_UPDATE fcu{ FeatureId };

		static const RTL_FEATURE_ENABLED_STATE state[] = {
			RTL_FEATURE_ENABLED_STATE::Default,
			RTL_FEATURE_ENABLED_STATE::Disabled,
			RTL_FEATURE_ENABLED_STATE::Enabled,
		};

		ULONG i = (ULONG)SendDlgItemMessageW(hwnd, IDC_COMBO1, CB_GETCURSEL, 0, 0);
		if ((ULONG)RTL_FEATURE_CONFIGURATION_PRIORITY::ImageOverride < i)
		{
			return;
		}

		fcu.Priority = (RTL_FEATURE_CONFIGURATION_PRIORITY)i;

		i = (ULONG)SendDlgItemMessageW(hwnd, IDC_COMBO2, CB_GETCURSEL, 0, 0);
		if ((ULONG)RTL_FEATURE_ENABLED_STATE::Enabled < i)
		{
			return;
		}

		fcu.EnabledState = (RTL_FEATURE_ENABLED_STATE)i;

		fcu.EnabledStateOptions = IsDlgButtonChecked(hwnd, IDC_CHECK1) == BST_CHECKED ?
			RTL_FEATURE_ENABLED_STATE_OPTIONS::WexpConfig : RTL_FEATURE_ENABLED_STATE_OPTIONS::None;

		BOOLEAN IsBoot = IsDlgButtonChecked(hwnd, IDC_CHECK3) == BST_CHECKED;

		if (!IsBoot && RtlpIsImmutableFeatureConfigurationPriority(fcu.Priority))
		{
			ShowErrorBox(hwnd, RPC_NT_CANNOT_SUPPORT, L"ImmutableFeature");
			return ;
		}

		BOOLEAN bReset = IsDlgButtonChecked(hwnd, IDC_CHECK2) == BST_CHECKED;
		
		fcu.Operation = bReset ? FeatureConfigurationOperationResetState : FeatureConfigurationOperationFeatureState;

		ShowErrorBox(hwnd, IsBoot
			? SetFeatureConfigurationsInRegistry(FeatureId, fcu.Priority, fcu.EnabledState, fcu.EnabledStateOptions, bReset)
			: RtlSetFeatureConfigurations(0, RTL_FEATURE_CONFIGURATION_TYPE::Runtime, &fcu, 1), 
			caption, MB_OK);
	}
};

HRESULT OnBrowse(_In_ HWND hwndDlg,
	_In_ UINT cFileTypes,
	_In_ const COMDLG_FILTERSPEC* rgFilterSpec,
	_Out_ PWSTR* ppszFilePath)
{
	IFileDialog* pFileOpen;

	HRESULT hr = CoCreateInstance(__uuidof(FileOpenDialog), NULL, CLSCTX_ALL, IID_PPV_ARGS(&pFileOpen));

	if (SUCCEEDED(hr))
	{
		pFileOpen->SetOptions(FOS_NOVALIDATE | FOS_NOTESTFILECREATE |
			FOS_NODEREFERENCELINKS | FOS_DONTADDTORECENT | FOS_FORCESHOWHIDDEN);

		if (0 <= (hr = pFileOpen->SetFileTypes(cFileTypes, rgFilterSpec)) &&
			0 <= (hr = pFileOpen->SetFileTypeIndex(1)) &&
			0 <= (hr = pFileOpen->Show(hwndDlg)))
		{
			IShellItem* pItem;
			hr = pFileOpen->GetResult(&pItem);

			if (SUCCEEDED(hr))
			{
				hr = pItem->GetDisplayName(SIGDN_FILESYSPATH, ppszFilePath);
				pItem->Release();
			}
		}
		pFileOpen->Release();
	}

	return hr;
}

void OnBrowse(HWND hwndDlg,
	UINT nIDDlgItem,
	UINT cFileTypes,
	const COMDLG_FILTERSPEC* rgFilterSpec)
{
	PWSTR pszFilePath;
	HRESULT hr = OnBrowse(hwndDlg, cFileTypes, rgFilterSpec, &pszFilePath);

	if (SUCCEEDED(hr))
	{
		SetDlgItemTextW(hwndDlg, nIDDlgItem, pszFilePath);
		CoTaskMemFree(pszFilePath);
	}
}

#define IDC_APP IDC_EDIT1
#define IDC_CMD IDC_EDIT2
#define IDC_DIR IDC_EDIT3

void ShowAllFeatureConfigurations(HWND hwndParent, HICON hIcon, NTSTATUS (*pfn)(WLog& log, _In_ FCL* ), PCWSTR pcsz, _In_ FCL* out)
{
	WLog log;
	if (!log.Init(0x100000))
	{
		if (HWND hwnd = CreateWindowExW(0, WC_EDIT, pcsz,
			WS_OVERLAPPEDWINDOW | WS_HSCROLL | WS_VSCROLL | ES_MULTILINE,
			CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, hwndParent, 0, 0, 0))
		{
			HFONT hFont = 0;
			NONCLIENTMETRICS ncm = { sizeof(NONCLIENTMETRICS) };
			if (SystemParametersInfo(SPI_GETNONCLIENTMETRICS, sizeof(ncm), &ncm, 0))
			{
				wcscpy(ncm.lfMessageFont.lfFaceName, L"Courier New");
				ncm.lfMessageFont.lfHeight = -ncm.iMenuHeight;
				ncm.lfMessageFont.lfWeight = FW_NORMAL;
				ncm.lfMessageFont.lfQuality = CLEARTYPE_QUALITY;
				ncm.lfMessageFont.lfPitchAndFamily = FIXED_PITCH | FF_MODERN;
				ncm.lfMessageFont.lfHeight = -ncm.iMenuHeight;

				hFont = CreateFontIndirect(&ncm.lfMessageFont);
			}

			if (hFont) SendMessage(hwnd, WM_SETFONT, (WPARAM)hFont, 0);

			ULONG n = 8;
			SendMessage(hwnd, EM_SETTABSTOPS, 1, (LPARAM)&n);
			SendMessage(hwnd, EM_SETLIMITTEXT, MAXLONG - 1, 0);

			if (hIcon)
			{
				SendMessageW(hwnd, WM_SETICON, ICON_SMALL, (LPARAM)hIcon);
			}

			if (NTSTATUS status = pfn(log, out))
			{
				DestroyWindow(hwnd);
				ShowErrorBox(hwndParent, status, 0);
				return;
			}
				
			log.Paste(hwnd);
			log >> hwnd;
			ShowWindow(hwnd, SW_SHOWNORMAL);
		}
	}
}

enum { WM_INIT = WM_USER + 0x100 };

ULONG WINAPI InitFc(HWND hwnd)
{
	FCL* out, *rev;

	if ((out = LoadFromFile()) || (out = FtInit()))
	{
		if (rev = out->Duplicate())
		{
			if (PostMessageW(hwnd, WM_INIT, (WPARAM)out, (LPARAM)rev))
			{
				return 0;
			}

			delete rev;
		}

		delete out;
	}

	return 0;
}

class FcDlg : public YDlg
{
	PVOID m_pvLdrpDllNotificationList = 0;
	ULONG_PTR m_pc = 0;
	HICON m_hIcon;
	FCL* m_out = 0, * m_rev = 0;

	virtual BOOL OnInitDialog(HWND hwnd)
	{
		if (HANDLE h = CreateThread(0, 0, (PTHREAD_START_ROUTINE)InitFc, hwnd, 0, 0))
		{
			NtClose(h);
		}

		// *app*dir*cmd
		if (PWSTR lpApplicationName = wcschr(GetCommandLineW(), '*'))
		{
			if (PWSTR lpCurrentDirectory = wcschr(++lpApplicationName, '*'))
			{
				*lpCurrentDirectory = 0;
				SetDlgItemTextW(hwnd, IDC_APP, lpApplicationName);
				EnableWindow(GetDlgItem(hwnd, IDOK), *lpApplicationName);

				if (PWSTR lpCommandLine = wcschr(++lpCurrentDirectory, '*'))
				{
					*lpCommandLine = 0;
					SetDlgItemTextW(hwnd, IDC_DIR, lpCurrentDirectory);
					SetDlgItemTextW(hwnd, IDC_CMD, lpCommandLine + 1);
				}
			}
		}

		static UINT it[] = { ICON_SMALL, ICON_BIG };
		static UINT ix[] = { SM_CXSMICON, SM_CXICON };
		static UINT iy[] = { SM_CYSMICON, SM_CYICON };
		int i = _countof(it);
		do
		{
			--i;
			HICON hi;
			if (0 <= LoadIconWithScaleDown((HINSTANCE)&__ImageBase, MAKEINTRESOURCEW(1),
				GetSystemMetrics(ix[i]), GetSystemMetrics(iy[i]), &hi))
			{
				SendMessageW(hwnd, WM_SETICON, it[i], (LPARAM)hi);
			}
		} while (i);

		LoadIconWithScaleDown(0, IDI_INFORMATION,
			GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), &m_hIcon);

		static const PCWSTR str[] = { L"LOW", L"MEDIUM", L"HIGH" };
		return InitCombo(hwnd, IDC_COMBO1, str, _countof(str), 1);
	}

	void OnError(HWND hwnd, PCWSTR lpCaption)
	{
		EnableWindow(GetDlgItem(hwnd, IDOK), FALSE);
		EnableWindow(GetDlgItem(hwnd, IDC_APP), FALSE);
		SetDlgItemTextW(hwnd, IDC_APP, 0);
		ShowErrorBox(hwnd, STATUS_UNSUCCESSFUL, lpCaption, MB_OK);
	}

	void OnExec(HWND hwnd)
	{
		ULONG dwRid;
		switch (SendDlgItemMessageW(hwnd, IDC_COMBO1, CB_GETCURSEL, 0, 0))
		{
		case 0:
			dwRid = SECURITY_MANDATORY_LOW_RID;
			break;
		case 1:
			dwRid = SECURITY_MANDATORY_MEDIUM_RID;
			break;
		case 2:
			dwRid = SECURITY_MANDATORY_HIGH_RID;
			break;
		default: return;
		}
		if (!m_pvLdrpDllNotificationList)
		{
			if (PVOID pvLdrpDllNotificationList = GetLdrpDllNotificationList())
			{
				DbgPrint("LdrpDllNotificationList at %p\r\n", pvLdrpDllNotificationList);

				m_pvLdrpDllNotificationList = pvLdrpDllNotificationList;
			}
			else
			{
				OnError(hwnd, L"LdrpDllNotificationList");
				return ;
			}
		}

		if (!m_pc)
		{
			if (ULONG_PTR pc = ft2())
			{
				m_pc = pc;
				DbgPrint("call at %p\r\n", pc);
			}
			else
			{
				OnError(hwnd, L"find call");
				return;
			}
		}

		static UINT id[] = { IDC_APP, IDC_CMD, IDC_DIR };

		int i = _countof(id);
		ULONG len = 0, max_len = 0;
		ULONG cchMax[_countof(id)];
		PWSTR str[_countof(id)];
		do 
		{
			--i;
			cchMax[i] = len = 1 + (ULONG)SendDlgItemMessageW(hwnd, id[i], WM_GETTEXTLENGTH, 0, 0);
			max_len += len;
		} while (i);

		if (PWSTR buf = new WCHAR[max_len])
		{
			PWSTR psz = buf;
			i = _countof(id);
			do 
			{
				--i;
				len = GetDlgItemTextW(hwnd, id[i], psz, cchMax[i]);
				str[i] = psz;
				psz += len + 1;
			} while (i);

			HRESULT hr = StartWithHook(m_pvLdrpDllNotificationList, m_pc, dwRid, str[0], str[1], str[2]);

			delete[] buf;

			ShowErrorBox(hwnd, hr, L"exec", MB_OK);
		}
	}

	void SetFc(HWND hwnd)
	{
		SetFeatureDlg dlg(m_out, m_rev);
		dlg.DoModal((HINSTANCE)&__ImageBase, MAKEINTRESOURCEW(IDD_DIALOG3), hwnd);
	}

	void QueryFc(HWND hwnd)
	{
		QueryFeatureDlg dlg(m_out, m_rev);
		dlg.DoModal((HINSTANCE)&__ImageBase, MAKEINTRESOURCEW(IDD_DIALOG2), hwnd);
	}

	virtual INT_PTR DlgProc(HWND hwnd, UINT umsg, WPARAM wParam, [[maybe_unused]] LPARAM lParam)
	{
		static const COMDLG_FILTERSPEC rgSpec[] =
		{
			{ L"Executable", L"*.exe" },
			{ L"All", L"*.*" },
		};
		switch (umsg)
		{
		case WM_COMMAND:
			switch (wParam)
			{
			case IDCANCEL:
				EndDialog(hwnd, 0);
				break;
			case IDC_BUTTON1:
				OnBrowse(hwnd, IDC_EDIT1, _countof(rgSpec), rgSpec);
				break;
			case IDC_BUTTON8:
				OnExec(hwnd);
				break;
			case MAKEWPARAM(IDC_APP, EN_CHANGE):
				EnableWindow(GetDlgItem(hwnd, IDOK), (BOOL)SendMessageW((HWND)lParam, WM_GETTEXTLENGTH, 0, 0));
				break;
			case IDC_BUTTON2:
				if (m_out) ShowAllFeatureConfigurations(hwnd, m_hIcon, QueryAllFeatureConfigurations, L"AllFeatureConfigurations", m_out);
				break;
			case IDC_BUTTON3:
				if (m_out) ShowAllFeatureConfigurations(hwnd, m_hIcon, DumpAllNames, L"FeatureInventory", m_out);
				break;

			case IDC_BUTTON4:
				QueryFc(hwnd);
				break;

			case IDC_BUTTON5:
				SetFc(hwnd);
				break;

			case IDC_BUTTON6:
				if (m_out) ShowAllFeatureConfigurations(hwnd, m_hIcon, FullReset, L"Reset All",
					(FCL*)((ULONG_PTR)m_out|1));
				break;

			case IDC_BUTTON7:
				if (m_out) ShowAllFeatureConfigurations(hwnd, m_hIcon, FullReset, L"Modified", m_out);
				break;
			}

			break;
		
		case WM_INIT:
			m_out = (FCL*)wParam, m_rev = (FCL*)lParam;
			umsg = 8;
			do 
			{
				EnableWindow(GetDlgItem(hwnd, IDC_BUTTON1 + --umsg), TRUE);
			} while (umsg);
			break;

		case WM_NCDESTROY:
			if (m_rev)
			{
				delete m_rev;
			}
			if (m_out)
			{
				delete m_out;
			}
			break;
		}

		return 0;
	}
public:
	~FcDlg()
	{
		if (m_hIcon)
		{
			DestroyIcon(m_hIcon);
		}
	}
};

BEGIN_PRIVILEGES(tp_br, 2)
	LAA(SE_BACKUP_PRIVILEGE),
	LAA(SE_RESTORE_PRIVILEGE),
END_PRIVILEGES

#define NtCurrentProcessToken() ((HANDLE)(LONG_PTR)-4) // NtOpenProcessToken(NtCurrentProcess())

NTSTATUS WINAPI AdjustPrivileges(_In_ const TOKEN_PRIVILEGES* ptp)
{
	NTSTATUS status;
	HANDLE hToken;

	if (0 <= (status = NtOpenProcessToken(NtCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_IMPERSONATE, &hToken)))
	{
		status = NtAdjustPrivilegesToken(hToken, FALSE, const_cast<PTOKEN_PRIVILEGES>(ptp), 0, 0, 0);

		NtClose(hToken);
	}

	return status;
}

void WINAPI ep(void*)
{
	if (NTSTATUS status = AdjustPrivileges(const_cast<PTOKEN_PRIVILEGES>(&tp_br)))
	{
		ShowErrorBox(0, status, L"Adjust BACKUP/RESTORE", MB_OK);
	}

	InitLog(L"FcLoad.log");
	InitMemEx();
	if (0 <= CoInitializeEx(0, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE))
	{
		LogError(L"Low", CreateLow());
		{
			FcDlg dlg;
			dlg.DoModal((HINSTANCE)&__ImageBase, MAKEINTRESOURCEW(IDD_DIALOG1), 0);
		}
		CoUninitialize();
	}
	DestroyLog();
	ExitProcess(0);
}

_NT_END