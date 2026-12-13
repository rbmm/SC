.code

; _ERW_ = 1

; unsigned __int64 __cdecl ep(unsigned __int64)
extern ?ep@@YA_K_K@Z : PROC

; void epASM()
?epASM@@YAXXZ proc

    call protect

    push rcx
	push rdx
	push r8
	push r9

	mov rcx,[rsp+4*8]
	
	sub rsp,28h
	call ?ep@@YA_K_K@Z
	add rsp,28h
	pop r9
	pop r8
	pop rdx
	pop rcx

	jmp rax

?epASM@@YAXXZ endp

include <..\scentry\nobase.x64.inc>

include <imp.x64.asm>

_TEXT$cpp$ud SEGMENT

; ++ globals

g_LdrNE:
	DQ 0
	DQ 0
	DQ 0
	DQ 0

__imp_ZwAllocateVirtualMemoryEx:
	DQ 0
__imp_RtlQueryFeatureConfiguration:
	DQ 0

?AllocationGranularity@Z_DETOUR_REGION@@2KA:
    DQ 0
?MinimumUserModeAddress@Z_DETOUR_REGION@@2_KA:
    DQ 0
?MaximumUserModeAddress@Z_DETOUR_REGION@@2_KA:
    DQ 0
?spRegion@Z_DETOUR_REGION@@0PEAV1@EA:
	DQ 0

_S_hLog:
    DQ 0
g_p:
    DQ 0
g_pcr:
	DQ 0
g_buf:
	DQ 0
g_n:
	DD 0
guz:
	DB 0
g_init:
	DB 0

; -- globals

_TEXT$cpp$ud ENDS

public _S_hLog
public g_LdrNE
public g_p
public guz
public __imp_ZwAllocateVirtualMemoryEx
public __imp_RtlQueryFeatureConfiguration

public ?AllocationGranularity@Z_DETOUR_REGION@@2KA
public ?MinimumUserModeAddress@Z_DETOUR_REGION@@2_KA
public ?MaximumUserModeAddress@Z_DETOUR_REGION@@2_KA
public ?spRegion@Z_DETOUR_REGION@@0PEAV1@EA

public g_init
public g_pcr
public g_buf
public g_n

end