.686

.MODEL FLAT

.code

; _ERW_ = 1

; long __stdcall ep(void *,void *,unsigned long,void *)
extern ?ep@@YGJPAX0K0@Z : PROC


; void __stdcall epASM()
?epASM@@YGXXZ proc

IFNDEF _ERW_
    call protect
ENDIF

    jmp ?ep@@YGJPAX0K0@Z
?epASM@@YGXXZ endp

include <../scentry/nobase.x86.inc>

include <imp.x86.asm>

end