.code

; _ERW_ = 1

; long __cdecl ep(void *,void *,unsigned long,void *)
extern ?ep@@YAJPEAX0K0@Z : PROC

; void epASM()
?epASM@@YAXXZ proc

IFNDEF _ERW_
    call protect
ENDIF

    jmp ?ep@@YAJPEAX0K0@Z

?epASM@@YAXXZ endp

include <..\scentry\nobase.x64.inc>

include <imp.x64.asm>

end