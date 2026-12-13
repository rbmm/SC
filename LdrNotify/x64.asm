.code

; _ERW_ = 1


; void __cdecl LdrNotificationFunction(enum LDR_DLL_NOTIFICATION_REASON,const struct LDR_DLL_NOTIFICATION_DATA *,void *)
extern ?LdrNotificationFunction@@YAXW4LDR_DLL_NOTIFICATION_REASON@@PEBULDR_DLL_NOTIFICATION_DATA@@PEAX@Z : PROC

; void epASM()
?epASM@@YAXXZ proc

    jmp ?LdrNotificationFunction@@YAXW4LDR_DLL_NOTIFICATION_REASON@@PEBULDR_DLL_NOTIFICATION_DATA@@PEAX@Z

?epASM@@YAXXZ endp

; void __cdecl protect(void)
?protect@@YAXXZ proc
    jmp protect
?protect@@YAXXZ endp

include <..\scentry\nobase.x64.inc>

include <imp.x64.asm>

_TEXT$cpp$ud SEGMENT

?_S_hLog@@3PEAXEA:
    DQ 0

?g_init@@3EA: 
    DB 0

public ?_S_hLog@@3PEAXEA
public ?g_init@@3EA

_TEXT$cpp$ud ENDS

end