.code

?findDWORD@NT@@YAPEAK_KPEBKK@Z proc
	jrcxz @retz
	xchg rdi,rdx
	mov rax,r8
	repne scasd
	lea rax, [rdi-4]
	cmovne rax, rcx
	mov rdi,rdx
	ret
?findDWORD@NT@@YAPEAK_KPEBKK@Z endp

@retz proc
	xor eax,eax
	ret
@retz endp

extern __imp_LdrInitializeThunk:QWORD

sbt proc
	pushf
	or QWORD PTR[rsp],100h
	popf
	jmp __imp_LdrInitializeThunk
sbt endp

__GSHandlerCheck proc
	mov al,1
	ret
__GSHandlerCheck endp

.const

public ?HK_begin@NT@@3QBEB, ?HK_end@NT@@3QBEB

?HK_begin@NT@@3QBEB LABEL BYTE
INCLUDE <..\RtlFc\RtlFc.x64.asm>
?HK_end@NT@@3QBEB LABEL BYTE

end