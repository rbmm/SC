
_TEXT$cpp$ud SEGMENT

; ++ globals

__imp_ZwAllocateVirtualMemoryEx:
	DQ 0

?AllocationGranularity@Z_DETOUR_REGION@@2KA:
    DQ 0

?MinimumUserModeAddress@Z_DETOUR_REGION@@2_KA:
    DQ 0

?MaximumUserModeAddress@Z_DETOUR_REGION@@2_KA:
    DQ 0

?spRegion@Z_DETOUR_REGION@@0PEAV1@EA:
	DQ 0

; -- globals

_TEXT$cpp$ud ENDS

public ?AllocationGranularity@Z_DETOUR_REGION@@2KA
public ?MinimumUserModeAddress@Z_DETOUR_REGION@@2_KA
public ?MaximumUserModeAddress@Z_DETOUR_REGION@@2_KA
public ?spRegion@Z_DETOUR_REGION@@0PEAV1@EA
public __imp_ZwAllocateVirtualMemoryEx

end