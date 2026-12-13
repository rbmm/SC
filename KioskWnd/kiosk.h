#pragma once

//
#define _SIMULATION_TEST_

enum eKioskInteractionMode
{
	KIM_Enabled,  // User interaction allowed, any key or mouse press result to black screen hide
	KIM_Disabled, // No user interaction allowed
	KIM_DisabledLockWorkstationOnInteraction, // User interaction not allowed, but any key or mouse press will lock the workstation so the user will need to enter password to continue
#ifdef _SIMULATION_TEST_
	KIM_Test,
#endif//_SIMULATION_TEST_
	KIM_MAX
};
