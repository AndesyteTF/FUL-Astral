#pragma once
#include "../../../Utils/Utils.h"

namespace MM
{
	// hijackThread ("Ultra" on the loader's product screen): instead of creating
	// a remote thread with a floating start address, a target thread is hijacked
	// to run the loader and then NtContinue'd straight back to its suspended
	// state. Fails over to the classic CreateRemoteThread path when hijacking
	// isn't possible. false ("Standard") always uses the remote-thread path.
	bool Inject(HANDLE hTarget, const Binary& binary, HANDLE mainThread = nullptr,
	            bool hijackThread = true);
}
