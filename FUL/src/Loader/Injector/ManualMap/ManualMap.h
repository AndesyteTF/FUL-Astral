#pragma once
#include "../../../Utils/Utils.h"
#include "../../../LaunchInfo.h"

namespace MM
{
	// hijackThread ("Ultra" on the loader's product screen): instead of creating
	// a remote thread with a floating start address, a target thread is hijacked
	// to run the loader and then NtContinue'd straight back to its suspended
	// state. Fails over to the classic CreateRemoteThread path when hijacking
	// isn't possible. false ("Standard") always uses the remote-thread path.
	// `cloak` controls header erase/faking, thread hiding and optional PE scrambling.
	// `staticTls` is opt-in: resolves ntdll!LdrpHandleTlsData from the matching
	// PDB (only when enabled) so manually mapped DLLs with static TLS work.
	bool Inject(HANDLE hTarget, const Binary& binary, HANDLE mainThread = nullptr,
	            bool hijackThread = true, const CloakOptions& cloak = {}, bool staticTls = false);
}
