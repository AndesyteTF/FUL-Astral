#pragma once
#include <cstdint>

// Resolves private ntdll symbols from the PDB matching the locally loaded
// ntdll image's RSDS record. Only called when an opt-in feature needs it, so
// no symbol download or PDB parsing occurs for the default configuration.
namespace NativeSymbols
{
	// Returns the address of ntdll!LdrpHandleTlsData in this process (valid in
	// the target too, since ntdll is mapped at the same base per boot), or 0 on
	// failure. The result is cached after the first attempt.
	uintptr_t ResolveLdrpHandleTlsData();
}
