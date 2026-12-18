#pragma once
#include "../../Utils/Utils.h"

namespace Zip
{
	Binary UnpackFile(const Binary& file);
	// Extract a specific DLL by name (case-insensitive). Falls back to any .dll if not found.
	Binary UnpackFile(const Binary& file, const std::string& dllName);
}
