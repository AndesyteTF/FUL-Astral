#pragma once
#include "../../../Utils/Utils.h"

// Non-destructive PE mutation engine ported from BlackBox's scrambler.
// Operates on a private copy of the payload; the on-disk DLL is never touched.
namespace Scrambler
{
    // Returns true and replaces `image` with a scrambled copy when the input is
    // a valid PE and all transforms succeed. On failure `image` is untouched.
    bool Scramble(Binary& image);
}
