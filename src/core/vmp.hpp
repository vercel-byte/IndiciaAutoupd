#pragma once

// VMProtect markers, guarded so the normal build has ZERO dependency on the
// VMProtect SDK and the markers compile to no-ops. To activate protection:
//   1. Define INDICIA_VMPROTECT for the build.
//   2. Add the VMProtect SDK include dir and link VMProtectSDK (its import lib),
//      shipping VMProtectSDK64.dll next to the binary for the unprotected run.
//   3. Run the VMProtect packer on the built DLL so it virtualizes the regions
//      between VMP_BEGIN_* and VMP_END and strips the SDK dependency.
// Without step 3 the markers do nothing: the code is only *marked*, not protected.

#ifdef INDICIA_VMPROTECT
#include "VMProtectSDK.h"
#define VMP_BEGIN(name) VMProtectBeginVirtualization(name)
#define VMP_BEGIN_ULTRA(name) VMProtectBeginUltra(name)
#define VMP_BEGIN_MUTATION(name) VMProtectBeginMutation(name)
#define VMP_END() VMProtectEnd()
#else
#define VMP_BEGIN(name) ((void)0)
#define VMP_BEGIN_ULTRA(name) ((void)0)
#define VMP_BEGIN_MUTATION(name) ((void)0)
#define VMP_END() ((void)0)
#endif
