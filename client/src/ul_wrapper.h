/* Include the fixed-width integer types before the Ultralight C API.
 * On some targets the SDK headers reference uintptr_t/intptr_t without
 * pulling in <stdint.h> themselves. */
#include <stdint.h>
#include <stddef.h>
#include <AppCore/CAPI.h>
