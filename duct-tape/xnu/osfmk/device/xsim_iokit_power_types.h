/* Kernel-side IOKit types for xsim_iokit_power.defs, laid out as XNU's
 * osfmk/device/device_types.h under KERNEL (xnu-12377.1.9). This server does
 * not define IOKIT, so device_types.h provides only io_buf_ptr_t. */
#ifndef XSIM_IOKIT_POWER_TYPES_H
#define XSIM_IOKIT_POWER_TYPES_H

#include <device/device_types.h>
#include <mach/ndr.h>

typedef char                    io_name_t[128];
typedef char                    io_string_t[512];
typedef char                    io_struct_inband_t[4096];
typedef uint64_t                io_user_scalar_t;
typedef uint64_t                io_user_reference_t;
typedef io_user_scalar_t        io_scalar_inband64_t[16];
typedef io_user_reference_t     io_async_ref64_t[8];

typedef struct IOObject *       io_object_t;
typedef io_object_t             io_connect_t;

extern io_object_t iokit_lookup_object_port(ipc_port_t port);
extern io_connect_t iokit_lookup_connect_port(ipc_port_t port);
extern ipc_port_t iokit_make_object_port(io_object_t object);
extern ipc_port_t iokit_make_connect_port(io_connect_t object);
extern void iokit_remove_reference(io_object_t object);
extern void iokit_remove_connect_reference(io_object_t object);

#endif
