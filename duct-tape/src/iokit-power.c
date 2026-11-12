/* IOKit system-power root domain backed by the Linux host's logind.
 *
 * Original IOKit's IORegisterForSystemPower (IOKit 4cac30af, VM 0xb025) takes
 * the main port from host_get_io_master, looks up
 * IOPower:/IOPowerConnection/IOPMrootDomain (request 2809), opens a type-0
 * user client (2862) and registers IOAppPowerStateInterest (2869).
 * IOAllowPowerChange and IOCancelPowerChange call connect method selectors 3
 * and 4 (2865); IOServiceClose sends 2816. Those five requests are served
 * here with XNU's answers (xnu-12377.1.9 iokit/Kernel/IOUserClient.cpp,
 * RootDomainUserClient.cpp, IOServicePM.cpp). No other IOKit request has a
 * routine, so the kernel answers MIG_BAD_ID for it.
 *
 * Nothing is published unless darlingserver holds a live connection to the
 * host bridge (native/iokit_power_bridge.c), which has installed a logind
 * PrepareForSleep match and holds a logind "sleep" delay inhibitor. Then the
 * main port becomes HOST_IO_MASTER_PORT as in XNU's device_service_create
 * (osfmk/device/device_init.c:78-83). The registry entry exists only while
 * that connection lives. Afterwards lookups find nothing, and opens and new
 * interests answer kIOReturnNoDevice.
 *
 * Event mapping, logind to IOKit app power interest:
 *   PrepareForSleep(true)  kIOMessageSystemWillSleep, argument = response token
 *   PrepareForSleep(false) kIOMessageSystemWillPowerOn, kIOMessageSystemHasPoweredOn
 * logind offers no vetoable sleep query, so kIOMessageCanSystemSleep and
 * kIOMessageSystemWillNotSleep are never sent. A cancel in reply to WillSleep
 * counts as a response and vetoes nothing, as XNU treats a cancel when
 * kIOPMSkipAskPowerDown is set (IOServicePM.cpp:8560-8570). When every
 * notified client has responded, the bridge closes its inhibitor. logind waits
 * at most InhibitDelayMaxUSec for that, not XNU's 30 seconds.
 */
#include <darlingserver/duct-tape.h>
#include <darlingserver/duct-tape/locks.h>
#include <darlingserver/duct-tape/log.h>
#include <kern/host.h>
#include <kern/ipc_kobject.h>
#include <kern/ipc_mig.h>
#include <kern/task.h>
#include <ipc/ipc_port.h>
#include <mach/host_special_ports.h>
#include <mach/notify.h>
#include <device/xsim_iokit_power_server.h>
#include <IOKit/IOReturn.h>
#include <iokit_power_bridge.h>
#include <stdlib.h>
#include <string.h>

/* iokit/IOKit/IOMessage.h:162,172,181; IOKit/pwr_mgt/IOPMLibDefs.h:33-34,50;
 * IOKit/OSMessageNotification.h:52,62; IOKit/IOUserClient.h:99. */
static const uint32_t kIOMessageSystemWillSleep = iokit_common_err(0x280);
static const uint32_t kIOMessageSystemWillPowerOn = iokit_common_err(0x320);
static const uint32_t kIOMessageSystemHasPoweredOn = iokit_common_err(0x300);
enum {
	kPMAllowPowerChange = 3, kPMCancelPowerChange = 4, kNumPMMethods = 19,
	kIOServiceMessageNotificationType = 160, kOSNotificationMessageID = 53,
	kIOUserNotifyMaxMessageSize = 64,
};
static const char ROOT_DOMAIN_PATH[] = "IOPower:/IOPowerConnection/IOPMrootDomain";
static const char APP_POWER_INTEREST[] = "IOAppPowerStateInterest";

enum object_kind { ROOT_DOMAIN = 1, USER_CLIENT, NOTIFIER };

struct IOObject {
	enum object_kind kind;
	os_refcnt_t refs;
	ipc_port_t port;
	struct IOObject *next;
	int pid;
	bool closed;                    /* USER_CLIENT */
	bool registered, awaiting;      /* NOTIFIER */
	uint16_t ordinal;
	ipc_port_t wake_port;
	io_user_reference_t reference[8];
};

extern void dtape_iokit_power_bridge_send(uint16_t type, uint64_t sequence, uint64_t value);

static dtape_mutex_t power_lock;
static ipc_port_t main_port;
static int main_device_kobject;
static struct IOObject root_domain = { .kind = ROOT_DOMAIN };
static struct IOObject *clients, *notifiers;
static unsigned int client_count, notifier_count;
static bool backend_up;
static struct {
	bool active, delivering, released, synthetic;
	uint16_t serial;
	unsigned int pending;
	uint64_t sequence;
} sleep_state;

void dtape_iokit_power_init(void)
{
	dtape_mutex_init(&power_lock);
	os_ref_init(&root_domain.refs, NULL);
}

/* libsa's stdlib.h declares malloc and free only. */
static void *zeroed(size_t size)
{
	void *memory = malloc(size);
	if (memory) {
		memset(memory, 0, size);
	}
	return memory;
}

static void object_retain(struct IOObject *object)
{
	os_ref_retain(&object->refs);
}

/* The last reference goes only after every send right is gone: the first send
 * right carries a donated reference until its no-senders notification, as for
 * semaphores (osfmk/kern/ipc_sync.c:121-147). */
static void object_release(struct IOObject *object)
{
	if (os_ref_release(&object->refs) > 0) {
		return;
	}
	if (IP_VALID(object->port)) {
		ipc_port_dealloc_kernel(object->port);
	}
	if (IP_VALID(object->wake_port)) {
		ipc_port_release_send(object->wake_port);
	}
	free(object);
}

/* Makes a send right and consumes one object reference, like XNU's outtran. */
static ipc_port_t object_make_send(struct IOObject *object)
{
	if (!object) {
		return IP_NULL;
	}
	ipc_kobject_type_t type = object->kind == USER_CLIENT ? IKOT_IOKIT_CONNECT : IKOT_IOKIT_OBJECT;
	if (!ipc_kobject_make_send_lazy_alloc_port(&object->port, (ipc_kobject_t)object, type,
	    IPC_KOBJECT_ALLOC_NONE, false, 0)) {
		object_release(object);
	}
	return object->port;
}

static struct IOObject *object_from_port(ipc_port_t port, ipc_kobject_type_t type)
{
	struct IOObject *object = NULL;
	if (!IP_VALID(port)) {
		return NULL;
	}
	ip_lock(port);
	if (ip_active(port) && ip_kotype(port) == type) {
		object = (struct IOObject *)ip_get_kobject(port);
		if (object) {
			object_retain(object);
		}
	}
	ip_unlock(port);
	return object;
}

io_object_t iokit_lookup_object_port(ipc_port_t port) { return object_from_port(port, IKOT_IOKIT_OBJECT); }
io_connect_t iokit_lookup_connect_port(ipc_port_t port) { return object_from_port(port, IKOT_IOKIT_CONNECT); }
ipc_port_t iokit_make_object_port(io_object_t object) { return object_make_send(object); }
ipc_port_t iokit_make_connect_port(io_connect_t object) { return object_make_send(object); }
void iokit_remove_reference(io_object_t object) { if (object) object_release(object); }
void iokit_remove_connect_reference(io_object_t object) { if (object) object_release(object); }

static void report_state_locked(uint64_t *serial, uint64_t *counts)
{
	*serial = sleep_state.serial;
	*counts = (uint64_t)client_count << 32 | notifier_count;
}

static void report_state(uint64_t serial, uint64_t counts)
{
	dtape_iokit_power_bridge_send(XSIM_IOKIT_POWER_STATE, serial, counts);
}

/* Called with power_lock held. True once the last notified client of an
 * active sleep has responded; the caller then sends ACK_SLEEP unlocked. */
static bool sleep_complete_locked(uint64_t *sequence)
{
	if (!sleep_state.active || sleep_state.delivering || sleep_state.released || sleep_state.pending) {
		return false;
	}
	sleep_state.released = true;
	*sequence = sleep_state.sequence;
	return true;
}

static void clear_responses_locked(void)
{
	for (struct IOObject *notifier = notifiers; notifier; notifier = notifier->next) {
		notifier->awaiting = false;
	}
	sleep_state.pending = 0;
}

/* XNU's IOServiceMessageUserNotification::handler message
 * (iokit/Kernel/IOUserClient.cpp:1189-1287) in this kernel's message format:
 * remote = the client's wake port, local = a moved send right to the
 * notifier, one moved send right to the root domain, then
 * OSNotificationHeader64 and IOServiceInterestContent64 with an 8-byte
 * argument. Original IOKit's dispatcher (VM 0x7752) calls back only while the
 * client still holds its own notifier reference. Called unlocked. */
static kern_return_t deliver(struct IOObject *notifier, uint32_t message_type, uint64_t argument)
{
	enum {
		HEADER = sizeof(mach_msg_header_t), BODY = sizeof(mach_msg_body_t),
		DESCRIPTOR = sizeof(mach_msg_port_descriptor_t), NOTIFY = 8 + sizeof(notifier->reference),
		CONTENT = 4 + 8, SIZE = HEADER + BODY + DESCRIPTOR + NOTIFY + CONTENT,
	};
	_Alignas(8) uint8_t message[SIZE] = {0};
	mach_msg_header_t *header = (mach_msg_header_t *)message;
	mach_msg_body_t *body = (mach_msg_body_t *)(message + HEADER);
	mach_msg_port_descriptor_t *descriptor = (mach_msg_port_descriptor_t *)(message + HEADER + BODY);
	uint8_t *payload = message + HEADER + BODY + DESCRIPTOR;
	uint32_t content_size = kIOUserNotifyMaxMessageSize + CONTENT, type = kIOServiceMessageNotificationType;

	object_retain(&root_domain);
	ipc_port_t provider = object_make_send(&root_domain);
	object_retain(notifier);
	ipc_port_t local = object_make_send(notifier);

	header->msgh_bits = MACH_MSGH_BITS_SET(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MOVE_SEND, 0, MACH_MSGH_BITS_COMPLEX);
	header->msgh_size = SIZE;
	header->msgh_remote_port = notifier->wake_port;
	header->msgh_local_port = local;
	header->msgh_id = kOSNotificationMessageID;
	body->msgh_descriptor_count = 1;
	descriptor->name = provider;
	descriptor->disposition = MACH_MSG_TYPE_MOVE_SEND;
	descriptor->type = MACH_MSG_PORT_DESCRIPTOR;
	memcpy(payload, &content_size, 4);
	memcpy(payload + 4, &type, 4);
	memcpy(payload + 8, notifier->reference, sizeof(notifier->reference));
	memcpy(payload + NOTIFY, &message_type, 4);
	memcpy(payload + NOTIFY + 4, &argument, 8);

	boolean_t moved = FALSE;
	kern_return_t result = kernel_mach_msg_send(header, SIZE, MACH_SEND_MSG | MACH_SEND_ALWAYS, 0, &moved);
	if (!moved) {
		ipc_port_release_send(provider);
		ipc_port_release_send(local);
	}
	return result;
}

static struct IOObject **retain_notifiers_locked(unsigned int *count, bool await)
{
	struct IOObject **targets = zeroed((notifier_count ? notifier_count : 1) * sizeof(struct IOObject *));
	unsigned int index = 0;
	for (struct IOObject *notifier = notifiers; notifier && targets; notifier = notifier->next) {
		if (await) {
			notifier->ordinal = (uint16_t)index;
			notifier->awaiting = true;
		}
		object_retain(notifier);
		targets[index++] = notifier;
	}
	*count = targets ? index : 0;
	if (!targets) {
		dtape_log_error("iokit-power: no memory to notify %u interest notifiers", notifier_count);
	}
	return targets;
}

static void release_targets(struct IOObject **targets, unsigned int count)
{
	for (unsigned int index = 0; index < count; ++index) {
		object_release(targets[index]);
	}
	free(targets);
}

static void power_sleep(uint32_t flags, uint64_t sequence)
{
	unsigned int count = 0;
	uint64_t ack = 0, serial, counts;
	bool synthetic = flags & XSIM_IOKIT_POWER_FLAG_SYNTHETIC;

	dtape_mutex_lock(&power_lock);
	if (!backend_up || sleep_state.active) {
		bool duplicate = sleep_state.active;
		dtape_mutex_unlock(&power_lock);
		dtape_log_warning("iokit-power: ignored %s sleep %llu (%s)", synthetic ? "synthetic" : "logind",
		    (unsigned long long)sequence, duplicate ? "a sleep is already active" : "backend down");
		return;
	}
	uint16_t next = (uint16_t)(sleep_state.serial + 1);
	sleep_state.active = true;
	sleep_state.delivering = true;
	sleep_state.released = false;
	sleep_state.synthetic = synthetic;
	sleep_state.serial = next ? next : 1;
	sleep_state.sequence = sequence;
	struct IOObject **targets = retain_notifiers_locked(&count, true);
	sleep_state.pending = count;
	uint16_t current = sleep_state.serial;
	dtape_mutex_unlock(&power_lock);

	for (unsigned int index = 0; index < count; ++index) {
		uint32_t token = (uint32_t)current << 16 | targets[index]->ordinal;
		kern_return_t result = deliver(targets[index], kIOMessageSystemWillSleep, token);
		dtape_log_info("iokit-power: %s sleep %llu WillSleep to pid %d token %#x send %#x", synthetic ? "synthetic" : "logind",
		    (unsigned long long)sequence, targets[index]->pid, token, result);
		if (result != KERN_SUCCESS) {
			dtape_mutex_lock(&power_lock);
			if (targets[index]->awaiting) {
				targets[index]->awaiting = false;
				sleep_state.pending--;
			}
			dtape_mutex_unlock(&power_lock);
		}
	}

	dtape_mutex_lock(&power_lock);
	sleep_state.delivering = false;
	bool completes = sleep_complete_locked(&ack);
	report_state_locked(&serial, &counts);
	dtape_mutex_unlock(&power_lock);
	release_targets(targets, count);
	dtape_log_info("iokit-power: sleep %llu serial %u notified %u", (unsigned long long)sequence, current, count);
	report_state(serial, counts);
	if (completes) {
		dtape_iokit_power_bridge_send(XSIM_IOKIT_POWER_ACK_SLEEP, ack, 0);
	}
}

static void power_wake(uint32_t flags, int32_t status, uint64_t sequence, uint64_t held)
{
	unsigned int count = 0;
	bool synthetic = flags & XSIM_IOKIT_POWER_FLAG_SYNTHETIC;

	dtape_mutex_lock(&power_lock);
	if (!backend_up) {
		dtape_mutex_unlock(&power_lock);
		dtape_log_warning("iokit-power: ignored wake %llu (backend down)", (unsigned long long)sequence);
		return;
	}
	bool was_sleeping = sleep_state.active;
	sleep_state.active = false;
	clear_responses_locked();
	struct IOObject **targets = was_sleeping ? retain_notifiers_locked(&count, false) : NULL;
	/* Without an inhibitor, a response can no longer delay a host sleep. */
	if (!held) {
		backend_up = false;
	}
	dtape_mutex_unlock(&power_lock);

	for (unsigned int index = 0; index < count; ++index) {
		kern_return_t will = deliver(targets[index], kIOMessageSystemWillPowerOn, 0);
		kern_return_t has = deliver(targets[index], kIOMessageSystemHasPoweredOn, 0);
		dtape_log_info("iokit-power: %s wake %llu to pid %d WillPowerOn %#x HasPoweredOn %#x",
		    synthetic ? "synthetic" : "logind", (unsigned long long)sequence, targets[index]->pid, will, has);
	}
	release_targets(targets, count);
	if (!was_sleeping) {
		dtape_log_warning("iokit-power: wake %llu without a sleep seen by this server; nothing sent", (unsigned long long)sequence);
	}
	if (!held) {
		dtape_log_warning("iokit-power: logind refused the delay inhibitor after wake (%d); root domain withdrawn", status);
	}
}

static void power_disconnected(int32_t status, const char *why)
{
	dtape_mutex_lock(&power_lock);
	bool was_up = backend_up;
	backend_up = false;
	sleep_state.active = false;
	clear_responses_locked();
	unsigned int clients_left = client_count, notifiers_left = notifier_count;
	dtape_mutex_unlock(&power_lock);
	dtape_log_warning("iokit-power: bridge %s (%d); root domain withdrawn (was up %d, clients %u, notifiers %u)",
	    why, status, was_up, clients_left, notifiers_left);
}

void dtape_iokit_power_event(uint16_t type, uint32_t flags, int32_t status, uint64_t sequence, uint64_t value)
{
	switch (type) {
	case XSIM_IOKIT_POWER_SLEEP: power_sleep(flags, sequence); break;
	case XSIM_IOKIT_POWER_WAKE: power_wake(flags, status, sequence, value); break;
	case XSIM_IOKIT_POWER_BUS_LOST: power_disconnected(status, "lost the system bus"); break;
	case XSIM_IOKIT_POWER_DISCONNECTED: power_disconnected(status, "socket closed"); break;
	default: dtape_log_warning("iokit-power: unexpected bridge record type %u", type); break;
	}
}

void dtape_iokit_power_publish(uint64_t inhibit_delay_max_usec, uint32_t flags)
{
	main_port = ipc_kobject_alloc_port((ipc_kobject_t)&main_device_kobject, IKOT_MASTER_DEVICE, IPC_KOBJECT_ALLOC_NONE);
	dtape_mutex_lock(&power_lock);
	backend_up = true;
	dtape_mutex_unlock(&power_lock);
	kernel_set_special_port(host_priv_self(), HOST_IO_MASTER_PORT, ipc_port_make_send(main_port));
	dtape_log_info("iokit-power: published HOST_IO_MASTER_PORT; logind InhibitDelayMaxUSec %llu, bridge flags %#x",
	    (unsigned long long)inhibit_delay_max_usec, flags);
}

/* No-senders on a user client or notifier: the task released its last handle
 * or died. XNU then closes the client (clientDied -> clientClose) or removes
 * the interest notifier. */
void dtape_iokit_power_no_senders(mach_msg_header_t *message)
{
	ipc_port_t port = ((mach_no_senders_notification_t *)message)->not_header.msgh_remote_port;
	struct IOObject *object = (struct IOObject *)ip_get_kobject(port);
	uint64_t ack = 0, serial, counts;
	bool completes = false, changed = false;

	if (!object) {
		return;
	}
	dtape_mutex_lock(&power_lock);
	if (object->kind == USER_CLIENT && !object->closed) {
		object->closed = true;
		for (struct IOObject **link = &clients; *link; link = &(*link)->next) {
			if (*link == object) {
				*link = object->next;
				client_count--;
				break;
			}
		}
		changed = true;
	} else if (object->kind == NOTIFIER && object->registered) {
		object->registered = false;
		for (struct IOObject **link = &notifiers; *link; link = &(*link)->next) {
			if (*link == object) {
				*link = object->next;
				notifier_count--;
				break;
			}
		}
		if (object->awaiting) {
			object->awaiting = false;
			sleep_state.pending--;
			completes = sleep_complete_locked(&ack);
		}
		changed = true;
	}
	report_state_locked(&serial, &counts);
	dtape_mutex_unlock(&power_lock);
	if (changed) {
		dtape_log_info("iokit-power: no senders for %s of pid %d; clients %u notifiers %u",
		    object->kind == USER_CLIENT ? "user client" : "interest notifier", object->pid,
		    (unsigned int)(counts >> 32), (unsigned int)counts);
		report_state(serial, counts);
	}
	if (completes) {
		dtape_iokit_power_bridge_send(XSIM_IOKIT_POWER_ACK_SLEEP, ack, 0);
	}
	object_release(object);
}

/* io_registry_entry_from_path: IOUserClient.cpp:3408-3437. Not found is
 * success with a null entry. */
kern_return_t is_io_registry_entry_from_path(mach_port_t main_device, io_string_t path, io_object_t *registry_entry)
{
	if (!IP_VALID(main_port) || main_device != main_port) {
		dtape_log_info("iokit-power: pid %d registry path refused: request port is not the IOKit main port", task_pid(current_task()));
		return kIOReturnNotPrivileged;
	}
	dtape_mutex_lock(&power_lock);
	bool found = backend_up && strcmp(path, ROOT_DOMAIN_PATH) == 0;
	dtape_mutex_unlock(&power_lock);
	*registry_entry = NULL;
	if (found) {
		object_retain(&root_domain);
		*registry_entry = &root_domain;
	}
	dtape_log_info("iokit-power: pid %d registry path %s found %d", task_pid(current_task()), path, found);
	return kIOReturnSuccess;
}

/* io_service_open_extended: IOUserClient.cpp:4377-4404, then
 * RootDomainUserClient::initWithTask (RootDomainUserClient.cpp:47-61), which
 * accepts any connect type. Failures after the checks return through result. */
kern_return_t is_io_service_open_extended(io_object_t service, task_t owning_task, uint32_t connect_type,
    NDR_record_t ndr, io_buf_ptr_t properties, mach_msg_type_number_t properties_count,
    kern_return_t *result, io_connect_t *connection)
{
	(void)ndr;
	(void)properties_count;
	if (!service || service->kind != ROOT_DOMAIN || !owning_task || owning_task != current_task()) {
		dtape_log_info("iokit-power: pid %d open refused: service %d kind %d, owning task %s",
		    task_pid(current_task()), service != NULL, service ? (int)service->kind : 0,
		    !owning_task ? "null" : owning_task == current_task() ? "self" : "not the caller");
		return kIOReturnBadArgument;
	}
	if (properties) {
		dtape_log_info("iokit-power: pid %d open refused: properties are unsupported", task_pid(current_task()));
		return kIOReturnUnsupported;
	}
	*connection = NULL;
	struct IOObject *client = zeroed(sizeof(*client));
	if (!client) {
		*result = kIOReturnNoMemory;
		dtape_log_error("iokit-power: pid %d open: no memory for a user client", task_pid(current_task()));
		return KERN_SUCCESS;
	}
	client->kind = USER_CLIENT;
	client->pid = task_pid(owning_task);
	os_ref_init(&client->refs, NULL);

	uint64_t serial, counts;
	dtape_mutex_lock(&power_lock);
	bool up = backend_up;
	if (up) {
		client->next = clients;
		clients = client;
		client_count++;
	}
	report_state_locked(&serial, &counts);
	dtape_mutex_unlock(&power_lock);
	if (!up) {
		free(client);
		*result = kIOReturnNoDevice;
		dtape_log_info("iokit-power: pid %d open type %u refused: backend down", task_pid(owning_task), connect_type);
		return KERN_SUCCESS;
	}
	*connection = client;
	*result = kIOReturnSuccess;
	dtape_log_info("iokit-power: pid %d opened root domain user client type %u; clients %u",
	    client->pid, connect_type, (unsigned int)(counts >> 32));
	report_state(serial, counts);
	return KERN_SUCCESS;
}

/* io_service_close: IOUserClient.cpp:4613-4636. A second close is ignored. */
kern_return_t is_io_service_close(io_connect_t connection)
{
	uint64_t serial, counts;
	if (!connection || connection->kind != USER_CLIENT) {
		dtape_log_info("iokit-power: pid %d close refused: not a root domain user client", task_pid(current_task()));
		return kIOReturnBadArgument;
	}
	dtape_mutex_lock(&power_lock);
	bool first = !connection->closed;
	if (first) {
		connection->closed = true;
		for (struct IOObject **link = &clients; *link; link = &(*link)->next) {
			if (*link == connection) {
				*link = connection->next;
				client_count--;
				break;
			}
		}
	}
	report_state_locked(&serial, &counts);
	dtape_mutex_unlock(&power_lock);
	dtape_log_info("iokit-power: pid %d %s user client; clients %u", connection->pid,
	    first ? "closed" : "ignored second close of", (unsigned int)(counts >> 32));
	if (first) {
		report_state(serial, counts);
	}
	return kIOReturnSuccess;
}

/* io_connect_method: the IPC checks of IOUserClient.cpp:5173-5183, then
 * RootDomainUserClient's argument counts for selectors 3 and 4
 * (RootDomainUserClient.cpp:316-333) and allowPowerChange/cancelPowerChange,
 * which accept any token and judge it later (IOServicePM.cpp:7265-7330,
 * 8555-8588). Other root-domain selectors have no backend here. */
kern_return_t is_io_connect_method(io_connect_t connection, uint32_t selector,
    io_scalar_inband64_t scalar_input, mach_msg_type_number_t scalar_input_count,
    io_struct_inband_t inband_input, mach_msg_type_number_t inband_input_count,
    mach_vm_address_t ool_input, mach_vm_size_t ool_input_size,
    io_struct_inband_t inband_output, mach_msg_type_number_t *inband_output_count,
    io_scalar_inband64_t scalar_output, mach_msg_type_number_t *scalar_output_count,
    mach_vm_address_t ool_output, mach_vm_size_t *ool_output_size)
{
	(void)inband_input;
	(void)inband_output;
	if (!connection || connection->kind != USER_CLIENT) {
		dtape_log_info("iokit-power: pid %d method %u refused: not a root domain user client", task_pid(current_task()), selector);
		return kIOReturnBadArgument;
	}
	if (ool_input && ool_input_size <= sizeof(io_struct_inband_t)) {
		return kIOReturnIPCError;
	}
	if (ool_output && (*ool_output_size <= sizeof(io_struct_inband_t) || *ool_output_size > UINT32_MAX)) {
		return kIOReturnIPCError;
	}
	bzero(scalar_output, *scalar_output_count * sizeof(scalar_output[0]));

	kern_return_t answer;
	if (selector == kPMAllowPowerChange || selector == kPMCancelPowerChange) {
		if (scalar_input_count != 1 || inband_input_count || ool_input || *scalar_output_count
		    || *inband_output_count || ool_output) {
			answer = kIOReturnBadArgument;
		} else {
			uint32_t token = (uint32_t)scalar_input[0];
			bool accepted = false, completes = false;
			uint64_t ack = 0;
			dtape_mutex_lock(&power_lock);
			if (backend_up && sleep_state.active && token >> 16 == sleep_state.serial) {
				for (struct IOObject *notifier = notifiers; notifier; notifier = notifier->next) {
					if (notifier->awaiting && notifier->ordinal == (token & 0xffff)) {
						notifier->awaiting = false;
						sleep_state.pending--;
						accepted = true;
						break;
					}
				}
				completes = accepted && sleep_complete_locked(&ack);
			}
			dtape_mutex_unlock(&power_lock);
			dtape_log_info("iokit-power: pid %d %s token %#x accepted %d completes %d", connection->pid,
			    selector == kPMAllowPowerChange ? "allow" : "cancel", token, accepted, completes);
			if (completes) {
				dtape_iokit_power_bridge_send(XSIM_IOKIT_POWER_ACK_SLEEP, ack, 0);
			}
			answer = kIOReturnSuccess;
		}
	} else if (selector < kNumPMMethods) {
		answer = kIOReturnUnsupported;
	} else {
		answer = kIOReturnBadArgument;
	}
	if (answer != kIOReturnSuccess) {
		dtape_log_info("iokit-power: pid %d method %u answered %#x (scalar inputs %u, struct input %u)", connection->pid,
		    selector, answer, scalar_input_count, inband_input_count);
	}
	*scalar_output_count = 0;
	*inband_output_count = 0;
	*ool_output_size = 0;
	return answer;
}

/* io_service_add_interest_notification_64: IOUserClient.cpp:3173-3285. */
kern_return_t is_io_service_add_interest_notification_64(io_object_t service, io_name_t type_of_interest,
    mach_port_t wake_port, io_async_ref64_t reference, mach_msg_type_number_t reference_count,
    io_object_t *notification)
{
	uint64_t serial, counts;
	if (!service || service->kind != ROOT_DOMAIN || reference_count > 8) {
		dtape_log_info("iokit-power: pid %d interest refused: service %d, reference count %u", task_pid(current_task()),
		    service != NULL, reference_count);
		return kIOReturnBadArgument;
	}
	if (strcmp(type_of_interest, APP_POWER_INTEREST) != 0) {
		dtape_log_info("iokit-power: pid %d interest %s is unsupported", task_pid(current_task()), type_of_interest);
		return kIOReturnUnsupported;
	}
	struct IOObject *notifier = zeroed(sizeof(*notifier));
	if (!notifier) {
		dtape_log_error("iokit-power: pid %d interest: no memory for a notifier", task_pid(current_task()));
		return kIOReturnNoResources;
	}
	notifier->kind = NOTIFIER;
	notifier->pid = task_pid(current_task());
	os_ref_init(&notifier->refs, NULL);
	memcpy(notifier->reference, reference, reference_count * sizeof(reference[0]));

	dtape_mutex_lock(&power_lock);
	bool up = backend_up;
	if (up) {
		notifier->registered = true;
		notifier->next = notifiers;
		notifiers = notifier;
		notifier_count++;
		/* The send right now belongs to the notifier. */
		notifier->wake_port = wake_port;
	}
	report_state_locked(&serial, &counts);
	dtape_mutex_unlock(&power_lock);
	if (!up) {
		free(notifier);
		dtape_log_info("iokit-power: pid %d interest refused: backend down", task_pid(current_task()));
		return kIOReturnNoDevice;
	}
	*notification = notifier;
	dtape_log_info("iokit-power: pid %d registered %s; notifiers %u", notifier->pid, type_of_interest, (unsigned int)counts);
	report_state(serial, counts);
	return kIOReturnSuccess;
}
