// SPDX-License-Identifier: GPL-2.0-or-later
//
// Loads a QSEE trusted application from firmware through the QSEECOM TEE
// supplicant device (/dev/teepriv0). An open_session on the privileged device
// whose first parameter is a MEMREF holding the application name makes the
// driver fetch <name>.mdt / <name>.mbn from the firmware path and load it into
// TZ (qseecom_tee_supp_load_app).
//
// The driver reference-counts an application by its open sessions: when the
// last session closes, the application is unloaded. So this tool must KEEP its
// session open for the application to stay resident -- it loads, then waits for
// a signal (Ctrl-C / kill). Closing the fd on exit drops the session and
// unloads the application.
//
// Purpose: reload keymaster64 AFTER cmnlib64 so QSEE binds keymaster's crypto
// imports (qsee_SW_*, cmnlib_*, GPAppLib_*) against the now-loaded library.
// The boot chain loads keymaster before cmnlib exists, which leaves those
// imports unbound and makes generate_key fail with -49.
//
// Needs the image in the firmware path, e.g.:
//   sudo dd if=/dev/disk/by-partlabel/keymaster_a of=/lib/firmware/keymaster64.mbn
// and the resident copy unloaded first:
//   echo keymaster64 | sudo tee /sys/bus/platform/devices/qcom_qseecom_tee/unload_app
//
// Build on the phone: cc -O2 -Wall -o km-load-app km-load-app.c
// Run (keeps it loaded until killed):
//   sudo ./km-load-app keymaster64 &      # background: app stays resident
//   sudo ./km-configure-test && sudo ./km-generate-test
//   kill %1                               # done: unloads keymaster64

#include <errno.h>
#include <fcntl.h>
#include <linux/tee.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

#define TEE_IMPL_ID_QSEECOM 5
#define MAX_APP_NAME 64 // QSEECOM_TEE_MAX_APP_NAME, NUL included

int main(int argc, char **argv)
{
	if (argc != 2 || strlen(argv[1]) + 1 > MAX_APP_NAME) {
		fprintf(stderr, "usage: %s <app-name>\n", argv[0]);
		return 2;
	}
	const char *name = argv[1];
	size_t len = strlen(name) + 1; // include NUL

	int tee = open("/dev/teepriv0", O_RDWR);
	if (tee < 0) {
		perror("/dev/teepriv0 (needs CAP_SYS_ADMIN: run with sudo)");
		return 1;
	}
	struct tee_ioctl_version_data v;
	if (ioctl(tee, TEE_IOC_VERSION, &v) < 0 || v.impl_id != TEE_IMPL_ID_QSEECOM) {
		fprintf(stderr, "/dev/teepriv0 is not the QSEECOM driver\n");
		return 1;
	}

	// The name must live in TEE shared memory to be passed as a memref.
	struct tee_ioctl_shm_alloc_data shm = { .size = len };
	int shmfd = ioctl(tee, TEE_IOC_SHM_ALLOC, &shm);
	if (shmfd < 0) {
		perror("TEE_IOC_SHM_ALLOC");
		return 1;
	}
	void *va = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED, shmfd, 0);
	if (va == MAP_FAILED) {
		perror("mmap");
		return 1;
	}
	memcpy(va, name, len);

	struct tee_ioctl_open_session_arg *arg =
		calloc(1, sizeof(*arg) + sizeof(struct tee_ioctl_param));
	if (!arg) {
		perror("calloc");
		return 1;
	}
	arg->clnt_login = TEE_IOCTL_LOGIN_PUBLIC; // uuid stays zero: load by name
	arg->num_params = 1;
	// A MEMREF first parameter is what tells the driver this is an app load
	// (a VALUE first parameter would register a listener instead).
	arg->params[0].attr = TEE_IOCTL_PARAM_ATTR_TYPE_MEMREF_INPUT;
	arg->params[0].a = 0;
	arg->params[0].b = len;
	arg->params[0].c = shm.id;

	struct tee_ioctl_buf_data data = {
		.buf_ptr = (uintptr_t)arg,
		.buf_len = sizeof(*arg) + sizeof(struct tee_ioctl_param),
	};
	printf("loading '%s' from firmware via /dev/teepriv0 ...\n", name);
	if (ioctl(tee, TEE_IOC_OPEN_SESSION, &data) < 0) {
		fprintf(stderr, "TEE_IOC_OPEN_SESSION '%s': %s\n", name, strerror(errno));
		fprintf(stderr, "(is %s.mbn/.mdt in /lib/firmware, and the resident copy unloaded?)\n", name);
		return 1;
	}
	printf("loaded '%s' (session 0x%x).\n", name, arg->session);
	printf("holding the session open so '%s' stays resident.\n", name);
	printf("run your keymaster tests now; press Ctrl-C (or kill) here when done.\n");
	fflush(stdout);

	// Block until a signal. The session (and the application) lives only as
	// long as this process holds the fd: on exit the kernel closes the
	// session, the reference drops, and TZ unloads the application.
	pause();

	// Reached only if a handled signal returns; default SIGINT/SIGTERM just
	// terminate us and the kernel closes everything. Clean up anyway.
	struct tee_ioctl_close_session_arg close_arg = { .session = arg->session };
	ioctl(tee, TEE_IOC_CLOSE_SESSION, &close_arg);

	free(arg);
	munmap(va, len);
	close(shmfd);
	close(tee);
	return 0;
}
