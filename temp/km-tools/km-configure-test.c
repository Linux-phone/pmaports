// SPDX-License-Identifier: GPL-2.0-or-later
//
// Sends CONFIGURE to the keymaster64 trusted application through the QSEECOM
// TEE driver. Android's keystore sends this once per boot to tell keymaster
// the running OS version and patch levels; most other operations need it first.
//
// This 6T TA is the LEGACY variant: it parses a RAW binary struct, not CBOR
// (confirmed by disassembling the configure worker at vaddr 0x20a84 in
// keymaster_a.img). The worker requires ALL THREE patch tags present.
//
// Request layout (bytes after the invoke buffer start):
//   [0..3]   u32 cmd_id = 0x0116
//   [4..7]   u32 params_offset = 12   (where the params array begins)
//   [8..11]  u32 params_count  = 3
//   [12..]   param[i] = { u32 tag; u32 value; u32 reserved=0 }  (12 bytes each)
//
// WHAT IT CHANGES: records os_version / os_patchlevel / vendor_patchlevel for
// this boot (enforced once per boot, monotonic / forward-only). Same thing
// Android does every boot. Does NOT touch the attestation key or provisioning.
//
// SAFETY: command id and the three tags are hardcoded; nothing else can be sent.
//
// Build on the phone: cc -O2 -Wall -o km-configure-test km-configure-test.c
// Run:                sudo ./km-configure-test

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
#define APP_NAME "keymaster64"
#define KM_CMD_CONFIGURE 0x0116u

// KM_UINT = 3<<28 = 0x30000000
#define KM_TAG_OS_VERSION 0x300002C1u      // KM_UINT | 705
#define KM_TAG_OS_PATCHLEVEL 0x300002C2u   // KM_UINT | 706
#define KM_TAG_VENDOR_PATCHLEVEL 0x300002CEu // KM_UINT | 718

// This device's Android image: release 13, security_patch 2026-02-01.
#define OS_VERSION 130000u        // 13*10000
#define OS_PATCHLEVEL 202602u     // YYYYMM
#define VENDOR_PATCHLEVEL 20260201u // YYYYMMDD

#define RSP_SIZE 4096

static int shm_alloc(int tee, size_t size, void **va, uint32_t *id)
{
	struct tee_ioctl_shm_alloc_data shm = { .size = size };
	int fd = ioctl(tee, TEE_IOC_SHM_ALLOC, &shm);
	if (fd < 0)
		return -1;
	*va = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (*va == MAP_FAILED) {
		close(fd);
		return -1;
	}
	*id = shm.id;
	return fd;
}

static int open_session(int tee, uint32_t *session)
{
	size_t len = sizeof(APP_NAME);
	void *va;
	uint32_t id;
	int shmfd = shm_alloc(tee, len, &va, &id);
	if (shmfd < 0) {
		perror("shm_alloc(name)");
		return -1;
	}
	memcpy(va, APP_NAME, len);

	struct tee_ioctl_open_session_arg *arg =
		calloc(1, sizeof(*arg) + sizeof(struct tee_ioctl_param));
	arg->clnt_login = TEE_IOCTL_LOGIN_PUBLIC;
	arg->num_params = 1;
	arg->params[0].attr = TEE_IOCTL_PARAM_ATTR_TYPE_MEMREF_INPUT;
	arg->params[0].a = 0;
	arg->params[0].b = len;
	arg->params[0].c = id;

	struct tee_ioctl_buf_data data = {
		.buf_ptr = (uintptr_t)arg,
		.buf_len = sizeof(*arg) + sizeof(struct tee_ioctl_param),
	};
	int ret = ioctl(tee, TEE_IOC_OPEN_SESSION, &data);
	if (ret < 0)
		perror("TEE_IOC_OPEN_SESSION '" APP_NAME "'");
	else
		*session = arg->session;

	free(arg);
	munmap(va, len);
	close(shmfd);
	return ret;
}

static size_t put_u32(uint8_t *b, size_t n, uint32_t v)
{
	b[n++] = v; b[n++] = v >> 8; b[n++] = v >> 16; b[n++] = v >> 24;
	return n;
}

static size_t put_param(uint8_t *b, size_t n, uint32_t tag, uint32_t value)
{
	n = put_u32(b, n, tag);
	n = put_u32(b, n, value);
	n = put_u32(b, n, 0); // reserved
	return n;
}

int main(void)
{
	uint8_t req[64];
	size_t n = 0;
	n = put_u32(req, n, KM_CMD_CONFIGURE); // [0..3]
	n = put_u32(req, n, 12);               // [4..7] params_offset
	n = put_u32(req, n, 3);                // [8..11] count
	n = put_param(req, n, KM_TAG_OS_VERSION, OS_VERSION);
	n = put_param(req, n, KM_TAG_OS_PATCHLEVEL, OS_PATCHLEVEL);
	n = put_param(req, n, KM_TAG_VENDOR_PATCHLEVEL, VENDOR_PATCHLEVEL);

	printf("CONFIGURE request (%zu bytes): ", n);
	for (size_t i = 0; i < n; i++)
		printf("%02x ", req[i]);
	printf("\nos_version=%u os_patchlevel=%u vendor_patchlevel=%u\n",
	       OS_VERSION, OS_PATCHLEVEL, VENDOR_PATCHLEVEL);

	int tee = open("/dev/tee0", O_RDWR);
	if (tee < 0) {
		perror("/dev/tee0");
		return 1;
	}
	struct tee_ioctl_version_data v;
	if (ioctl(tee, TEE_IOC_VERSION, &v) < 0 || v.impl_id != TEE_IMPL_ID_QSEECOM) {
		fprintf(stderr, "/dev/tee0 is not the QSEECOM driver\n");
		return 1;
	}

	uint32_t session;
	if (open_session(tee, &session) < 0)
		return 1;

	void *req_va, *rsp_va;
	uint32_t req_id, rsp_id;
	if (shm_alloc(tee, n, &req_va, &req_id) < 0 ||
	    shm_alloc(tee, RSP_SIZE, &rsp_va, &rsp_id) < 0) {
		perror("shm_alloc(req/rsp)");
		return 1;
	}
	memcpy(req_va, req, n);
	memset(rsp_va, 0, RSP_SIZE);

	struct tee_ioctl_invoke_arg *arg =
		calloc(1, sizeof(*arg) + 2 * sizeof(struct tee_ioctl_param));
	arg->func = 0;
	arg->session = session;
	arg->num_params = 2;
	arg->params[0].attr = TEE_IOCTL_PARAM_ATTR_TYPE_MEMREF_INPUT;
	arg->params[0].a = 0;
	arg->params[0].b = n;
	arg->params[0].c = req_id;
	arg->params[1].attr = TEE_IOCTL_PARAM_ATTR_TYPE_MEMREF_OUTPUT;
	arg->params[1].a = 0;
	arg->params[1].b = RSP_SIZE;
	arg->params[1].c = rsp_id;

	struct tee_ioctl_buf_data data = {
		.buf_ptr = (uintptr_t)arg,
		.buf_len = sizeof(*arg) + 2 * sizeof(struct tee_ioctl_param),
	};
	if (ioctl(tee, TEE_IOC_INVOKE, &data) < 0) {
		perror("TEE_IOC_INVOKE");
		return 1;
	}

	int32_t km_err;
	memcpy(&km_err, rsp_va, sizeof(km_err));
	printf("invoke ret 0x%x, keymaster error %d%s\n", arg->ret, km_err,
	       km_err == 0 ? "  (KM_ERROR_OK -- configured)" : "");

	struct tee_ioctl_close_session_arg close_arg = { .session = session };
	ioctl(tee, TEE_IOC_CLOSE_SESSION, &close_arg);
	close(tee);
	return 0;
}
