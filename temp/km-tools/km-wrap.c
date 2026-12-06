// SPDX-License-Identifier: GPL-2.0-or-later
//
// km-wrap: bind a LUKS key file to this device's TEE via keymaster64.
//
//   km-wrap wrap   <wrapfile>   # make a random 32-byte key, store it wrapped,
//                               # print the raw key on stdout
//   km-wrap unwrap <wrapfile>   # recover the key from <wrapfile>, print it on stdout
//
// The key only exists in the clear for the instant it is piped out; the wrapfile
// holds it encrypted by a keymaster AES key whose plaintext never leaves the TEE.
// Copy the wrapfile (and the disk) to another machine and it is inert: only this
// TEE can turn the blob back into a usable key. That is the device binding.
//
// Setup:  km-wrap wrap  /boot/kmluks.bin | cryptsetup luksAddKey /dev/sdaX -
// Boot:   km-wrap unwrap /boot/kmluks.bin | cryptsetup open /dev/sdaX root --key-file=-
//
// All messages go to stderr; stdout carries only the 32 raw key bytes, so it
// pipes straight into cryptsetup --key-file=-.
//
// Needs: keymaster64 resident, qseecom-supplicant (with the time listener)
// running, and CONFIGURE done this boot. unwrap re-runs UPGRADE_KEY itself if
// the stored blob's stamped OS version has gone stale (e.g. after an update).
//
// Wire protocol: see km-aes-roundtrip-test.c / km-cbc-roundtrip-test.c.
// SAFETY: only GENERATE/UPGRADE/BEGIN/FINISH; no provisioning, no ROT.
//
// Build: cc -O2 -Wall -o km-wrap km-wrap.c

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

#define KM_GENERATE 0x108u
#define KM_BEGIN 0x10fu
#define KM_FINISH 0x112u
#define KM_UPGRADE 0x114u

#define KM_TAG_PURPOSE 0x20000001u
#define KM_TAG_ALGORITHM 0x10000002u
#define KM_TAG_KEY_SIZE 0x30000003u
#define KM_TAG_BLOCK_MODE 0x20000004u
#define KM_TAG_PADDING 0x20000006u
#define KM_TAG_NONCE 0x900003E9u
#define KM_TAG_CALLER_NONCE 0x70000007u
#define KM_TAG_NO_AUTH_REQUIRED 0x700001F7u
#define KM_TAG_OS_VERSION 0x300002C1u
#define KM_TAG_OS_PATCHLEVEL 0x300002C2u

#define KM_ALGORITHM_AES 32
#define KM_MODE_CBC 2
#define KM_PAD_NONE 1
#define KM_PURPOSE_ENCRYPT 0
#define KM_PURPOSE_DECRYPT 1

#define OS_VERSION 130000u
#define OS_PATCHLEVEL 202602u

#define KM_ERROR_KEY_REQUIRES_UPGRADE -62
#define IOFAIL -1000

#define RSP_CAP 8192
#define MAX_BLOB 2048
#define SECRET_LEN 32 // two AES blocks, PADDING_NONE
#define IV_LEN 16
#define WRAP_MAGIC 0x31574d4bu // "KMW1"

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

static int km_cmd(int tee, uint32_t session, const uint8_t *req, size_t reqlen,
		  uint8_t *out, size_t outcap)
{
	void *rq, *rs;
	uint32_t rqid, rsid;
	int rqfd = shm_alloc(tee, reqlen, &rq, &rqid);
	int rsfd = shm_alloc(tee, outcap, &rs, &rsid);
	if (rqfd < 0 || rsfd < 0) {
		perror("shm_alloc(req/rsp)");
		return IOFAIL;
	}
	memcpy(rq, req, reqlen);
	memset(rs, 0, outcap);

	struct tee_ioctl_invoke_arg *arg =
		calloc(1, sizeof(*arg) + 2 * sizeof(struct tee_ioctl_param));
	arg->func = 0;
	arg->session = session;
	arg->num_params = 2;
	arg->params[0].attr = TEE_IOCTL_PARAM_ATTR_TYPE_MEMREF_INPUT;
	arg->params[0].a = 0;
	arg->params[0].b = reqlen;
	arg->params[0].c = rqid;
	arg->params[1].attr = TEE_IOCTL_PARAM_ATTR_TYPE_MEMREF_OUTPUT;
	arg->params[1].a = 0;
	arg->params[1].b = outcap;
	arg->params[1].c = rsid;

	struct tee_ioctl_buf_data data = {
		.buf_ptr = (uintptr_t)arg,
		.buf_len = sizeof(*arg) + 2 * sizeof(struct tee_ioctl_param),
	};
	int ret = ioctl(tee, TEE_IOC_INVOKE, &data);
	int32_t err = IOFAIL;
	if (ret < 0)
		perror("TEE_IOC_INVOKE");
	else {
		memcpy(out, rs, outcap);
		memcpy(&err, rs, sizeof(err));
	}
	free(arg);
	munmap(rq, reqlen);
	munmap(rs, outcap);
	close(rqfd);
	close(rsfd);
	return ret < 0 ? IOFAIL : err;
}

static size_t put_u32(uint8_t *b, size_t n, uint32_t v)
{
	b[n++] = v; b[n++] = v >> 8; b[n++] = v >> 16; b[n++] = v >> 24;
	return n;
}
static size_t put_u64(uint8_t *b, size_t n, uint64_t v)
{
	for (int i = 0; i < 8; i++)
		b[n++] = v >> (8 * i);
	return n;
}
static size_t put_param(uint8_t *b, size_t n, uint32_t tag, uint32_t value)
{
	n = put_u32(b, n, tag);
	n = put_u32(b, n, value);
	n = put_u32(b, n, 0);
	return n;
}
static uint32_t le32(const uint8_t *b) { return b[0] | b[1] << 8 | b[2] << 16 | (uint32_t)b[3] << 24; }
static uint64_t le64(const uint8_t *b)
{
	uint64_t v = 0;
	for (int i = 0; i < 8; i++)
		v |= (uint64_t)b[i] << (8 * i);
	return v;
}
static int take_blob(const uint8_t *resp, uint8_t *dst, uint32_t *len)
{
	uint32_t off = le32(resp + 8), l = le32(resp + 12);
	if (l == 0 || l > MAX_BLOB || off + l > RSP_CAP)
		return -1;
	memcpy(dst, resp + off, l);
	*len = l;
	return 0;
}

static int km_generate(int tee, uint32_t s, uint8_t *blob, uint32_t *blen)
{
	uint8_t req[256], resp[RSP_CAP];
	size_t n = 0;
	n = put_u32(req, n, KM_GENERATE);
	n = put_u32(req, n, 12);
	n = put_u32(req, n, 10);
	n = put_param(req, n, KM_TAG_ALGORITHM, KM_ALGORITHM_AES);
	n = put_param(req, n, KM_TAG_KEY_SIZE, 256);
	n = put_param(req, n, KM_TAG_BLOCK_MODE, KM_MODE_CBC);
	n = put_param(req, n, KM_TAG_PADDING, KM_PAD_NONE);
	n = put_param(req, n, KM_TAG_PURPOSE, KM_PURPOSE_ENCRYPT);
	n = put_param(req, n, KM_TAG_PURPOSE, KM_PURPOSE_DECRYPT);
	n = put_param(req, n, KM_TAG_NO_AUTH_REQUIRED, 1);
	n = put_param(req, n, KM_TAG_CALLER_NONCE, 1);
	n = put_param(req, n, KM_TAG_OS_VERSION, OS_VERSION);
	n = put_param(req, n, KM_TAG_OS_PATCHLEVEL, OS_PATCHLEVEL);
	int err = km_cmd(tee, s, req, n, resp, RSP_CAP);
	if (err != 0)
		return err;
	return take_blob(resp, blob, blen) ? IOFAIL : 0;
}

static int km_upgrade(int tee, uint32_t s, uint8_t *blob, uint32_t *blen)
{
	uint8_t req[MAX_BLOB + 128], resp[RSP_CAP];
	size_t n = 0;
	n = put_u32(req, n, KM_UPGRADE);
	n = put_u32(req, n, 20);
	n = put_u32(req, n, *blen);
	n = put_u32(req, n, 20 + *blen);
	n = put_u32(req, n, 2);
	memcpy(req + 20, blob, *blen);
	n = 20 + *blen;
	n = put_param(req, n, KM_TAG_OS_VERSION, OS_VERSION);
	n = put_param(req, n, KM_TAG_OS_PATCHLEVEL, OS_PATCHLEVEL);
	int err = km_cmd(tee, s, req, n, resp, RSP_CAP);
	if (err != 0)
		return err;
	return take_blob(resp, blob, blen) ? IOFAIL : 0;
}

static int km_begin_cbc(int tee, uint32_t s, uint32_t purpose,
			const uint8_t *blob, uint32_t blen,
			const uint8_t *iv, uint64_t *handle)
{
	uint8_t req[MAX_BLOB + 256], resp[RSP_CAP];
	uint32_t params_off = 24 + blen;
	size_t n = 0;
	n = put_u32(req, n, KM_BEGIN);
	n = put_u32(req, n, purpose);
	n = put_u32(req, n, 24);
	n = put_u32(req, n, blen);
	n = put_u32(req, n, params_off);
	n = put_u32(req, n, 3);
	memcpy(req + 24, blob, blen);
	size_t p = params_off;
	p = put_param(req, p, KM_TAG_BLOCK_MODE, KM_MODE_CBC);
	p = put_param(req, p, KM_TAG_PADDING, KM_PAD_NONE);
	p = put_u32(req, p, KM_TAG_NONCE);
	p = put_u32(req, p, 36);
	p = put_u32(req, p, IV_LEN);
	memcpy(req + params_off + 36, iv, IV_LEN);
	n = params_off + 36 + IV_LEN;
	int err = km_cmd(tee, s, req, n, resp, RSP_CAP);
	if (err != 0)
		return err;
	*handle = le64(resp + 8);
	return 0;
}

static int km_finish(int tee, uint32_t s, uint64_t handle,
		     const uint8_t *in, uint32_t inlen, uint8_t *out, uint32_t *outlen)
{
	uint8_t req[256], resp[RSP_CAP];
	size_t n = 0;
	n = put_u32(req, n, KM_FINISH);
	n = put_u64(req, n, handle);
	n = put_u32(req, n, 0);
	n = put_u32(req, n, 0);
	n = put_u32(req, n, 36);
	n = put_u32(req, n, inlen);
	n = put_u32(req, n, 0);
	n = put_u32(req, n, 0);
	memcpy(req + 36, in, inlen);
	n = 36 + inlen;
	int err = km_cmd(tee, s, req, n, resp, RSP_CAP);
	if (err != 0)
		return err;
	uint32_t off = le32(resp + 8), l = le32(resp + 12);
	if (l > *outlen || off + l > RSP_CAP)
		return IOFAIL;
	memcpy(out, resp + off, l);
	*outlen = l;
	return 0;
}

static int km_cbc(int tee, uint32_t s, uint32_t purpose, uint8_t *blob,
		  uint32_t *blen, const uint8_t *iv, const uint8_t *in,
		  uint32_t inlen, uint8_t *out, uint32_t *outlen)
{
	uint64_t h;
	int err = km_begin_cbc(tee, s, purpose, blob, *blen, iv, &h);
	if (err == KM_ERROR_KEY_REQUIRES_UPGRADE) {
		fprintf(stderr, "km-wrap: blob stale, running UPGRADE_KEY\n");
		err = km_upgrade(tee, s, blob, blen);
		if (err)
			return err;
		err = km_begin_cbc(tee, s, purpose, blob, *blen, iv, &h);
	}
	if (err)
		return err;
	return km_finish(tee, s, h, in, inlen, out, outlen);
}

static int fill_random(uint8_t *b, size_t n)
{
	int fd = open("/dev/urandom", O_RDONLY);
	if (fd < 0)
		return -1;
	size_t got = 0;
	while (got < n) {
		ssize_t r = read(fd, b + got, n - got);
		if (r <= 0) {
			close(fd);
			return -1;
		}
		got += r;
	}
	close(fd);
	return 0;
}

static int write_all(int fd, const void *buf, size_t n)
{
	const uint8_t *p = buf;
	while (n) {
		ssize_t w = write(fd, p, n);
		if (w <= 0)
			return -1;
		p += w;
		n -= w;
	}
	return 0;
}

int main(int argc, char **argv)
{
	if (argc != 3 || (strcmp(argv[1], "wrap") && strcmp(argv[1], "unwrap"))) {
		fprintf(stderr, "usage: %s wrap|unwrap <wrapfile>\n", argv[0]);
		return 2;
	}
	int wrapping = !strcmp(argv[1], "wrap");
	const char *path = argv[2];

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
	uint32_t s;
	if (open_session(tee, &s) < 0)
		return 1;

	uint8_t blob[MAX_BLOB];
	uint32_t blen = 0;
	uint8_t iv[IV_LEN], secret[SECRET_LEN], ct[SECRET_LEN];
	int err, rc = 1;

	if (wrapping) {
		if (fill_random(secret, SECRET_LEN) || fill_random(iv, IV_LEN)) {
			fprintf(stderr, "km-wrap: /dev/urandom failed\n");
			goto out;
		}
		if ((err = km_generate(tee, s, blob, &blen))) {
			fprintf(stderr, "km-wrap: GENERATE failed: %d\n", err);
			goto out;
		}
		if ((err = km_upgrade(tee, s, blob, &blen))) {
			fprintf(stderr, "km-wrap: UPGRADE failed: %d\n", err);
			goto out;
		}
		uint32_t outlen = SECRET_LEN;
		if ((err = km_cbc(tee, s, KM_PURPOSE_ENCRYPT, blob, &blen, iv,
				  secret, SECRET_LEN, ct, &outlen)) || outlen != SECRET_LEN) {
			fprintf(stderr, "km-wrap: ENCRYPT failed: %d\n", err);
			goto out;
		}
		// Write wrapfile: magic, blob_len, iv_len, ct_len, blob, iv, ct.
		uint8_t hdr[16];
		size_t hn = 0;
		hn = put_u32(hdr, hn, WRAP_MAGIC);
		hn = put_u32(hdr, hn, blen);
		hn = put_u32(hdr, hn, IV_LEN);
		hn = put_u32(hdr, hn, SECRET_LEN);
		int f = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
		if (f < 0) {
			perror(path);
			goto out;
		}
		if (write_all(f, hdr, hn) || write_all(f, blob, blen) ||
		    write_all(f, iv, IV_LEN) || write_all(f, ct, SECRET_LEN)) {
			perror("write wrapfile");
			close(f);
			goto out;
		}
		close(f);
		fprintf(stderr, "km-wrap: wrote %s (blob %u bytes); key on stdout (%d bytes)\n",
			path, blen, SECRET_LEN);
		if (write_all(1, secret, SECRET_LEN)) {
			perror("write stdout");
			goto out;
		}
		rc = 0;
	} else {
		int f = open(path, O_RDONLY);
		if (f < 0) {
			perror(path);
			goto out;
		}
		uint8_t hdr[16];
		if (read(f, hdr, 16) != 16 || le32(hdr) != WRAP_MAGIC) {
			fprintf(stderr, "km-wrap: bad wrapfile header\n");
			close(f);
			goto out;
		}
		blen = le32(hdr + 4);
		uint32_t ivl = le32(hdr + 8), ctl = le32(hdr + 12);
		if (blen == 0 || blen > MAX_BLOB || ivl != IV_LEN || ctl != SECRET_LEN) {
			fprintf(stderr, "km-wrap: bad wrapfile sizes (blob=%u iv=%u ct=%u)\n",
				blen, ivl, ctl);
			close(f);
			goto out;
		}
		if (read(f, blob, blen) != (ssize_t)blen || read(f, iv, IV_LEN) != IV_LEN ||
		    read(f, ct, SECRET_LEN) != SECRET_LEN) {
			fprintf(stderr, "km-wrap: short wrapfile\n");
			close(f);
			goto out;
		}
		close(f);
		uint32_t outlen = SECRET_LEN;
		if ((err = km_cbc(tee, s, KM_PURPOSE_DECRYPT, blob, &blen, iv,
				  ct, SECRET_LEN, secret, &outlen)) || outlen != SECRET_LEN) {
			fprintf(stderr, "km-wrap: DECRYPT failed: %d\n", err);
			goto out;
		}
		if (write_all(1, secret, SECRET_LEN)) {
			perror("write stdout");
			goto out;
		}
		rc = 0;
	}

out:
	// Don't leave the key in this process's memory.
	memset(secret, 0, sizeof(secret));
	struct tee_ioctl_close_session_arg close_arg = { .session = s };
	ioctl(tee, TEE_IOC_CLOSE_SESSION, &close_arg);
	close(tee);
	return rc;
}
