#include <errno.h>
#include <linux/audit.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/syscall.h>

#include "cr_options.h"
#include "pstree.h"
#include "restorer.h"
#include "rst-malloc.h"
#include "seccomp.h"
#include "share-pages.h"
#include "xmalloc.h"

#ifdef CONFIG_X86_64
/*
 * MADV_DONTNEED would reload saved bytes instead of returning zeros. Moving
 * a mapping would invalidate this static address filter, and extending it
 * could expose unrelated bytes or fault beyond EOF. Refuse these requests
 * on image-backed intervals so callers can fall back to new allocations.
 */
#define SHARE_GUARD_MAX	 360
#define SHARE_GUARD_MARK 0x41454e56 /* AENV */
#ifndef MADV_DONTNEED_LOCKED
#define MADV_DONTNEED_LOCKED 24
#endif
#define LOAD_FIELD(field) BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, field))
#define LOAD_HIGH(field)  BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, field) + 4)
#define ALLOW_CALL	  BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)

static const struct sock_filter guard_header[] = {
	BPF_STMT(BPF_JMP | BPF_JA, 0),
	BPF_STMT(BPF_LD | BPF_IMM, SHARE_GUARD_MARK),
	LOAD_FIELD(nr),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_madvise, 2, 0),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_mremap, 5, 0),
	ALLOW_CALL,
	LOAD_FIELD(args[2]),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, MADV_DONTNEED, 2, 0),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, MADV_DONTNEED_LOCKED, 1, 0),
	ALLOW_CALL,
	LOAD_FIELD(arch),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
	ALLOW_CALL,
	/* M[0:1] = addr, M[2:3] = addr + len (high word first). */
	LOAD_HIGH(args[0]),
	BPF_STMT(BPF_ST, 0),
	LOAD_FIELD(args[0]),
	BPF_STMT(BPF_ST, 1),
	LOAD_HIGH(args[1]),
	BPF_STMT(BPF_MISC | BPF_TAX, 0),
	LOAD_FIELD(args[1]),
	BPF_STMT(BPF_ALU | BPF_OR | BPF_X, 0),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 1),
	ALLOW_CALL,
	BPF_STMT(BPF_LD | BPF_MEM, 0),
	BPF_STMT(BPF_ALU | BPF_ADD | BPF_X, 0),
	BPF_STMT(BPF_ST, 2),
	LOAD_FIELD(args[1]),
	BPF_STMT(BPF_MISC | BPF_TAX, 0),
	BPF_STMT(BPF_LD | BPF_MEM, 1),
	BPF_STMT(BPF_ALU | BPF_ADD | BPF_X, 0),
	BPF_STMT(BPF_ST, 3),
	BPF_JUMP(BPF_JMP | BPF_JGE | BPF_X, 0, 3, 0), /* no carry */
	BPF_STMT(BPF_LD | BPF_MEM, 2),
	BPF_STMT(BPF_ALU | BPF_ADD | BPF_K, 1),
	BPF_STMT(BPF_ST, 2),
};

/*
 * The 4.1.1 AgentENV guard only handled madvise. Its range checks and
 * final ALLOW were identical. Recognize the whole program on live upgrades
 * so its old address ranges do not survive a new snapshot.
 */
static const struct sock_filter guard_header_411[] = {
	BPF_STMT(BPF_JMP | BPF_JA, 0),
	BPF_STMT(BPF_LD | BPF_IMM, SHARE_GUARD_MARK),
	LOAD_FIELD(nr),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_madvise, 1, 0),
	ALLOW_CALL,
	LOAD_FIELD(arch),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
	ALLOW_CALL,
	LOAD_FIELD(args[2]),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, MADV_DONTNEED, 2, 0),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, MADV_DONTNEED_LOCKED, 1, 0),
	ALLOW_CALL,
	LOAD_HIGH(args[0]),
	BPF_STMT(BPF_ST, 0),
	LOAD_FIELD(args[0]),
	BPF_STMT(BPF_ST, 1),
	LOAD_HIGH(args[1]),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 4, 0),
	BPF_STMT(BPF_LD | BPF_IMM, 0xffffffff),
	BPF_STMT(BPF_ST, 2),
	BPF_STMT(BPF_ST, 3),
	BPF_STMT(BPF_JMP | BPF_JA, 13),
	LOAD_FIELD(args[1]),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 1),
	ALLOW_CALL,
	BPF_STMT(BPF_MISC | BPF_TAX, 0),
	BPF_STMT(BPF_LD | BPF_MEM, 1),
	BPF_STMT(BPF_ALU | BPF_ADD | BPF_X, 0),
	BPF_STMT(BPF_ST, 3),
	BPF_JUMP(BPF_JMP | BPF_JGE | BPF_X, 0, 3, 0),
	BPF_STMT(BPF_LD | BPF_MEM, 0),
	BPF_STMT(BPF_ALU | BPF_ADD | BPF_K, 1),
	BPF_STMT(BPF_JMP | BPF_JA, 1),
	BPF_STMT(BPF_LD | BPF_MEM, 0),
	BPF_STMT(BPF_ST, 2),
};

static const struct sock_filter guard_allow = ALLOW_CALL;

/* Refuse if addr < end && addr + len > start. */
#define GUARD_RANGE_LEN 11
static void guard_range(struct sock_filter *out, unsigned long start, unsigned long end)
{
	const struct sock_filter range[GUARD_RANGE_LEN] = {
		BPF_STMT(BPF_LD | BPF_MEM, 0),
		BPF_JUMP(BPF_JMP | BPF_JGT | BPF_K, end >> 32, 9, 0),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, end >> 32, 0, 2),
		BPF_STMT(BPF_LD | BPF_MEM, 1),
		BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, (u32)end, 6, 0),
		BPF_STMT(BPF_LD | BPF_MEM, 2),
		BPF_JUMP(BPF_JMP | BPF_JGT | BPF_K, start >> 32, 3, 0),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, start >> 32, 0, 3),
		BPF_STMT(BPF_LD | BPF_MEM, 3),
		BPF_JUMP(BPF_JMP | BPF_JGT | BPF_K, (u32)start, 0, 1),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EINVAL),
	};

	memcpy(out, range, sizeof(range));
}

static int compare_gaps(const void *a, const void *b)
{
	unsigned long x = *(const unsigned long *)a, y = *(const unsigned long *)b;

	return (x > y) - (x < y);
}

/*
 * Runs are already sorted. Join touching runs; when the filter would be
 * too large, cover the fewest additional pages by joining the smallest
 * gaps. Never omit part of an image mapping.
 */
static int guard_reduce(struct share_run *r, unsigned int nr)
{
	unsigned int i, n = 0, k, equal;
	unsigned long *gaps, limit, extra = 0;

	for (i = 0; i < nr; i++) {
		if (n && r[n - 1].end == r[i].start)
			r[n - 1].end = r[i].end;
		else
			r[n++] = r[i];
	}
	if (n <= SHARE_GUARD_MAX)
		return n;

	nr = n;
	k = nr - SHARE_GUARD_MAX;
	gaps = xmalloc((nr - 1) * sizeof(*gaps));
	if (!gaps)
		return -1;
	for (i = 0; i + 1 < nr; i++)
		gaps[i] = r[i + 1].start - r[i].end;
	qsort(gaps, nr - 1, sizeof(*gaps), compare_gaps);
	limit = gaps[k - 1];
	for (equal = 0; equal < k && gaps[k - 1 - equal] == limit; equal++)
		;
	xfree(gaps);
	for (i = n = 1; i < nr; i++) {
		unsigned long gap = r[i].start - r[n - 1].end;

		if (gap < limit || (gap == limit && equal)) {
			if (gap == limit)
				equal--;
			extra += gap / PAGE_SIZE;
			r[n - 1].end = r[i].end;
		} else {
			r[n++] = r[i];
		}
	}
	pr_info("share-pages: guard includes %lu private pages between runs\n", extra);
	return n;
}
#endif

int share_prepare_guard(struct pstree_item *t, struct task_restore_args *ta)
{
#ifdef CONFIG_X86_64
	struct rst_info *ri = rsti(t);
	struct sock_filter *f;
	int i, nr, len;

	ta->share_guard.len = 0;
	if (!opts.share_pages_guard || !ri->nr_share_runs)
		return 0;

	nr = guard_reduce(ri->share_runs, ri->nr_share_runs);
	if (nr < 0)
		return -1;
	len = ARRAY_SIZE(guard_header) + nr * GUARD_RANGE_LEN + 1;
	if (len > BPF_MAXINSNS)
		return -1;
	ta->share_guard.filter = (void *)rst_mem_align_cpos(RM_PRIVATE);
	f = rst_mem_alloc(len * sizeof(*f), RM_PRIVATE);
	if (!f)
		return -1;
	memcpy(f, guard_header, sizeof(guard_header));
	f += ARRAY_SIZE(guard_header);
	for (i = 0; i < nr; i++, f += GUARD_RANGE_LEN)
		guard_range(f, ri->share_runs[i].start, ri->share_runs[i].end);
	*f = guard_allow;
	ta->share_guard.len = len;
	pr_info("share-pages: guarding %d ranges against MADV_DONTNEED and mremap\n", nr);
#else
	ta->share_guard.len = 0;
#endif
	return 0;
}

/*
 * Only omit a guard generated by this implementation. Match every
 * instruction, including each range, before rebuilding it on restore.
 */
bool share_is_guard(const struct sock_filter *f, unsigned int len)
{
#ifdef CONFIG_X86_64
	unsigned int head;
	unsigned long prev = 0;

	if (len > ARRAY_SIZE(guard_header) && !memcmp(f, guard_header, sizeof(guard_header)))
		head = ARRAY_SIZE(guard_header);
	else if (len > ARRAY_SIZE(guard_header_411) && !memcmp(f, guard_header_411, sizeof(guard_header_411)))
		head = ARRAY_SIZE(guard_header_411);
	else
		return false;

	if (len <= head + 1 || (len - head - 1) % GUARD_RANGE_LEN ||
	    (len - head - 1) / GUARD_RANGE_LEN > SHARE_GUARD_MAX ||
	    memcmp(&f[len - 1], &guard_allow, sizeof(guard_allow)))
		return false;

	for (f += head, len -= head; len > 1; f += GUARD_RANGE_LEN, len -= GUARD_RANGE_LEN) {
		struct sock_filter range[GUARD_RANGE_LEN];
		unsigned long start = ((unsigned long)f[6].k << 32) | f[9].k;
		unsigned long end = ((unsigned long)f[1].k << 32) | f[4].k;

		if (start < prev || start >= end || (start | end) % PAGE_SIZE)
			return false;
		guard_range(range, start, end);
		if (memcmp(f, range, sizeof(range)))
			return false;
		prev = end;
	}
	return true;
#else
	return false;
#endif
}
