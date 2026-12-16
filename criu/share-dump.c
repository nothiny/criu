#include <errno.h>
#include <fcntl.h>
#include <linux/magic.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/random.h>
#include <sys/vfs.h>
#include <unistd.h>

#include "compression.h"
#include "cr_options.h"
#include "kerndat.h"
#include "mem.h"
#include "page-pipe.h"
#include "pstree.h"
#include "servicefd.h"
#include "share-pages.h"
#include "stats.h"
#include "util.h"
#include "vma.h"
#include "xmalloc.h"

/* Use an independent cursor. Page transfer will verify each hole again. */
int share_dump_open(struct share_dump *d, struct pstree_item *item)
{
	int fd, ret;

	if (open_parent(get_service_fd(IMG_FD_OFF), &fd))
		return -1;
	if (fd < 0)
		return 0;
	d->parent = xmalloc(sizeof(*d->parent));
	if (!d->parent) {
		close(fd);
		return -1;
	}
	ret = open_page_read_at(fd, vpid(item), d->parent, PR_TASK);
	close(fd);
	if (ret <= 0) {
		xfree(d->parent);
		d->parent = NULL;
	}
	return ret < 0 ? -1 : 0;
}

void share_dump_close(struct share_dump *d)
{
	if (d->parent) {
		d->parent->close(d->parent);
		xfree(d->parent);
	}
}

static struct page_read *share_parent_page(struct share_dump *d, unsigned long va)
{
	unsigned long nr = 1;

	if (!d->parent || d->parent->seek_pagemap(d->parent, va) <= 0)
		return NULL;
	return page_read_source(d->parent, va, &nr);
}

bool share_parent_has(struct share_dump *d, unsigned long va)
{
	return share_parent_page(d, va) != NULL;
}

/*
 * The live gap is zero. Inherit it only if the underlying parent payload
 * is provably sparse, even when a newer level points at an older image.
 * Leave a gap unmapped if the parent may contain data (e.g. after discard).
 */
unsigned int share_gap_type(struct share_dump *d, unsigned long va, unsigned long end)
{
	if (!d->parent)
		return PP_HOLE_ZERO;
	while (va < end) {
		unsigned long nr = (end - va) / PAGE_SIZE;
		struct page_read *src;
		struct statfs fs;
		struct stat st;
		off_t data, to;
		int fd;

		if (d->parent->seek_pagemap(d->parent, va) <= 0)
			return PP_HOLE_ZERO;
		src = page_read_source(d->parent, va, &nr);
		if (!src || src->pe->blocks)
			return 0;
		fd = img_raw_fd(src->pi);
		to = src->pi_off + nr * PAGE_SIZE;
		if (fstatfs(fd, &fs) || fs.f_type == FUSE_SUPER_MAGIC || fstat(fd, &st) || st.st_size < to)
			return 0;
		data = lseek(fd, src->pi_off, SEEK_DATA);
		if (data < 0 ? errno != ENXIO : data < to)
			return 0;
		va += nr * PAGE_SIZE;
	}
	return PP_HOLE_PARENT;
}

/*
 * Without a matching stamp, a clean file-backed page can still be inherited
 * when its exact image, offset and virtual address agree. The same path may
 * now refer to a different image after compaction, so compare inode identity.
 */
static bool same_page(struct share_dump *d, struct vma_area *vma, struct page_read *src, unsigned long va)
{
	int fd;

	if (src->pe->blocks || src->pi_off != vma->share_pgoff + (va - vma->e->start))
		return false;
	fd = img_raw_fd(src->pi);
	if (fd != d->last_fd) {
		if (fstat(fd, &d->last_st))
			return false;
		d->last_fd = fd;
	}
	return d->last_st.st_dev == vma->share_dev && d->last_st.st_ino == vma->share_ino;
}

/*
 * Unlike a normal anonymous VMA, an absent PTE still has checkpoint data.
 * Read the full pagemap including absent, COW and swapped pages. A copied
 * page can be omitted only if change tracking and parent coverage agree.
 */
int generate_share_iovs(struct share_dump *d, int fd, struct vma_area *vma, struct page_pipe *pp, u64 *pvaddr,
			bool trusted)
{
	unsigned long written = 0, holes = 0, va = *pvaddr;
	u64 map[512];
	int ret = 0;

	if (opts.compress_mode == COMPRESS_BLOCK && va == vma->e->start)
		pp->break_iov = true;
	while (va < vma->e->end) {
		unsigned long n = min_t(unsigned long, (vma->e->end - va) / PAGE_SIZE, ARRAY_SIZE(map)), i;
		ssize_t r = pread(fd, map, n * sizeof(*map), PAGEMAP_PFN_OFF(va));

		if (r != n * sizeof(*map)) {
			pr_err("share-pages: short pagemap read at %#lx: %zd\n", va, r);
			return -1;
		}
		for (i = 0; i < n; i++, va += PAGE_SIZE) {
			u64 pme = map[i];
			bool copied = (pme & PME_SWAP) || ((pme & PME_PRESENT) && !(pme & PME_FILE));
			bool clean = trusted && !(pme & PME_SOFT_DIRTY);
			struct page_read *src;

			if (pme & PME_GUARD_REGION)
				continue;
			src = (clean || !copied) ? share_parent_page(d, va) : NULL;
			if (src && (clean || same_page(d, vma, src, va))) {
				ret = page_pipe_add_hole(pp, va, PP_HOLE_PARENT);
				if (!ret)
					holes++;
			} else {
				ret = page_pipe_add_page(pp, va, 0);
				if (!ret)
					written++;
			}
			if (ret)
				goto out;
		}
	}
out:
	*pvaddr = va;
	cnt_add(CNT_PAGES_SCANNED, holes + written);
	cnt_add(CNT_PAGES_SKIPPED_PARENT, holes);
	cnt_add(CNT_PAGES_WRITTEN, written);
	pr_info("share-pages: %lx-%lx: %lu pages dumped, %lu in the parent\n", (unsigned long)vma->e->start,
		(unsigned long)vma->e->end, written, holes);
	return ret;
}

/*
 * The stamp belongs to one live container. Its first line names the dump
 * the dirty bits refer to. Subsequent lines identify each task by host
 * PID, virtual PID and start time. Consume it before resetting any bits,
 * publish its replacement only while a successful snapshot is still held.
 */
#define SHARE_ID_FILE "share-id"
#define SHARE_ID_LEN  128

static int read_share_id(int dfd, char *id)
{
	ssize_t n;
	int fd = openat(dfd, SHARE_ID_FILE, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);

	if (fd < 0)
		return errno == ENOENT ? 0 : -1;
	n = read(fd, id, SHARE_ID_LEN);
	close(fd);
	if (n <= 0 || n == SHARE_ID_LEN)
		return -1;
	if (id[n - 1] == '\n')
		n--;
	if (!n || memchr(id, '\n', n) || memchr(id, '\0', n))
		return -1;
	id[n] = '\0';
	return 1;
}

static int clear_stamp(void)
{
	if (unlink(opts.share_stamp) && errno != ENOENT) {
		pr_perror("Can't invalidate share stamp %s", opts.share_stamp);
		return -1;
	}
	return 0;
}

int share_stamp_load(void)
{
	char parent[SHARE_ID_LEN], id[SHARE_ID_LEN + 1], line[128];
	int fd, pfd = -1, ret = 0;
	FILE *f;

	if (!opts.share_stamp)
		return 0;
	fd = open(opts.share_stamp, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
	if (fd < 0)
		return errno == ENOENT ? 0 : clear_stamp();
	if (clear_stamp()) {
		close(fd);
		return -1;
	}
	f = fdopen(fd, "r");
	if (!f) {
		close(fd);
		return -1;
	}
	if (!opts.img_parent || !opts.track_mem || !fgets(id, sizeof(id), f) || !strchr(id, '\n'))
		goto out;
	id[strcspn(id, "\n")] = '\0';
	if (open_parent(get_service_fd(IMG_FD_OFF), &pfd)) {
		ret = -1;
		goto out;
	}
	if (pfd < 0 || read_share_id(pfd, parent) != 1 || strcmp(id, parent))
		goto out;
	while (fgets(line, sizeof(line), f)) {
		struct pstree_item *item;
		unsigned long long start;
		int real, virt;

		if (sscanf(line, "%d %d %llu", &real, &virt, &start) != 3 || virt <= 0)
			continue;
		item = pstree_item_by_real(real);
		if (item) {
			dmpi(item)->share_vpid = virt;
			dmpi(item)->share_start = start;
		}
	}
out:
	close_safe(&pfd);
	fclose(f);
	return ret;
}

bool share_task_trusted(struct pstree_item *item, struct proc_pid_stat *stat)
{
	struct proc_pid_stat buf;

	if (!dmpi(item)->share_vpid || dmpi(item)->share_vpid != vpid(item))
		return false;
	if (!stat) {
		if (parse_pid_stat(item->pid->real, &buf))
			return false;
		stat = &buf;
	}
	return dmpi(item)->share_start == stat->start_time;
}

static int write_stamp(const char *id)
{
	struct pstree_item *item;
	char tmp[PATH_MAX];
	int fd, ret = -1;
	FILE *f;

	if (snprintf(tmp, sizeof(tmp), "%s.XXXXXX", opts.share_stamp) >= sizeof(tmp))
		return -1;
	fd = mkstemp(tmp);
	if (fd < 0)
		return -1;
	f = fdopen(fd, "w");
	if (!f) {
		close(fd);
		goto out;
	}
	if (fprintf(f, "%s\n", id) < 0)
		goto out_close;
	for_each_pstree_item(item) {
		struct proc_pid_stat st;

		if (!task_alive(item))
			continue;
		if (parse_pid_stat(item->pid->real, &st) ||
		    fprintf(f, "%d %d %llu\n", item->pid->real, vpid(item), st.start_time) < 0)
			goto out_close;
	}
	ret = 0;
out_close:
	if (fclose(f) || ret || rename(tmp, opts.share_stamp))
		goto out;
	pr_info("share-pages: stamped the tasks against dump %s\n", id);
	return 0;
out:
	unlink(tmp);
	return -1;
}

int share_stamp_restored(void)
{
	struct pstree_item *item;
	char id[SHARE_ID_LEN];
	int ret;

	if (!opts.share_stamp || !opts.share_pages)
		return 0;
	if (clear_stamp())
		return -1;
	if (!kdat.has_dirty_track)
		return 0;
	ret = read_share_id(get_service_fd(IMG_FD_OFF), id);
	if (ret <= 0)
		return ret;
	for_each_pstree_item(item) {
		if (task_alive(item) && do_task_reset_dirty_track(item->pid->real))
			return -1;
	}
	return write_stamp(id);
}

int share_stamp_dumped(void)
{
	char id[SHARE_ID_LEN];
	unsigned char random[16];
	int dfd, fd, i, ret;

	if (!opts.share_stamp || !opts.track_mem)
		return 0;
	dfd = get_service_fd(IMG_FD_OFF);
	ret = read_share_id(dfd, id);
	if (ret < 0)
		return -1;
	if (!ret) {
		if (getrandom(random, sizeof(random), 0) != sizeof(random))
			return -1;
		for (i = 0; i < sizeof(random); i++)
			sprintf(id + i * 2, "%02x", random[i]);
		fd = openat(dfd, SHARE_ID_FILE, O_WRONLY | O_CREAT | O_EXCL, 0644);
		if (fd < 0)
			return -1;
		ret = dprintf(fd, "%s\n", id);
		if (close(fd) || ret != strlen(id) + 1)
			return -1;
	}
	return write_stamp(id);
}
