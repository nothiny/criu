#include <dirent.h>
#include <limits.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "int.h"
#include "cr_options.h"
#include "crtools.h"
#include "image.h"
#include "imgset.h"
#include "pagemap.h"
#include "protobuf.h"
#include "servicefd.h"
#include "images/pagemap.pb-c.h"

/* Pages read and written at once. */
#define MERGE_CHUNK_PAGES 256

/* The pagemap entry being written: runs of one kind are joined into it. */
struct merge_entry {
	unsigned long vaddr;
	unsigned long nr_pages;
	unsigned int flags;
};

static int merge_flush(struct cr_img *pmi, struct merge_entry *me)
{
	PagemapEntry pe = PAGEMAP_ENTRY__INIT;

	if (!me->nr_pages)
		return 0;
	pe.vaddr = me->vaddr;
	/* Keep small ranges readable by CRIU 4.1.1. */
	if (me->nr_pages <= UINT32_MAX)
		pe.compat_nr_pages = me->nr_pages;
	else {
		pe.has_nr_pages = true;
		pe.nr_pages = me->nr_pages;
	}
	pe.has_flags = true;
	pe.flags = me->flags;
	me->nr_pages = 0;
	return pb_write_one(pmi, &pe, PB_PAGEMAP);
}

static int merge_add(struct cr_img *pmi, struct merge_entry *me, unsigned long va, unsigned long n, unsigned int flags)
{
	if (me->nr_pages && me->flags == flags && me->vaddr + me->nr_pages * PAGE_SIZE == va) {
		me->nr_pages += n;
		return 0;
	}
	if (merge_flush(pmi, me))
		return -1;
	me->vaddr = va;
	me->nr_pages = n;
	me->flags = flags;
	return 0;
}

/*
 * Writes into dfd the pagemap img_id of the dump at pfd, and its pages,
 * resolving every page through the dump's parent chain: every entry is
 * present, with the newest copy of its pages. With --keep-root, a run of
 * pages whose newest copy is the chain root's is an in-parent entry
 * instead, for a dump whose parent is that root: what is copied is only
 * what the levels above the root wrote.
 */
static int merge_one_pagemap(int pfd, int dfd, unsigned long img_id, int pr_flags, int fd_type)
{
	struct cr_img *pmi = NULL, *pi = NULL;
	struct merge_entry me = {};
	struct page_read pr, *root;
	unsigned long pages = 0, kept = 0, used = 0;
	u32 pages_id;
	char *buf = NULL;
	int ret;

	ret = open_page_read_at(pfd, img_id, &pr, pr_flags);
	if (ret <= 0) {
		pr_err("merge-images: no pagemap %lu\n", img_id);
		return -1;
	}

	ret = -1;
	root = page_read_root(&pr);
	/* A task created after the root has no pages to leave there. */
	if (root->missing_parent_pagemap)
		root = NULL;
	buf = xmalloc(MERGE_CHUNK_PAGES * PAGE_SIZE);
	if (!buf)
		goto out;
	pmi = open_image_at(dfd, fd_type, O_DUMP | O_EXCL, img_id);
	if (!pmi)
		goto out;
	pi = open_pages_image_at(dfd, O_DUMP | O_EXCL, pmi, &pages_id);
	if (!pi)
		goto out;

	while (1) {
		unsigned long va, left;
		int adv = pr.advance(&pr);

		if (adv < 0)
			goto out;
		if (adv == 0)
			break;

		va = pr.pe->vaddr;
		left = pr.pe->nr_pages;
		while (left) {
			unsigned long n = min_t(unsigned long, left, MERGE_CHUNK_PAGES - used);
			struct page_read *src = page_read_source(&pr, va, &n);

			if (!src) {
				pr_err("merge-images: missing pages at %lx in pagemap %lu\n", va, img_id);
				goto out;
			}
			if (opts.merge_keep_root && src == root) {
				if (merge_add(pmi, &me, va, n, PE_PARENT))
					goto out;
				pr.skip_pages(&pr, n * PAGE_SIZE);
				va += n * PAGE_SIZE;
				left -= n;
				kept += n;
				continue;
			}
			if (merge_add(pmi, &me, va, n, PE_PRESENT))
				goto out;

			/*
			 * Pack present pages in output order across pagemap
			 * entries. Each input can now combine consecutive reads
			 * even when the destinations are interleaved.
			 */
			if (page_read_queue_extent(&pr, src, n, buf + used * PAGE_SIZE) < 0)
				goto out;
			used += n;
			if (used == MERGE_CHUNK_PAGES) {
				if (pr.sync(&pr) || write_img_buf(pi, buf, used * PAGE_SIZE))
					goto out;
				used = 0;
			}
			va += n * PAGE_SIZE;
			left -= n;
			pages += n;
		}
	}
	if (used && (pr.sync(&pr) || write_img_buf(pi, buf, used * PAGE_SIZE)))
		goto out;
	if (merge_flush(pmi, &me))
		goto out;

	pr_info("merge-images: pagemap %lu: %lu pages into pages-%u.img, %lu left in the root\n", img_id, pages,
		pages_id, kept);
	ret = 0;
out:
	if (ret)
		page_read_discard_async(&pr);
	if (pi)
		close_image(pi);
	if (pmi)
		close_image(pmi);
	xfree(buf);
	pr.close(&pr);
	return ret;
}

/*
 * criu merge-images -D DIR
 *
 * DIR holds only a "parent" link to a dump. Writes into DIR a dump with the
 * same contents and no parent: each pagemap of the dump with the newest copy
 * of every page from the dump's chain, and the dump's other files hard
 * linked from it. Removes the link last, so a DIR that still has it is
 * incomplete. With --keep-root, the pages the chain root holds are left to
 * it: the caller then links DIR/parent to (a copy of) that root.
 */
int cr_merge_images(void)
{
	int dfd = get_service_fd(IMG_FD_OFF), pfd, ret = -1;
	struct dirent *ent;
	struct stat st;
	DIR *dir;

	if (opts.auto_dedup) {
		pr_err("merge-images: --auto-dedup would modify the input chain\n");
		return -1;
	}
	if (opts.image_io_mode == IMAGE_IO_DIRECT || opts.lazy_pages || opts.use_page_server) {
		pr_err("merge-images requires local buffered images\n");
		return -1;
	}
	if (fstatat(dfd, CR_PARENT_LINK, &st, AT_SYMLINK_NOFOLLOW) || !S_ISLNK(st.st_mode)) {
		pr_err("merge-images: %s has no parent link\n", opts.imgs_dir);
		return -1;
	}
	if (open_parent(dfd, &pfd) || pfd < 0)
		return -1;
	dir = fdopendir(pfd);
	if (!dir) {
		pr_perror("merge-images: read the parent");
		close(pfd);
		return -1;
	}
	if (opts.merge_keep_root && fstatat(pfd, CR_PARENT_LINK, &st, 0)) {
		pr_err("merge-images: --keep-root requires a chain with a parent\n");
		goto out;
	}

	/* Iterate the input directory only. All outputs must be new files. */
	for (;;) {
		unsigned long img_id;
		int len = 0;
		const char *name;

		errno = 0;
		ent = readdir(dir);
		if (!ent) {
			if (errno) {
				pr_perror("merge-images: readdir");
				goto out;
			}
			break;
		}
		name = ent->d_name;
		if (name[0] == '.' || !strcmp(name, CR_PARENT_LINK) || !strncmp(name, "pages-", 6))
			continue;
		if (fstatat(pfd, name, &st, AT_SYMLINK_NOFOLLOW)) {
			pr_perror("merge-images: stat %s", name);
			goto out;
		}
		if (!S_ISREG(st.st_mode))
			continue;
		if (sscanf(name, "pagemap-%lu.img%n", &img_id, &len) == 1 && len && !name[len]) {
			if (merge_one_pagemap(pfd, dfd, img_id, PR_TASK, CR_FD_PAGEMAP))
				goto out;
		} else if (sscanf(name, "pagemap-shmem-%lu.img%n", &img_id, &len) == 1 && len && !name[len]) {
			if (merge_one_pagemap(pfd, dfd, img_id, PR_SHMEM, CR_FD_SHMEM_PAGEMAP))
				goto out;
		} else if (linkat(pfd, name, dfd, name, 0)) {
			pr_perror("merge-images: link %s", name);
			goto out;
		}
	}
	/* Closing a buffered pagemap can report a delayed write error. */
	if (bfd_flush_images())
		goto out;
	if (unlinkat(dfd, CR_PARENT_LINK, 0)) {
		pr_perror("merge-images: remove the parent link");
		goto out;
	}
	ret = 0;
out:
	closedir(dir);
	return ret;
}
