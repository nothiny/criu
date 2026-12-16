#include <sys/mman.h>
#include <sys/statvfs.h>

#include "cr_options.h"
#include "fs-magic.h"
#include "kerndat.h"
#include "mman.h"
#include "pstree.h"
#include "restorer.h"
#include "share-pages.h"
#include "vma.h"
#include "xmalloc.h"

/* A mapping requires at least one extra VMA and often two. */
#define SHARE_MIN_PAGES 64
#define SHARE_MAX_UPPER 4096
#define SHARE_MAX_PUNCH 16384

/*
 * A child can discard an inherited page to get zeroes. On an image mapping
 * that would expose the saved bytes instead. Leave COW pairs to CRIU.
 */
bool can_share_vma(struct pstree_item *t, struct vma_area *vma)
{
	VmaEntry *e = vma->e;

	return opts.share_pages && list_empty(&t->children) && !vma->pvma &&
	       vma_area_is(vma, VMA_AREA_REGULAR | VMA_ANON_PRIVATE) &&
	       !(e->status & (VMA_AREA_AIORING | VMA_AREA_SHSTK | VMA_AREA_VDSO | VMA_EXT_PLUGIN |
			      VMA_AREA_NOT_ACCOUNTABLE | VMA_AREA_UPROBES)) &&
	       !(e->flags & (MAP_GROWSDOWN | MAP_HUGETLB | MAP_LOCKED | MAP_DROPPABLE)) &&
	       !(e->madv & ((1ULL << MADV_WIPEONFORK) | (1ULL << MADV_HUGEPAGE))) &&
	       vma_area_len(vma) / PAGE_SIZE >= max_t(unsigned long, SHARE_MIN_PAGES, opts.share_pages_min_vma);
}

/* Reassemble the anonymous fragments left by a previous shared restore. */
void share_join_vmas(struct pstree_item *t, struct vm_area_list *vmas)
{
	struct vma_area *vma, *prev = NULL, *next;

	if (!opts.share_pages || !list_empty(&t->children))
		return;

	list_for_each_entry_safe(vma, next, &vmas->h, list) {
		VmaEntry *a = prev ? prev->e : NULL, *b = vma->e;

		if (!a || a->end != b->start || prev->pvma || vma->pvma ||
		    !vma_area_is(vma, VMA_AREA_REGULAR | VMA_ANON_PRIVATE) || a->status != b->status ||
		    (a->status & (VMA_AREA_AIORING | VMA_AREA_SHSTK | VMA_AREA_VDSO | VMA_EXT_PLUGIN |
				  VMA_AREA_NOT_ACCOUNTABLE | VMA_AREA_UPROBES)) ||
		    a->prot != b->prot || a->flags != b->flags || a->has_madv != b->has_madv ||
		    a->madv != b->madv || a->has_fdflags || b->has_fdflags ||
		    (a->flags & (MAP_GROWSDOWN | MAP_HUGETLB))) {
			prev = vma;
			continue;
		}
		a->end = b->end;
		list_del(&vma->list);
		vmas->nr--;
	}
}

/* Runs are emitted in address order, including the gaps between upper layers. */
static int record_run(struct pstree_item *t, unsigned long start, unsigned long end)
{
	struct rst_info *ri = rsti(t);
	unsigned int n = ri->nr_share_runs;

	if (start == end)
		return 0;
	if (!n || !(n & (n - 1))) {
		struct share_run *runs = xrealloc(ri->share_runs, (n ? 2 * n : 1) * sizeof(*runs));

		if (!runs)
			return -1;
		ri->share_runs = runs;
	}
	ri->share_runs[n] = (struct share_run){ start, end };
	ri->nr_share_runs++;
	return 0;
}

static bool on_fuse(struct page_read *pr)
{
	struct statfs st;

	return !pr->pi || fstatfs(img_raw_fd(pr->pi), &st) || st.f_type == FUSE_SUPER_MAGIC;
}

static bool can_map_image(struct vma_area *vma, struct page_read *src)
{
	struct statvfs st;

	if (src->pe->blocks || src->pi_off % PAGE_SIZE)
		return false;
	/* Executable mappings on noexec mounts must use the normal anonymous path. */
	return !(vma->e->prot & PROT_EXEC) ||
	       (!fstatvfs(img_raw_fd(src->pi), &st) && !(st.f_flag & ST_NOEXEC));
}

static int map_image(struct vma_area *vma, struct page_read *src, void *p, unsigned long len)
{
	int flags = MAP_PRIVATE | MAP_FIXED | (vma->e->flags & MAP_NORESERVE);

	/* Fail closed: a failed MAP_FIXED can leave a hole in the reservation. */
	if (mmap(p, len, vma->e->prot | PROT_WRITE, flags, img_raw_fd(src->pi), src->pi_off) != p) {
		pr_perror("share-pages: can't map %lu bytes at image offset %jd", len, (intmax_t)src->pi_off);
		return -1;
	}
	if (opts.share_madv_random)
		madvise(p, len, MADV_RANDOM);
	return 0;
}

/*
 * Map a contiguous root range only where the latest pagemap has coverage.
 * Clean pages will already be in place. Newer pages are read over the
 * mapping, or substituted with their own runs. Seek only to the current
 * address. Look ahead through entries without consuming the root cursor.
 */
static int map_base(struct vma_area *vma, struct page_read *pr, unsigned long va, void *p,
		    struct share_state *s)
{
	struct page_read *root = s->root;
	unsigned long end, top;
	int i;

	if (root->seek_pagemap(root, va) <= 0) {
		s->scan_to = root->pe && root->pe->vaddr > va ?
			min_t(unsigned long, root->pe->vaddr, vma->e->end) : vma->e->end;
		return 0;
	}
	s->scan_to = min_t(unsigned long, root->pe->vaddr + pagemap_len(root->pe), vma->e->end);
	if (!pagemap_present(root->pe) || !can_map_image(vma, root))
		return 0;

	if (va >= s->top_end) {
		top = pr->pe->vaddr + pagemap_len(pr->pe);
		for (i = pr->curr_pme + 1; i < pr->nr_pmes && top < vma->e->end; i++) {
			PagemapEntry *pe = pr->pmes[i];

			if (pe->vaddr != top)
				break;
			top += pagemap_len(pe);
		}
		s->top_end = min_t(unsigned long, top, vma->e->end);
	}
	top = s->top_end;
	end = s->scan_to;
	for (i = root->curr_pme + 1; i < root->nr_pmes && end < top; i++) {
		PagemapEntry *pe = root->pmes[i];

		if (pe->vaddr != end || !pagemap_present(pe) || pe->blocks)
			break;
		end += pagemap_len(pe);
	}
	s->scan_to = min(end, top);
	if (s->scan_to - va < SHARE_MIN_PAGES * PAGE_SIZE)
		return 0;
	if (map_image(vma, root, p, s->scan_to - va))
		return -1;
	s->base_start = va;
	s->base_end = s->scan_to;
	s->mapped += (s->base_end - va) / PAGE_SIZE;
	return 0;
}

/* A write fault on a FUSE-backed base would first fetch data we do not need. */
static int replace_with_anon(struct vma_area *vma, void *p, unsigned long len)
{
	int flags = MAP_PRIVATE | MAP_FIXED | MAP_ANONYMOUS | (vma->e->flags & MAP_NORESERVE);

	if (mmap(p, len, vma->e->prot | PROT_WRITE, flags, -1, 0) != p) {
		pr_perror("share-pages: can't replace lazy image range");
		return -1;
	}
	return 0;
}

int share_restore_pages(struct pstree_item *t, struct vma_area *vma, struct page_read *pr,
			unsigned long va, unsigned long nr, void *p, struct share_state *s)
{
	if (!s->root) {
		s->root = page_read_root(pr);
		s->lazy = s->root != pr && on_fuse(s->root);
	}

	while (nr) {
		unsigned long n = nr, len;
		struct page_read *src;
		bool base, raw, upper, punch;

		if (s->root == pr || (opts.share_root_map && (!s->lazy || opts.share_lazy_root_map))) {
			if (va >= s->scan_to && map_base(vma, pr, va, p, s))
				return -1;
			if (va < s->scan_to)
				n = min(n, (s->scan_to - va) / PAGE_SIZE);
		}

		src = page_read_source(pr, va, &n);
		if (!src || !n) {
			pr_err("share-pages: missing page at %#lx\n", va);
			return -1;
		}
		len = n * PAGE_SIZE;
		base = va < s->base_end;
		raw = can_map_image(vma, src);
		upper = base && src != s->root && opts.share_upper_map && raw && !s->lazy &&
			n >= SHARE_MIN_PAGES && n >= opts.share_upper_map_min &&
			s->upper_runs < SHARE_MAX_UPPER && !on_fuse(src);
		punch = base && src != s->root && s->lazy && s->punched < SHARE_MAX_PUNCH;
		if (upper || punch) {
			/* Leave the replaced interval out of the base run. */
			if (record_run(t, s->base_start, va))
				return -1;
			s->base_start = va + len;
			if (punch) {
				if (replace_with_anon(vma, p, len))
					return -1;
				s->punched++;
			}
		}

		if (base && src == s->root) {
			pr->skip_pages(pr, len);
		} else if (upper || (!base && raw && n >= SHARE_MIN_PAGES)) {
			if (map_image(vma, src, p, len) || record_run(t, va, va + len))
				return -1;
			if (upper) {
				s->upper_mapped += n;
				s->upper_runs++;
			} else {
				s->mapped += n;
			}
			pr->skip_pages(pr, len);
		} else {
			if (page_read_queue_extent(pr, src, n, p))
				return -1;
			if (base) {
				int bucket = (n > 1) + (n >= 16) + (n >= 64);

				s->overlaid += n;
				s->overlay_runs[bucket]++;
				s->overlay_pages[bucket] += n;
			} else {
				s->read += n;
			}
		}
		va += len;
		if (base && va == s->base_end && record_run(t, s->base_start, va))
			return -1;
		p += len;
		nr -= n;
	}
	return 0;
}
