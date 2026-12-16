#ifndef __CR_SHARE_PAGES_H__
#define __CR_SHARE_PAGES_H__

#include "pagemap.h"

struct pstree_item;
struct task_restore_args;
struct vma_area;
struct vm_area_list;

struct share_state {
	struct page_read *root;
	unsigned long base_start, base_end;
	unsigned long scan_to, top_end;
	bool lazy;
	unsigned int mapped, overlaid, read, upper_mapped, upper_runs, punched;
	unsigned int overlay_runs[4], overlay_pages[4];
};

bool can_share_vma(struct pstree_item *t, struct vma_area *vma);
void share_join_vmas(struct pstree_item *t, struct vm_area_list *vmas);
int share_restore_pages(struct pstree_item *t, struct vma_area *vma, struct page_read *pr,
			unsigned long va, unsigned long nr, void *p, struct share_state *s);
int share_prepare_guard(struct pstree_item *t, struct task_restore_args *ta);

#endif
