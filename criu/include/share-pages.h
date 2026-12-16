#ifndef __CR_SHARE_PAGES_H__
#define __CR_SHARE_PAGES_H__

#include <sys/stat.h>

#include "int.h"
#include "pagemap.h"

struct pstree_item;
struct task_restore_args;
struct vma_area;
struct vm_area_list;
struct proc_pid_stat;
struct page_pipe;
struct sock_filter;

struct share_dump {
	struct page_read *parent;
	struct stat last_st;
	int last_fd;
	unsigned long fill_bytes;
};

int share_dump_open(struct share_dump *d, struct pstree_item *item);
void share_dump_close(struct share_dump *d);
bool share_parent_has(struct share_dump *d, unsigned long va);
unsigned int share_gap_type(struct share_dump *d, unsigned long va, unsigned long end);
int generate_share_iovs(struct share_dump *d, int fd, struct vma_area *vma, struct page_pipe *pp, u64 *va,
			bool trusted);
int share_stamp_load(void);
int share_stamp_dumped(void);
int share_stamp_restored(void);
bool share_task_trusted(struct pstree_item *item, struct proc_pid_stat *stat);
bool share_is_guard(const struct sock_filter *f, unsigned int len);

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
