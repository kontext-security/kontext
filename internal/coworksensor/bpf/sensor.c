//go:build ignore

#include "bpf_minimal.h"

char __license[] SEC("license") = "Dual MIT/GPL";

#define EVENT_KIND_EXEC    1
#define EVENT_KIND_CONNECT 2

#define TASK_COMM_LEN    16
#define MAX_FILENAME_LEN 256
#define MAX_ARGV_BYTES   16384
#define MAX_ARGV_MASK    (MAX_ARGV_BYTES - 1)

/* Key 0 holds the sensor's own TGID so its own traffic never triggers events. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} config_map SEC(".maps");

/* Key 0 counts ringbuf reserve failures (dropped events) in-kernel. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} stats_map SEC(".maps");

/* 4 MiB ring buffer: ~240 max-size exec events or ~65,000 connect events. */
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 4 * 1024 * 1024);
} events SEC(".maps");

struct exec_event {
	__u32 kind;
	__u32 pid;
	__u32 ppid;
	__u32 uid;
	__u32 argv_len;
	__u8 truncated;
	__u8 _pad[3];
	char comm[TASK_COMM_LEN];
	char filename[MAX_FILENAME_LEN];
	char argv[MAX_ARGV_BYTES];
};

struct connect_event {
	__u32 kind;
	__u32 pid;
	__u32 ppid;
	__u32 uid;
	__u16 family;
	__be16 port;
	__u8 addr[16];
	char comm[TASK_COMM_LEN];
	__u8 _pad[4];
};

static __always_inline int is_self_pid(__u32 tgid) {
	__u32 key = 0;
	__u32 *self_pid = bpf_map_lookup_elem(&config_map, &key);
	if (self_pid && *self_pid != 0 && tgid == *self_pid) {
		return 1;
	}
	return 0;
}

static __always_inline void record_drop(void) {
	__u32 key = 0;
	__u64 *drops = bpf_map_lookup_elem(&stats_map, &key);
	if (drops) {
		__sync_fetch_and_add(drops, 1);
	}
}

static __always_inline __u32 read_ppid(struct task_struct *task) {
	struct task_struct *parent = NULL;
	__u32 ppid = 0;
	if (!task) {
		return 0;
	}
	if (bpf_probe_read_kernel(&parent, sizeof(parent), &task->real_parent) == 0 && parent) {
		bpf_probe_read_kernel(&ppid, sizeof(ppid), &parent->tgid);
	}
	return ppid;
}

SEC("raw_tracepoint/sched_process_exec")
int handle_exec(struct bpf_raw_tracepoint_args *ctx) {
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 tgid = (__u32)(pid_tgid >> 32);
	if (is_self_pid(tgid)) {
		return 0;
	}

	struct exec_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
	if (!ev) {
		record_drop();
		return 0;
	}

	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	struct linux_binprm *bprm = (struct linux_binprm *)ctx->args[2];

	ev->kind = EVENT_KIND_EXEC;
	ev->pid = tgid;
	ev->ppid = read_ppid(task);
	ev->uid = (__u32)bpf_get_current_uid_gid();
	ev->argv_len = 0;
	ev->truncated = 0;
	ev->_pad[0] = 0;
	ev->_pad[1] = 0;
	ev->_pad[2] = 0;
	ev->comm[0] = 0;
	ev->filename[0] = 0;

	bpf_get_current_comm(ev->comm, sizeof(ev->comm));

	if (bprm) {
		const char *fname = NULL;
		if (bpf_probe_read_kernel(&fname, sizeof(fname), &bprm->filename) == 0 && fname) {
			bpf_probe_read_kernel_str(ev->filename, sizeof(ev->filename), fname);
		}
	}

	struct mm_struct *mm = NULL;
	unsigned long arg_start = 0;
	unsigned long arg_end = 0;
	if (task && bpf_probe_read_kernel(&mm, sizeof(mm), &task->mm) == 0 && mm) {
		bpf_probe_read_kernel(&arg_start, sizeof(arg_start), &mm->arg_start);
		bpf_probe_read_kernel(&arg_end, sizeof(arg_end), &mm->arg_end);
	}

	if (arg_start != 0 && arg_end > arg_start) {
		__u64 span = arg_end - arg_start;
		if (span >= MAX_ARGV_BYTES) {
			ev->truncated = 1;
			if (bpf_probe_read_user(ev->argv, MAX_ARGV_BYTES, (const void *)arg_start) == 0) {
				ev->argv_len = MAX_ARGV_BYTES;
			}
		} else {
			__u32 to_read = (__u32)span & MAX_ARGV_MASK;
			if (to_read > 0) {
				if (bpf_probe_read_user(ev->argv, to_read, (const void *)arg_start) == 0) {
					ev->argv_len = to_read;
				} else {
					ev->truncated = 1;
				}
			}
		}
	}

	bpf_ringbuf_submit(ev, 0);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_connect")
int handle_connect(struct trace_event_raw_sys_enter *ctx) {
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 tgid = (__u32)(pid_tgid >> 32);
	if (is_self_pid(tgid)) {
		return 0;
	}

	const void *uservaddr = (const void *)ctx->args[1];
	long addrlen = (long)ctx->args[2];
	if (!uservaddr || addrlen < (long)sizeof(struct sockaddr_in_min)) {
		return 0;
	}

	__u16 family = 0;
	if (bpf_probe_read_user(&family, sizeof(family), uservaddr) != 0) {
		return 0;
	}
	if (family != AF_INET && family != AF_INET6) {
		return 0;
	}

	__be16 port = 0;
	__u8 addr[16];
	__builtin_memset(addr, 0, sizeof(addr));

	if (family == AF_INET) {
		struct sockaddr_in_min sa;
		if (bpf_probe_read_user(&sa, sizeof(sa), uservaddr) != 0) {
			return 0;
		}
		if (sa.sin_port == 0 && sa.sin_addr[0] == 0 && sa.sin_addr[1] == 0 &&
		    sa.sin_addr[2] == 0 && sa.sin_addr[3] == 0) {
			return 0;
		}
		port = sa.sin_port;
		__builtin_memcpy(addr, sa.sin_addr, 4);
	} else {
		if (addrlen < (long)sizeof(struct sockaddr_in6_min)) {
			return 0;
		}
		struct sockaddr_in6_min sa6;
		if (bpf_probe_read_user(&sa6, sizeof(sa6), uservaddr) != 0) {
			return 0;
		}
		port = sa6.sin6_port;
		__builtin_memcpy(addr, sa6.sin6_addr, 16);
	}

	struct connect_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
	if (!ev) {
		record_drop();
		return 0;
	}

	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	ev->kind = EVENT_KIND_CONNECT;
	ev->pid = tgid;
	ev->ppid = read_ppid(task);
	ev->uid = (__u32)bpf_get_current_uid_gid();
	ev->family = family;
	ev->port = port;
	__builtin_memcpy(ev->addr, addr, 16);
	ev->comm[0] = 0;
	ev->_pad[0] = 0;
	ev->_pad[1] = 0;
	ev->_pad[2] = 0;
	ev->_pad[3] = 0;
	bpf_get_current_comm(ev->comm, sizeof(ev->comm));

	bpf_ringbuf_submit(ev, 0);
	return 0;
}
