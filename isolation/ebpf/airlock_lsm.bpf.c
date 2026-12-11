// SPDX-License-Identifier: Apache-2.0
// Airlock Kernel Containment eBPF Program (CO-RE)
// Hooks:
//   1. lsm/bprm_check_security: blocks unauthorized shell/binary spawns from contained agent PIDs
//   2. cgroup/connect4: blocks unauthorized outbound IPv4 sockets (exfiltration sink containment)

#include <linux/bpf.h>
#include <linux/errno.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "Apache-2.0";

#define MAX_CONTAINED_PIDS 4096
#define MAX_ALLOWED_PORTS 64

struct airlock_kernel_event {
    __u32 pid;
    __u32 uid;
    __u32 hook_type;   // 1 = exec_deny, 2 = connect_deny
    __u32 daddr_v4;
    __u16 dport;
    __u16 action;      // 0 = allow, 1 = deny
    char comm[16];
};

// Map of PIDs placed under Airlock containment (value = policy flags: bit 0 = block_exec, bit 1 = block_net)
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_CONTAINED_PIDS);
    __type(key, __u32);
    __type(value, __u32);
} contained_pids SEC(".maps");

// Allowlisted destination ports (host byte order) for contained tool processes (e.g., 8080, 9001)
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_ALLOWED_PORTS);
    __type(key, __u16);
    __type(value, __u8);
} allowed_ports SEC(".maps");

// Ring buffer streaming kernel enforcement events to user-space Airlock telemetry
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 16);
} kernel_events SEC(".maps");

static __always_inline void emit_event(__u32 pid, __u32 hook_type, __u32 daddr, __u16 dport, __u16 action) {
    struct airlock_kernel_event *evt = bpf_ringbuf_reserve(&kernel_events, sizeof(*evt), 0);
    if (!evt) {
        return;
    }
    evt->pid = pid;
    evt->uid = (__u32)bpf_get_current_uid_gid();
    evt->hook_type = hook_type;
    evt->daddr_v4 = daddr;
    evt->dport = dport;
    evt->action = action;
    bpf_get_current_comm(&evt->comm, sizeof(evt->comm));
    bpf_ringbuf_submit(evt, 0);
}

SEC("lsm/bprm_check_security")
int BPF_PROG(airlock_bprm_check, struct linux_binprm *bprm)
{
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    __u32 *flags = bpf_map_lookup_elem(&contained_pids, &pid);
    if (!flags) {
        return 0;
    }

    // Bit 0 set: deny arbitrary subprocess exec from sandboxed MCP tool worker
    if ((*flags) & 0x1) {
        emit_event(pid, 1, 0, 0, 1);
        return -EPERM;
    }
    return 0;
}

SEC("cgroup/connect4")
int airlock_connect4(struct bpf_sock_addr *ctx)
{
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    __u32 *flags = bpf_map_lookup_elem(&contained_pids, &pid);
    if (!flags) {
        return 1; // Allow non-contained processes
    }

    if (!((*flags) & 0x2)) {
        return 1;
    }

    __u16 dport = bpf_ntohs((__u16)ctx->user_port);
    __u8 *allowed = bpf_map_lookup_elem(&allowed_ports, &dport);
    if (allowed && *allowed == 1) {
        return 1; // Allow explicitly pinned local service port
    }

    // Block and report unauthorized outbound IPv4 connection attempt
    emit_event(pid, 2, ctx->user_ip4, dport, 1);
    return 0; // EPERM
}
