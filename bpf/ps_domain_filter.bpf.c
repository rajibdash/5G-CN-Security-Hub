// SPDX-License-Identifier: GPL-2.0-only OR GPL-3.0-only
/*
 * Author: Rajib Dash
 * Description: Socket filter that keeps on-device agents off the network until the
 * device is cleared. Attach it to the cgroup that holds one child cgroup per agent.
 *
 * An agent may use the network only before the time in device_cleared[0], and if its
 * own cgroup is in approved_agents. Both maps start empty, so everything is refused by
 * default. The time (nanoseconds of the monotonic clock) must be renewed again and
 * again: if the bootstrap agent stops, the filter locks by itself.
 * The connect hooks give a clear error; the packet hooks also stop connections that
 * were already open. Only the bootstrap agent may write the maps.
 */
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} device_cleared SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, __u64); /* cgroup id: the inode number of its directory */
	__type(value, __u32);
} approved_agents SEC(".maps");

static __always_inline int allowed(__u64 cgroup)
{
	__u32 zero = 0;
	__u64 *until = bpf_map_lookup_elem(&device_cleared, &zero);
	__u32 *approved = bpf_map_lookup_elem(&approved_agents, &cgroup);

	return until && bpf_ktime_get_ns() < *until && approved && *approved == 1;
}

SEC("cgroup/connect4")
int agent_connect4(struct bpf_sock_addr *ctx)
{
	return allowed(bpf_get_current_cgroup_id());
}

SEC("cgroup/connect6")
int agent_connect6(struct bpf_sock_addr *ctx)
{
	return allowed(bpf_get_current_cgroup_id());
}

SEC("cgroup_skb/egress")
int agent_egress(struct __sk_buff *skb)
{
	return allowed(bpf_skb_cgroup_id(skb));
}

SEC("cgroup_skb/ingress")
int agent_ingress(struct __sk_buff *skb)
{
	return allowed(bpf_skb_cgroup_id(skb));
}

char LICENSE[] SEC("license") = "GPL";
