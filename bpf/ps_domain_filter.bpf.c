// SPDX-License-Identifier: GPL-2.0-only OR GPL-3.0-only
/*
 * Author: Rajib Dash
 * Description: Socket filter that keeps on-device agents off the network until the
 * device is cleared, and then lets each agent reach only the networks it was allowed.
 * Attach it to the cgroup that holds one child cgroup per agent.
 *
 * An agent may exchange packets with an address only before the time in device_cleared[0],
 * and only if agent_networks has a range with that address for the agent's own cgroup.
 * Both maps start empty, so everything is refused by default. The time (nanoseconds of the
 * monotonic clock) must be renewed again and again: if the bootstrap agent stops, the
 * filter locks by itself.
 * The connect hooks give a clear error; the packet hooks also stop connections that
 * were already open. Only the bootstrap agent may write the maps.
 *
 * One map serves both kinds of address. An IPv4 address is stored in the form
 * ::ffff:a.b.c.d. A program may also connect to that form, which then follows the rule of
 * the IPv4 address. A packet of IPv6 that carries such an address is dropped.
 */
#include <stddef.h>
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in6.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#define CGROUP_BITS 64
#define ADDRESS_BITS 128

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} device_cleared SEC(".maps");

/* The kernel compares the first prefixlen bits after prefixlen, and finds the longest match */
struct place {
	__u32 prefixlen; /* all of the cgroup, and the fixed part of the address */
	__u32 cgroup[2]; /* id: the inode number of its directory */
	struct in6_addr address;
};

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 1024);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct place);
	__type(value, __u8);
} agent_networks SEC(".maps");

static __always_inline int allowed(__u64 cgroup, const struct in6_addr *address)
{
	struct place key = { .prefixlen = CGROUP_BITS + ADDRESS_BITS };
	__u32 zero = 0;
	__u64 *until = bpf_map_lookup_elem(&device_cleared, &zero);

	if (!until || bpf_ktime_get_ns() >= *until)
		return 0;
	__builtin_memcpy(key.cgroup, &cgroup, sizeof(cgroup));
	key.address = *address;
	return bpf_map_lookup_elem(&agent_networks, &key) != NULL;
}

static __always_inline void map_ipv4(struct in6_addr *address, __be32 ipv4)
{
	address->s6_addr32[0] = address->s6_addr32[1] = 0;
	address->s6_addr32[2] = bpf_htonl(0xffff);
	address->s6_addr32[3] = ipv4;
}

/* Decide about a packet by the address of the other side */
static __always_inline int allowed_packet(struct __sk_buff *skb, __u32 ipv4_at, __u32 ipv6_at)
{
	struct in6_addr address;
	__be32 ipv4;

	switch (skb->protocol) {
	case bpf_htons(ETH_P_IP):
		if (bpf_skb_load_bytes(skb, ipv4_at, &ipv4, sizeof(ipv4)))
			return 0;
		map_ipv4(&address, ipv4);
		break;
	case bpf_htons(ETH_P_IPV6):
		if (bpf_skb_load_bytes(skb, ipv6_at, &address, sizeof(address)))
			return 0;
		if (!address.s6_addr32[0] && !address.s6_addr32[1] &&
		    address.s6_addr32[2] == bpf_htonl(0xffff))
			return 0;
		break;
	default:
		return 0;
	}
	return allowed(bpf_skb_cgroup_id(skb), &address);
}

SEC("cgroup/connect4")
int agent_connect4(struct bpf_sock_addr *ctx)
{
	struct in6_addr address;

	map_ipv4(&address, ctx->user_ip4);
	return allowed(bpf_get_current_cgroup_id(), &address);
}

SEC("cgroup/connect6")
int agent_connect6(struct bpf_sock_addr *ctx)
{
	struct in6_addr address;

	address.s6_addr32[0] = ctx->user_ip6[0];
	address.s6_addr32[1] = ctx->user_ip6[1];
	address.s6_addr32[2] = ctx->user_ip6[2];
	address.s6_addr32[3] = ctx->user_ip6[3];
	return allowed(bpf_get_current_cgroup_id(), &address);
}

SEC("cgroup_skb/egress")
int agent_egress(struct __sk_buff *skb)
{
	return allowed_packet(skb, offsetof(struct iphdr, daddr), offsetof(struct ipv6hdr, daddr));
}

SEC("cgroup_skb/ingress")
int agent_ingress(struct __sk_buff *skb)
{
	return allowed_packet(skb, offsetof(struct iphdr, saddr), offsetof(struct ipv6hdr, saddr));
}

char LICENSE[] SEC("license") = "GPL";
