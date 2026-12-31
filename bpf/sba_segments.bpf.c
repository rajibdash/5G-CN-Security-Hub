// SPDX-License-Identifier: GPL-2.0-only OR GPL-3.0-only
/*
 * Author: Rajib Dash
 * Description: XDP filter that lets network functions talk only in allowed pairs.
 * Attach it to the interface that carries a function's service-based traffic.
 *
 * It looks at arriving packets and lets these through:
 *   - ARP, and the two messages with which IPv6 finds a neighbor's network card
 *   - TCP to a service port, if the pair (source, destination, port) is allowed
 *   - TCP back from a service port, if the reverse pair is allowed, unless the packet
 *     tries to open a connection
 * Everything else is dropped, also fragments, tagged frames, IPv6 extension headers, and
 * router advertisements. The map starts empty, so nothing is allowed by default.
 *
 * One map serves both kinds of address. An IPv4 address is stored in the form
 * ::ffff:a.b.c.d. An IPv6 packet that carries such an address is dropped, because it
 * would otherwise pass as the IPv4 function of that address.
 *
 * The filter knows addresses, not identities. The network must keep a function from
 * using another one's address, and TLS and the token still have to be checked.
 */
#include <linux/bpf.h>
#include <linux/icmpv6.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#define NEIGHBOR_SOLICITATION 135
#define NEIGHBOR_ADVERTISEMENT 136

struct pair {
	struct in6_addr consumer;
	struct in6_addr producer;
	__be16 port; /* of the producer's service */
	__u16 unused;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct pair);
	__type(value, __u8);
} allowed_pairs SEC(".maps");

/* Dropped packets of each processor */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} dropped SEC(".maps");

static __always_inline int drop(void)
{
	__u32 zero = 0;
	__u64 *count = bpf_map_lookup_elem(&dropped, &zero);

	if (count)
		(*count)++;
	return XDP_DROP;
}

static __always_inline int is_mapped(const struct in6_addr *address)
{
	return !address->s6_addr32[0] && !address->s6_addr32[1] &&
	       address->s6_addr32[2] == bpf_htonl(0xffff);
}

/* Decide about a TCP packet between two addresses */
static __always_inline int check_tcp(const struct in6_addr *from, const struct in6_addr *to,
				     const struct tcphdr *tcp, const void *end)
{
	struct pair key = {};

	if ((const void *)(tcp + 1) > end)
		return drop();
	key.consumer = *from;
	key.producer = *to;
	key.port = tcp->dest;
	if (bpf_map_lookup_elem(&allowed_pairs, &key))
		return XDP_PASS;

	key.consumer = *to;
	key.producer = *from;
	key.port = tcp->source;
	if (!(tcp->syn && !tcp->ack) && bpf_map_lookup_elem(&allowed_pairs, &key))
		return XDP_PASS;
	return drop();
}

static __always_inline int check_ipv4(const struct iphdr *ip, const void *end)
{
	struct in6_addr from = {}, to = {};

	if ((const void *)(ip + 1) > end)
		return drop();
	/* A fragment may hide the ports: refuse all of them */
	if (ip->version != 4 || ip->ihl < 5 || ip->protocol != IPPROTO_TCP ||
	    (ip->frag_off & bpf_htons(0x3fff)))
		return drop();
	from.s6_addr32[2] = to.s6_addr32[2] = bpf_htonl(0xffff);
	from.s6_addr32[3] = ip->saddr;
	to.s6_addr32[3] = ip->daddr;
	return check_tcp(&from, &to, (const void *)ip + ip->ihl * 4, end);
}

static __always_inline int check_ipv6(const struct ipv6hdr *ip, const void *end)
{
	const struct icmp6hdr *icmp = (const void *)(ip + 1);
	struct in6_addr from, to;

	if ((const void *)(ip + 1) > end || ip->version != 6)
		return drop();
	/* An extension header, also that of a fragment, is not TCP and is dropped below */
	if (ip->nexthdr == IPPROTO_TCP) {
		from = ip->saddr;
		to = ip->daddr;
		if (is_mapped(&from) || is_mapped(&to))
			return drop();
		return check_tcp(&from, &to, (const void *)(ip + 1), end);
	}
	/* Without these two, no connection works. A router lowers the hop limit, so 255
	 * proves that the message comes from the same link (RFC 4861 clause 7.1) */
	if (ip->nexthdr == IPPROTO_ICMPV6 && ip->hop_limit == 255 &&
	    (const void *)(icmp + 1) <= end && icmp->icmp6_code == 0 &&
	    (icmp->icmp6_type == NEIGHBOR_SOLICITATION ||
	     icmp->icmp6_type == NEIGHBOR_ADVERTISEMENT))
		return XDP_PASS;
	return drop();
}

SEC("xdp")
int sba_segments(struct xdp_md *ctx)
{
	const void *end = (const void *)(long)ctx->data_end;
	const struct ethhdr *frame = (const void *)(long)ctx->data;

	if ((const void *)(frame + 1) > end)
		return drop();
	switch (frame->h_proto) {
	case bpf_htons(ETH_P_ARP):
		return XDP_PASS;
	case bpf_htons(ETH_P_IP):
		return check_ipv4((const void *)(frame + 1), end);
	case bpf_htons(ETH_P_IPV6):
		return check_ipv6((const void *)(frame + 1), end);
	default:
		return drop();
	}
}

char LICENSE[] SEC("license") = "GPL";
