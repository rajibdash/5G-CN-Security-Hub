// SPDX-License-Identifier: GPL-2.0-only OR GPL-3.0-only
/*
 * Author: Rajib Dash
 * Description: XDP filter that lets network functions talk only in allowed pairs.
 * Attach it to the interface that carries a function's service-based traffic.
 *
 * It looks at arriving packets and lets these through:
 *   - ARP, which IPv4 needs to work
 *   - TCP to a service port, if the pair (source, destination, port) is allowed
 *   - TCP back from a service port, if the reverse pair is allowed, unless the packet
 *     tries to open a connection
 * Everything else is dropped, also IPv6, fragments, and tagged frames. The map starts
 * empty, so nothing is allowed by default.
 *
 * The filter knows addresses, not identities. The network must keep a function from
 * using another one's address, and TLS and the token still have to be checked.
 */
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

struct pair {
	__be32 consumer;
	__be32 producer;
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

SEC("xdp")
int sba_segments(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data;
	void *end = (void *)(long)ctx->data_end;
	struct ethhdr *frame = data;
	struct iphdr *ip = data + sizeof(*frame);
	struct pair key = {};
	struct tcphdr *tcp;

	if ((void *)(frame + 1) > end)
		return drop();
	if (frame->h_proto == bpf_htons(ETH_P_ARP))
		return XDP_PASS;
	if (frame->h_proto != bpf_htons(ETH_P_IP) || (void *)(ip + 1) > end)
		return drop();
	/* A fragment may hide the ports: refuse all of them */
	if (ip->version != 4 || ip->ihl < 5 || ip->protocol != IPPROTO_TCP ||
	    (ip->frag_off & bpf_htons(0x3fff)))
		return drop();
	tcp = (void *)ip + ip->ihl * 4;
	if ((void *)(tcp + 1) > end)
		return drop();

	key.consumer = ip->saddr;
	key.producer = ip->daddr;
	key.port = tcp->dest;
	if (bpf_map_lookup_elem(&allowed_pairs, &key))
		return XDP_PASS;

	key.consumer = ip->daddr;
	key.producer = ip->saddr;
	key.port = tcp->source;
	if (!(tcp->syn && !tcp->ack) && bpf_map_lookup_elem(&allowed_pairs, &key))
		return XDP_PASS;
	return drop();
}

char LICENSE[] SEC("license") = "GPL";
