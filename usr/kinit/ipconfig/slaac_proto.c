/*
 * SLAAC (RFC 4862) and RA-DNS (RFC 8106)
 */
#include <stdlib.h>
#include <time.h>

#include <linux/if_addr.h>
#include <linux/rtnetlink.h>

#include <libmnl/libmnl.h>

#include "netdev.h"
#include "slaac_proto.h"
#include "dns.h"

struct slaac_state {
	struct mnl_socket *rtnl;
	struct netdev *dev_list;
};

#define ND_ROUTER_ADVERT 134

/* Neighbour Discovery option header */
struct nd_opt_hdr {
	uint8_t nd_opt_type;
	uint8_t nd_opt_len;
};
#define ND_OPT_RDNSS 25
#define ND_OPT_DNSSL 31

static void slaac_close(struct slaac_state *slaac);

struct slaac_state *slaac_open(void)
{
	struct slaac_state *slaac;
	char buf[MNL_SOCKET_BUFFER_SIZE];
	struct nlmsghdr *nlh;
	struct rtgenmsg *rt;

	slaac = malloc(sizeof(*slaac));
	if (!slaac)
		return NULL;

	slaac->rtnl = mnl_socket_open(NETLINK_ROUTE);
	if (!slaac->rtnl)
		return NULL;

	/* Receive notifications of new addresses */
	if (mnl_socket_bind(slaac->rtnl,
			    (1 << (RTNLGRP_IPV6_IFADDR - 1)) |
			    (1 << (RTNLGRP_ND_USEROPT - 1)),
			    MNL_SOCKET_AUTOPID) < 0)
		goto err_close;

	/* Dump all existing addresses as well */
	nlh = mnl_nlmsg_put_header(buf);
	nlh->nlmsg_type = RTM_GETADDR;
	nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
	nlh->nlmsg_seq = time(NULL);
	rt = mnl_nlmsg_put_extra_header(nlh, sizeof(*rt));
	rt->rtgen_family = AF_INET6;
	if (mnl_socket_sendto(slaac->rtnl, nlh, nlh->nlmsg_len) < 0)
		goto err_close;

	slaac->dev_list = NULL;
	return slaac;

err_close:
	slaac_close(slaac);
	return NULL;
}

static void slaac_close(struct slaac_state *slaac)
{
	mnl_socket_close(slaac->rtnl);
	free(slaac);
}

void slaac_add_dev(struct slaac_state *slaac, struct netdev *dev)
{
	dev->next = slaac->dev_list;
	slaac->dev_list = dev;
}

static void slaac_remove_dev(struct slaac_state *slaac, struct netdev *dev)
{
	struct netdev **prev_dev = &slaac->dev_list;

	while (*prev_dev != dev)
		prev_dev = &(*prev_dev)->next;

	*prev_dev = dev->next;
	dev->next = NULL;
}

static int slaac_recv_attr_cb(const struct nlattr *attr, void *context)
{
	const struct nlattr **attrs = context;
	int type = mnl_attr_get_type(attr);

	if (type <= IFA_MAX)
		attrs[type] = attr;
	return MNL_CB_OK;
}

static int
slaac_handle_newaddr(const struct nlmsghdr *nlh, struct slaac_state *slaac)
{
	struct nlattr *attrs[IFA_MAX + 1] = {};
	struct ifaddrmsg *ifa = mnl_nlmsg_get_payload(nlh);
	struct netdev *dev;

	mnl_attr_parse(nlh, sizeof(*ifa), slaac_recv_attr_cb, attrs);

	/* Ignore other devices and completed devices */
	for (dev = slaac->dev_list;
	     dev && dev->ifindex != ifa->ifa_index;
	     dev = dev->next)
		;
	if (!dev)
		return MNL_CB_OK;

	/* Ignore link-local/host-local addresses */
	if (ifa->ifa_scope >= RT_SCOPE_LINK)
		return MNL_CB_OK;

	if (attrs[IFA_ADDRESS] && attrs[IFA_PROTO] &&
	    mnl_attr_get_u8(attrs[IFA_PROTO]) == IFAPROT_KERNEL_RA) {
		memcpy(&dev->ip_addr.v6,
		       mnl_attr_get_payload(attrs[IFA_ADDRESS]),
		       sizeof(dev->ip_addr.v6));
		dev->ip_prefix_len = ifa->ifa_prefixlen;
		dev->slaac.have_addr = true;
	}

	return MNL_CB_OK;
}

static int
slaac_handle_newnduseropt(const struct nlmsghdr *nlh, struct slaac_state *slaac)
{
	struct nduseroptmsg *nduseropt = mnl_nlmsg_get_payload(nlh);
	struct netdev *dev;
	const uint8_t *opts;
	size_t len, off, opt_len;
	const struct nd_opt_hdr *opt;

	/* Ignore anything but RAs */
	if (nduseropt->nduseropt_family != AF_INET6 ||
	    nduseropt->nduseropt_icmp_type != ND_ROUTER_ADVERT ||
	    nduseropt->nduseropt_icmp_code != 0)
		return MNL_CB_OK;

	/* Ignore other devices and completed devices */
	for (dev = slaac->dev_list;
	     dev && dev->ifindex != nduseropt->nduseropt_ifindex;
	     dev = dev->next)
		;
	if (!dev)
		return MNL_CB_OK;

	opts = (const uint8_t *)(nduseropt + 1);
	len = nduseropt->nduseropt_opts_len;

	for (off = 0; off + sizeof(*opt) <= len; off += opt_len) {
		opt = (const struct nd_opt_hdr *)(opts + off);
		opt_len = opt->nd_opt_len * 8;
		if (opt_len == 0 || opt_len > len - off)
			break;

		switch (opt->nd_opt_type) {
		case ND_OPT_RDNSS:
			if (opt_len >= 8 + sizeof(struct in6_addr))
				memcpy(&dev->ip_nameserver[0].v6,
				       opts + off + 8,
				       sizeof(struct in6_addr));
			if (opt_len >= 8 + 2 * sizeof(struct in6_addr))
				memcpy(&dev->ip_nameserver[1].v6,
				       opts + off + 8 + sizeof(struct in6_addr),
				       sizeof(struct in6_addr));
			dev->slaac.have_dns = true;
			break;

		case ND_OPT_DNSSL: {
			size_t list_len;

			free(dev->domainsearch);
			if (opt_len > 8) {
				/*
				 * Trim zero-padding that would be
				 * decoded into spurious "."  domains
				 */
				list_len = opt_len - 8;
				while (list_len >= 2 &&
				       opts[off + 8 + list_len - 1] == 0 &&
				       opts[off + 8 + list_len - 2] == 0)
					--list_len;
				dev->domainsearch = dns_list_decode(
					opts + off + 8, list_len, NULL);
			} else {
				dev->domainsearch = NULL;
			}

			dev->slaac.have_dns = true;
			break;
		}
		}
	}

	return MNL_CB_OK;
}

static int slaac_recv_cb(const struct nlmsghdr *nlh, void *context)
{
	struct slaac_state *state = context;

	switch (nlh->nlmsg_type) {
	case RTM_NEWADDR:
		slaac_handle_newaddr(nlh, state);
		break;

	case RTM_NEWNDUSEROPT:
		slaac_handle_newnduseropt(nlh, state);
		break;
	}

	return MNL_CB_OK;
}

static void slaac_recv(struct slaac_state *slaac)
{
	char buf[MNL_SOCKET_DUMP_SIZE];
	int ret;

	ret = mnl_socket_recvfrom(slaac->rtnl, buf, sizeof(buf));
	if (ret < 0)
		return;
	mnl_cb_run(buf, ret, 0, 0, slaac_recv_cb, slaac);
}

static int slaac_nl_get_fd(const struct state *s)
{
	struct slaac_state *slaac = s->context;

	return mnl_socket_get_fd(slaac->rtnl);
}

#ifdef DEBUG
static const char *slaac_nl_get_name(const struct state *s)
{
	return "slaac";
}
#endif

static int slaac_nl_receive(struct state *s)
{
	struct slaac_state *slaac = s->context;
	bool all_complete = true;
	struct state *s2;
	struct netdev *dev;

	slaac_recv(slaac);

	for (s2 = slist; s2; s2 = s2->next) {
		if (s2->state != DEVST_SLAACDEV)
			continue;
		dev = s2->context;
		/* TODO: should only wait a short time for
		 * RA-DNS after SLAAC has completed, since
		 * we won't receive any notification about
		 * RAs without the specific options
		 */
		if (!dev->slaac.have_addr || !dev->slaac.have_dns) {
			all_complete = false;
			continue;
		}
		s2->state = DEVST_COMPLETE;
		slaac_remove_dev(slaac, dev);
		state_complete_netdev(s2);
	}

	if (all_complete)
		s->state = DEVST_COMPLETE;

	return 1;
}

static int slaac_timeout(struct state *s)
{
	/* Nothing to send */
	return 0;
}

static void slaac_nl_complete(struct state *s)
{
	slaac_close(s->context);
}

const struct state_ops slaac_nl_state_ops = {
	.get_fd	= slaac_nl_get_fd,
#ifdef DEBUG
	.get_name = slaac_nl_get_name,
#endif
	.receive = slaac_nl_receive,
	.timeout = slaac_timeout,
	.complete = slaac_nl_complete,
};

const struct state_ops slaac_dev_state_ops = {
	.get_fd	= state_get_netdev_socket,
#ifdef DEBUG
	.get_name = state_get_netdev_name,
#endif
	.timeout = slaac_timeout,
};
