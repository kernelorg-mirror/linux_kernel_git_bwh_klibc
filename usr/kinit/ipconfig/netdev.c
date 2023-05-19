/*
 * ioctl-based device configuration
 */
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <assert.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <netinet/in.h>
#include <linux/if_addr.h>
#include <linux/ipv6.h>
#include <linux/route.h>
#include <linux/rtnetlink.h>
#include <linux/sockios.h>

#include <libmnl/libmnl.h>

#include "netdev.h"

static int cfd = -1;
static struct mnl_socket *rtnl = NULL;
static unsigned int rtnl_portid;
static uint32_t rtnl_seq;

static void copy_name(struct netdev *dev, struct ifreq *ifr)
{
	strncpy(ifr->ifr_name, dev->name, sizeof(ifr->ifr_name));
	ifr->ifr_name[sizeof(ifr->ifr_name) - 1] = '\0';
}

int netdev_getflags(struct netdev *dev, short *flags)
{
	struct ifreq ifr;

	copy_name(dev, &ifr);

	if (ioctl(cfd, SIOCGIFFLAGS, &ifr) == -1) {
		perror("SIOCGIFFLAGS");
		return -1;
	}

	*flags = ifr.ifr_flags;
	return 0;
}

static int netdev_sif_addr(struct ifreq *ifr, int cmd, uint32_t addr)
{
	struct sockaddr_in sin;

	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_addr.s_addr = addr;

	memcpy(&ifr->ifr_addr, &sin, sizeof sin);

	return ioctl(cfd, cmd, ifr);
}

static int netdev_setaddress_ipv4(struct netdev *dev)
{
	struct ifreq ifr;

	copy_name(dev, &ifr);

	if (dev->ip_addr.v4 != INADDR_ANY &&
	    netdev_sif_addr(&ifr, SIOCSIFADDR, dev->ip_addr.v4) == -1) {
		perror("SIOCSIFADDR");
		return -1;
	}

	if (dev->ip_broadcast != INADDR_ANY &&
	    netdev_sif_addr(&ifr, SIOCSIFBRDADDR, dev->ip_broadcast) == -1) {
		perror("SIOCSIFBRDADDR");
		return -1;
	}

	if (dev->ip_prefix_len > 0 &&
	    netdev_sif_addr(&ifr, SIOCSIFNETMASK,
			    netdev_genmask(dev->ip_prefix_len)) == -1) {
		perror("SIOCSIFNETMASK");
		return -1;
	}

	return 0;
}

static int netdev_setaddress_ipv6(struct netdev *dev)
{
	char buf[MNL_SOCKET_BUFFER_SIZE];
	struct nlmsghdr *nlh;
	struct ifaddrmsg *ifm;
	struct ifa_cacheinfo ci = {
		.ifa_prefered = dev->ipv6.prefered_lft,
		.ifa_valid = dev->ipv6.valid_lft,
	};
	uint32_t seq;
	int ret;

	if (IN6_ARE_ADDR_EQUAL(&dev->ip_addr.v6, &dev->ipv6.orig_addr) &&
	    dev->ip_prefix_len == dev->ipv6.orig_prefix_len)
		return 0;

	/* Delete old address */
	if (dev->ipv6.orig_prefix_len >= 0) {
		nlh = mnl_nlmsg_put_header(buf);
		nlh->nlmsg_type = RTM_DELADDR;
		nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
		nlh->nlmsg_seq = seq = rtnl_seq++;

		ifm = mnl_nlmsg_put_extra_header(nlh, sizeof(*ifm));
		ifm->ifa_family = AF_INET6;
		ifm->ifa_prefixlen = dev->ipv6.orig_prefix_len;
		ifm->ifa_index = dev->ifindex;

		mnl_attr_put(nlh, IFA_ADDRESS,
			     sizeof(dev->ipv6.orig_addr), &dev->ipv6.orig_addr);

		ret = mnl_socket_sendto(rtnl, nlh, nlh->nlmsg_len);
		if (ret < 0)
			return ret;
		ret = mnl_cb_run(buf, ret, seq, rtnl_portid, NULL, NULL);
		if (ret < 0)
			return ret;

		memset(&dev->ipv6.orig_addr, 0, sizeof(dev->ipv6.orig_addr));
		dev->ipv6.orig_prefix_len = -1;
	}

	/* Add new address */
	if (dev->ip_prefix_len >= 0) {
		nlh = mnl_nlmsg_put_header(buf);
		nlh->nlmsg_type = RTM_NEWADDR;
		nlh->nlmsg_flags = (NLM_F_REQUEST | NLM_F_CREATE | NLM_F_REPLACE |
				    NLM_F_ACK);
		nlh->nlmsg_seq = seq = rtnl_seq++;

		ifm = mnl_nlmsg_put_extra_header(nlh, sizeof(*ifm));
		ifm->ifa_family = AF_INET6;
		ifm->ifa_prefixlen = dev->ip_prefix_len;
		ifm->ifa_flags = IFA_F_PERMANENT;
		ifm->ifa_scope = RT_SCOPE_UNIVERSE;
		ifm->ifa_index = dev->ifindex;

		mnl_attr_put(nlh, IFA_ADDRESS,
			     sizeof(dev->ip_addr.v6), &dev->ip_addr.v6);
		mnl_attr_put(nlh, IFA_CACHEINFO, sizeof(ci), &ci);

		ret = mnl_socket_sendto(rtnl, nlh, nlh->nlmsg_len);
		if (ret < 0)
			return ret;
		ret = mnl_cb_run(buf, ret, seq, rtnl_portid, NULL, NULL);
		if (ret < 0)
			return ret;

		dev->ipv6.orig_addr = dev->ip_addr.v6;
		dev->ipv6.orig_prefix_len = dev->ip_prefix_len;
	}

	return 0;
}

int netdev_setaddress(struct netdev *dev)
{
	if (dev->family == AF_INET)
		return netdev_setaddress_ipv4(dev);
	if (dev->family == AF_INET6)
		return netdev_setaddress_ipv6(dev);
	return -1;
}

static void set_s_addr(struct sockaddr *saddr, uint32_t ipaddr)
{
	struct sockaddr_in sin = {
		.sin_family = AF_INET,
		.sin_addr.s_addr = ipaddr,
	};
	memcpy(saddr, &sin, sizeof sin);
}

int netdev_setroutes(struct netdev *dev)
{
	struct rtentry r;

	/* RFC3442 demands:
	   If the DHCP server returns both a Classless Static Routes option and
	   a Router option, the DHCP client MUST ignore the Router option. */
	if (dev->routes != NULL) {
		struct route *cur;
		for (cur = dev->routes; cur != NULL; cur = cur->next) {
			memset(&r, 0, sizeof(r));

			r.rt_dev = dev->name;
			set_s_addr(&r.rt_dst, cur->subnet);
			set_s_addr(&r.rt_gateway, cur->gateway);
			set_s_addr(&r.rt_genmask, netdev_genmask(cur->netmask_width));
			r.rt_flags = RTF_UP;
			if (cur->gateway != 0) {
				r.rt_flags |= RTF_GATEWAY;
			}

			if (ioctl(cfd, SIOCADDRT, &r) == -1 && errno != EEXIST) {
				perror("SIOCADDRT");
				return -1;
			}
		}
	} else if (dev->family == AF_INET && dev->ip_gateway.v4 != INADDR_ANY) {
		memset(&r, 0, sizeof(r));

		set_s_addr(&r.rt_dst, INADDR_ANY);
		set_s_addr(&r.rt_gateway, dev->ip_gateway.v4);
		set_s_addr(&r.rt_genmask, INADDR_ANY);
		r.rt_flags = RTF_UP | RTF_GATEWAY;

		if (ioctl(cfd, SIOCADDRT, &r) == -1 && errno != EEXIST) {
			perror("SIOCADDRT");
			return -1;
		}
	}
	return 0;
}

int netdev_setmtu(struct netdev *dev)
{
	struct ifreq ifr;

	copy_name(dev, &ifr);
	ifr.ifr_mtu = dev->mtu;

	return ioctl(cfd, SIOCSIFMTU, &ifr);
}

static int netdev_gif_addr(struct ifreq *ifr, int cmd, uint32_t * ptr)
{
	struct sockaddr_in *sin = (struct sockaddr_in *)&ifr->ifr_addr;

	if (ioctl(cfd, cmd, ifr) == -1)
		return -1;

	*ptr = sin->sin_addr.s_addr;

	return 0;
}

int netdev_up(struct netdev *dev)
{
	struct ifreq ifr;

	copy_name(dev, &ifr);

	if (ioctl(cfd, SIOCGIFFLAGS, &ifr) == -1) {
		perror("SIOCGIFFLAGS");
		return -1;
	}

	ifr.ifr_flags |= IFF_UP;

	if (ioctl(cfd, SIOCSIFFLAGS, &ifr) == -1) {
		perror("SIOCSIFFLAGS");
		return -1;
	}
	return 0;
}

int netdev_down(struct netdev *dev)
{
	struct ifreq ifr;

	copy_name(dev, &ifr);

	if (ioctl(cfd, SIOCGIFFLAGS, &ifr) == -1) {
		perror("SIOCGIFFLAGS");
		return -1;
	}

	ifr.ifr_flags &= ~IFF_UP;

	if (ioctl(cfd, SIOCSIFFLAGS, &ifr) == -1) {
		perror("SIOCSIFFLAGS");
		return -1;
	}
	return 0;
}

static void netdev_init_if_ipv4(struct netdev *dev, struct ifreq *ifr);
static void netdev_init_if_ipv6(struct netdev *dev);

int netdev_init_if(struct netdev *dev)
{
	struct ifreq ifr;

	if (cfd == -1)
		cfd = socket(AF_INET, SOCK_DGRAM, 0);
	if (cfd == -1) {
		fprintf(stderr, "ipconfig: %s: socket(AF_INET): %s\n",
			dev->name, strerror(errno));
		return -1;
	}
	if (dev->family == AF_INET6 && !rtnl) {
		rtnl = mnl_socket_open(NETLINK_ROUTE);
		if (!rtnl) {
			fprintf(stderr, "ipconfig: %s: mnl_socket_open(): %s\n",
				dev->name, strerror(errno));
			return -1;
		}
		if (mnl_socket_bind(rtnl, 0, MNL_SOCKET_AUTOPID) < 0) {
			fprintf(stderr, "ipconfig: %s: mnl_socket_bind(): %s\n",
				dev->name, strerror(errno));
			return -1;
		}
		rtnl_portid = mnl_socket_get_portid(rtnl);
		rtnl_seq = time(NULL);
	}

	copy_name(dev, &ifr);

	if (ioctl(cfd, SIOCGIFINDEX, &ifr) == -1) {
		fprintf(stderr, "ipconfig: %s: SIOCGIFINDEX: %s\n",
			dev->name, strerror(errno));
		return -1;
	}

	dev->ifindex = ifr.ifr_ifindex;

	if (ioctl(cfd, SIOCGIFMTU, &ifr) == -1) {
		fprintf(stderr, "ipconfig: %s: SIOCGIFMTU: %s\n",
			dev->name, strerror(errno));
		return -1;
	}

	dev->mtu = ifr.ifr_mtu;

	if (ioctl(cfd, SIOCGIFHWADDR, &ifr) == -1) {
		fprintf(stderr, "ipconfig: %s: SIOCGIFHWADDR: %s\n",
			dev->name, strerror(errno));
		return -1;
	}

	dev->hwtype = ifr.ifr_hwaddr.sa_family;
	dev->hwlen  = 0;

	switch (dev->hwtype) {
	case ARPHRD_ETHER:
		dev->hwlen = 6;
		break;
	case ARPHRD_EUI64:
		dev->hwlen = 8;
		break;
	case ARPHRD_LOOPBACK:
		dev->hwlen = 0;
		break;
	default:
		return -1;
	}

	memcpy(dev->hwaddr, ifr.ifr_hwaddr.sa_data, dev->hwlen);
	memset(dev->hwbrd, 0xff, dev->hwlen);

	/*
	 * Try to get the current interface information.
	 */
	if (dev->family == AF_INET)
		netdev_init_if_ipv4(dev, &ifr);
	else if (dev->family == AF_INET6)
		netdev_init_if_ipv6(dev);

	return 0;
}

static void netdev_init_if_ipv4(struct netdev *dev, struct ifreq *ifr)
{
	if (dev->ip_addr.v4 == INADDR_NONE &&
	    netdev_gif_addr(ifr, SIOCGIFADDR, &dev->ip_addr.v4) == -1) {
		fprintf(stderr, "ipconfig: %s: SIOCGIFADDR: %s\n",
			dev->name, strerror(errno));
		dev->ip_addr.v4 = 0;
		dev->ip_broadcast = 0;
		dev->ip_prefix_len = -1;
		return;
	}

	if (dev->ip_broadcast == INADDR_NONE &&
	    netdev_gif_addr(ifr, SIOCGIFBRDADDR, &dev->ip_broadcast) == -1) {
		fprintf(stderr, "ipconfig: %s: SIOCGIFBRDADDR: %s\n",
			dev->name, strerror(errno));
		dev->ip_broadcast = 0;
	}

	if (dev->ip_prefix_len <= 0) {
		uint32_t netmask;

		if (netdev_gif_addr(ifr, SIOCGIFNETMASK, &netmask) == -1) {
			fprintf(stderr, "ipconfig: %s: SIOCGIFNETMASK: %s\n",
				dev->name, strerror(errno));
			dev->ip_prefix_len = -1;
		} else {
			dev->ip_prefix_len = netdev_netmask_width(netmask);
		}
	}
}

static int netdev_init_address_attr_cb(const struct nlattr *attr, void *context)
{
	const struct nlattr **attrs = context;
	int type = mnl_attr_get_type(attr);

	if (type <= IFA_MAX)
		attrs[type] = attr;
	return MNL_CB_OK;
}

static int netdev_init_if_ipv6_data_cb(const struct nlmsghdr *nlh, void *context)
{
	struct netdev *dev = context;
	struct nlattr *attrs[IFA_MAX + 1] = {};
        struct ifaddrmsg *ifa = mnl_nlmsg_get_payload(nlh);

	mnl_attr_parse(nlh, sizeof(*ifa), netdev_init_address_attr_cb, attrs);

	/* Ignore other devices */
	if (ifa->ifa_index != dev->ifindex)
		return MNL_CB_OK;

	/* Ignore link-local/host-local addresses */
	if (ifa->ifa_scope >= RT_SCOPE_LINK)
		return MNL_CB_OK;

	/* Ignore addresses generated by SLAAC */
	if (attrs[IFA_PROTO] &&
	    mnl_attr_get_u8(attrs[IFA_PROTO]) == IFAPROT_KERNEL_RA)
		return MNL_CB_OK;

	/* Store first address not filtered out */
	if (attrs[IFA_ADDRESS]) {
		memcpy(&dev->ipv6.orig_addr,
		       mnl_attr_get_payload(attrs[IFA_ADDRESS]),
		       sizeof(dev->ipv6.orig_addr));
		dev->ipv6.orig_prefix_len = ifa->ifa_prefixlen;
		return MNL_CB_STOP;
	}

	return MNL_CB_OK;
}

static void netdev_init_if_ipv6(struct netdev *dev)
{
	char buf[MNL_SOCKET_DUMP_SIZE];
	struct nlmsghdr *nlh;
	struct rtgenmsg *rt;
	uint32_t seq;
	int ret;

	dev->ipv6.orig_prefix_len = -1;
	dev->ipv6.prefered_lft = ~0u;
	dev->ipv6.valid_lft = ~0u;

	nlh = mnl_nlmsg_put_header(buf);
	nlh->nlmsg_type = RTM_GETADDR;
	nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
	nlh->nlmsg_seq = seq = rtnl_seq++;
	rt = mnl_nlmsg_put_extra_header(nlh, sizeof(*rt));
	rt->rtgen_family = AF_INET6;

	if (mnl_socket_sendto(rtnl, nlh, nlh->nlmsg_len) < 0) {
		fprintf(stderr, "ipconfig: %s: mnl_socket_sendto(): %s\n",
			dev->name, strerror(errno));
		return;
	}

	for (;;) {
		ret = mnl_socket_recvfrom(rtnl, buf, sizeof(buf));
		if (ret <= 0)
			break;
		ret = mnl_cb_run(buf, ret, seq, rtnl_portid,
				 netdev_init_if_ipv6_data_cb, dev);
		if (ret <= MNL_CB_STOP)
			break;
	}
	if (ret == -1)
		fprintf(stderr, "ipconfig: %s: mnl_socket_recvfrom(): %s\n",
			dev->name, strerror(errno));

	if (dev->ip_prefix_len < 0 && dev->ipv6.orig_prefix_len >= 0) {
		dev->ip_addr.v6 = dev->ipv6.orig_addr;
		dev->ip_prefix_len = dev->ipv6.orig_prefix_len;
	}
}
