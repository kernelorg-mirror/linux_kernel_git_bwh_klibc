#ifndef IPCONFIG_NETDEV_H
#define IPCONFIG_NETDEV_H

#include <stdbool.h>
#include <arpa/inet.h>
#include <sys/utsname.h>
#include <net/if.h>

#define BPLEN		256
#define FNLEN		128			/* from DHCP  RFC 2131 */

typedef union {
	uint32_t v4;
	struct in6_addr v6;
} ip_addr;

/* IPv4 only */
struct route {
	uint32_t subnet;			/* subnet            */
	uint32_t netmask_width;	/* subnet mask width */
	uint32_t gateway;		/* gateway           */
	struct route *next;
};

struct netdev {
	char *name;		/* Device name          */
	unsigned int ifindex;	/* interface index      */
	unsigned int hwtype;	/* ARPHRD_xxx           */
	unsigned int hwlen;	/* HW address length    */
	uint8_t hwaddr[16];	/* HW address           */
	uint8_t hwbrd[16];	/* Broadcast HW address */
	unsigned int mtu;	/* Device mtu           */
	unsigned int caps;	/* Capabilities         */
	time_t open_time;

	struct {		/* BOOTP/DHCPv4 info      */
		int fd;
		uint32_t xid;
		uint32_t gateway; /* BOOTP/DHCP gateway   */
	} bootp;

	struct {		/* IPv6 information     */
		struct in6_addr orig_addr;
		int orig_prefix_len;
		uint32_t prefered_lft;
		uint32_t valid_lft;
	} ipv6;

	struct {		/* DHCPv6 information   */
		uint8_t client_uuid[16];
		struct timespec start_time;
		uint8_t trans_id[3];
		uint8_t serverid_opt[4 + 2 + 128];
	} dhcpv6;

	struct {		/* SLAAC/RA-DNS information */
		bool have_addr;
		bool have_dns;
	} slaac;

	int family;		/* address family used	*/
	uint8_t proto;          /* a protocol used (e.g. PROTO_DHCP) */
	ip_addr ip_addr;	/* my address           */
	int ip_prefix_len; 	/* prefix length / netmask width */
	uint32_t ip_broadcast;	/* broadcast address    */
	ip_addr ip_server;	/* server address       */
	ip_addr ip_gateway;	/* my gateway           */
	ip_addr ip_nameserver[2];	/* two nameservers    */
	uint32_t serverid;		/* dhcp serverid        */
	uint32_t dhcpleasetime;	/* duration in seconds  */
	char reqhostname[SYS_NMLN];	/* requested hostname   */
	char hostname[SYS_NMLN];	/* hostname             */
	char dnsdomainname[SYS_NMLN];	/* dns domain name      */
	char nisdomainname[SYS_NMLN];	/* nis domain name      */
	char bootpath[BPLEN];	/* boot path            */
	char filename[FNLEN];   /* filename             */
	char *domainsearch;	/* decoded, NULL or malloc-ed  */
	struct route *routes;	/* decoded, NULL or malloc-ed list */
	long uptime;		/* when complete configuration */
	int socket;		/* socket for this interface */
	struct netdev *next;	/* next configured i/f  */
};

extern struct netdev *ifaces;

/*
 * Device capabilities
 */
#define CAP_BOOTP	(1<<0)
#define CAP_DHCP	(1<<1)
#define CAP_DHCPV6	(1<<2)
#define CAP_SLAAC	(1<<3)

/*
 * Configuration protocols
 */
#define PROTO_NONE	0
#define PROTO_BOOTP	1
#define PROTO_DHCP	2
#define PROTO_DHCPV6	3
#define PROTO_SLAAC	4

struct state {
	int state;
	int restart_state;
	time_t expire;
	int retry_period;

	const struct state_ops *ops;
	void *context;

	struct state *next;
};

extern struct state *slist;

struct state_ops {
	int (*get_fd)(const struct state *);
#ifdef DEBUG
	const char *(*get_name)(const struct state *);
#endif
	int (*receive)(struct state *);
	int (*timeout)(struct state *);
	void (*complete)(struct state *);
};

/*
 * Device states
 */
#define DEVST_UP	0
#define DEVST_BOOTP	1
#define DEVST_DHCPDISC	2
#define DEVST_DHCPREQ	3
#define DEVST_COMPLETE	4
#define DEVST_ERROR	5
#define DEVST_DHCPV6SOL 6
#define DEVST_DHCPV6REQ 7
#define DEVST_SLAACDEV	8
#define DEVST_SLAACNL	9

int netdev_getflags(struct netdev *dev, short *flags);
int netdev_setaddress(struct netdev *dev);
int netdev_setroutes(struct netdev *dev);
int netdev_up(struct netdev *dev);
int netdev_down(struct netdev *dev);
int netdev_init_if(struct netdev *dev);
int netdev_setmtu(struct netdev *dev);

static inline int netdev_running(struct netdev *dev)
{
	short flags;
	int ret = netdev_getflags(dev, &flags);

	return ret ? 0 : !!(flags & IFF_RUNNING);
}

static inline uint32_t netdev_genmask(int netmask_width)
{
	/* Map netmask width (prefix length) to mask in network byte order.
	   Example: 24 -> "255.255.255.0" -> htonl(0xFFFFFF00) */
	if (netmask_width <= 0) {
		return 0;
	} else {
		return htonl(~((1u << (32 - netmask_width)) - 1));
	}
}

static inline int netdev_netmask_width(uint32_t netmask)
{
	/* Map netmask to width (prefix length). Return -1 if invalid */
	int netmask_width;

	if (netmask == 0)
		return 0;
	netmask_width = 33 - __builtin_ffs(ntohl(netmask));
	return netmask == netdev_genmask(netmask_width) ? netmask_width : -1;
}

int state_get_netdev_socket(const struct state *s);
const char *state_get_netdev_name(const struct state *s);
void state_complete_netdev(struct state *s);

#endif /* IPCONFIG_NETDEV_H */
