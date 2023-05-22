#include <poll.h>
#include <limits.h>
#include <setjmp.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>
#include <arpa/inet.h>
#include <sys/types.h>
#include <sys/time.h>
#include <sys/sysinfo.h>
#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>		/* for getopts */
#include <assert.h>

#include <net/if_arp.h>

#include "ipconfig.h"
#include "netdev.h"
#include "bootp_packet.h"
#include "bootp_proto.h"
#include "dhcp_proto.h"
#include "dhcpv6_proto.h"
#include "packet.h"
#include "slaac_proto.h"

static const char sysfs_class_net[] = "/sys/class/net";
static const char *progname;
static jmp_buf abort_buf;
static char do_not_config;
static const char *default_caps = "any";
static int loop_timeout = -1;
static int configured;
static int bringup_first = 0;
static int n_devices = 0;

/* DHCP vendor class identifier */
char vendor_class_identifier[260];
int vendor_class_identifier_len;

struct protoinfo {
	char *name;
} protoinfos[] = {
	[PROTO_NONE]	= {"none"},
	[PROTO_BOOTP]	= {"bootp"},
	[PROTO_DHCP]	= {"dhcp"},
	[PROTO_DHCPV6]  = {"dhcpv6"},
	[PROTO_SLAAC]	= {"slaac"},
};

static inline const char *my_inet_ntoa(uint32_t addr)
{
	struct in_addr a;

	a.s_addr = addr;

	return inet_ntoa(a);
}

static const char *my_inet_ntop(int family, const void *addr)
{
	static char buf[INET6_ADDRSTRLEN];

	return inet_ntop(family, addr, buf, sizeof(buf));
}

static void print_device_config(struct netdev *dev)
{
	int dns0_spaces;
	int dns1_spaces;
	printf("IP-Config: %s complete", dev->name);
	if (dev->proto == PROTO_BOOTP || dev->proto == PROTO_DHCP)
		printf(" (%s from %s)", protoinfos[dev->proto].name,
		       my_inet_ntoa(dev->serverid ?
				    dev->serverid : dev->ip_server.v4));

	printf(":\n address: %s/%d ",
	       my_inet_ntop(dev->family, &dev->ip_addr),
	       dev->ip_prefix_len);
	if (dev->family == AF_INET)
		printf("broadcast: %-16s",
			my_inet_ntoa(dev->ip_broadcast));
	printf("\n");
	if (dev->routes != NULL) {
		struct route *cur;
		char *delim = "";
		printf(" routes :");
		for (cur = dev->routes; cur != NULL; cur = cur->next) {
			printf("%s %s/%u", delim, my_inet_ntoa(cur->subnet), cur->netmask_width);
			if (cur->gateway != 0) {
				printf(" via %s", my_inet_ntoa(cur->gateway));
			}
			delim = ",";
		}
		printf("\n");
		dns0_spaces = 3;
		dns1_spaces = 5;
	} else if (dev->family == AF_INET) {
		printf(" gateway: %-16s", my_inet_ntoa(dev->ip_gateway.v4));
		dns0_spaces = 5;
		dns1_spaces = 3;
	} else {
		dns0_spaces = 0;
		dns1_spaces = 0;
	}
	printf(" dns0%*c: %-16s", dns0_spaces, ' ',
	       my_inet_ntop(dev->family, &dev->ip_nameserver[0]));
	printf(" dns1%*c: %-16s\n", dns1_spaces, ' ',
	       my_inet_ntop(dev->family, &dev->ip_nameserver[1]));
	if (dev->hostname[0])
		printf(" host   : %-64s\n", dev->hostname);
	if (dev->dnsdomainname[0])
		printf(" domain : %-64s\n", dev->dnsdomainname);
	if (dev->nisdomainname[0])
		printf(" nisdomain: %-64s\n", dev->nisdomainname);
	printf(" rootserver: %s ",
	       my_inet_ntop(dev->family, &dev->ip_server));
	printf("rootpath: %s\n", dev->bootpath);
	printf(" filename  : %s\n", dev->filename);
}

static void configure_device(struct netdev *dev)
{
	if (do_not_config)
		return;

	if (netdev_setmtu(dev))
		printf("IP-Config: failed to set MTU on %s to %u\n",
		       dev->name, dev->mtu);

	if (netdev_setaddress(dev))
		printf("IP-Config: failed to set addresses on %s\n",
		       dev->name);
	if (netdev_setroutes(dev))
		printf("IP-Config: failed to set routes on %s\n",
		       dev->name);
	if (dev->hostname[0] &&
			sethostname(dev->hostname, strlen(dev->hostname)))
		printf("IP-Config: failed to set hostname '%s' from %s\n",
			dev->hostname, dev->name);
}

/*
 * Escape shell varialbes in git style:
 * Always start with a single quote ('), then leave all characters
 * except ' and ! unchanged.
 */
static void write_option(FILE *f, const char *name, const char *chr)
{

	fprintf(f, "%s='", name);
	while (*chr) {
		switch (*chr) {
		case '!':
		case '\'':
			fprintf(f, "'\\%c'", *chr);
			break;
		default:
			fprintf(f, "%c", *chr);
			break;
		}
		++chr;
	}
	fprintf(f, "'\n");
}

static void dump_device_config(struct netdev *dev)
{
	char fn[40];
	FILE *f;
	/*
	 * char UINT64_MAX[] = "18446744073709551615";
	 * sizeof(UINT64_MAX)==21
	 */
	char buf21[21];
	const char path[] = "/run/";

	snprintf(fn, sizeof(fn), "%snet-%s.conf", path, dev->name);
	f = fopen(fn, "w");
	if (f) {
		write_option(f, "DEVICE", dev->name);
		write_option(f, "PROTO", protoinfos[dev->proto].name);
		if (dev->family == AF_INET) {
			write_option(f, "IPV4ADDR",
				     my_inet_ntoa(dev->ip_addr.v4));
			write_option(f, "IPV4BROADCAST",
				     my_inet_ntoa(dev->ip_broadcast));
			write_option(f, "IPV4NETMASK",
				     my_inet_ntoa(netdev_genmask(dev->ip_prefix_len)));
			if (dev->routes != NULL) {
				/* Use 6 digits to encode the index */
				char key[23];
				char value[19];
				int i = 0;
				struct route *cur;
				for (cur = dev->routes; cur != NULL; cur = cur->next) {
					snprintf(key, sizeof(key), "IPV4ROUTE%iSUBNET", i);
					snprintf(value, sizeof(value), "%s/%u", my_inet_ntoa(cur->subnet), cur->netmask_width);
					write_option(f, key, value);
					snprintf(key, sizeof(key), "IPV4ROUTE%iGATEWAY", i);
					write_option(f, key, my_inet_ntoa(cur->gateway));
					i++;
				}
			} else {
				write_option(f, "IPV4GATEWAY",
					     my_inet_ntoa(dev->ip_gateway.v4));
			}
		} else {
			write_option(f, "IPV6ADDR",
				     my_inet_ntop(AF_INET6, &dev->ip_addr));
			sprintf(buf21, "%d", dev->ip_prefix_len);
			write_option(f, "IPV6PREFIXLEN", buf21);
		}
		write_option(f, dev->family == AF_INET ? "IPV4DNS0" : "IPV6DNS0",
			     my_inet_ntop(dev->family, &dev->ip_nameserver[0]));
		write_option(f, dev->family == AF_INET ? "IPV4DNS1" : "IPV6DNS1",
			     my_inet_ntop(dev->family, &dev->ip_nameserver[1]));
		write_option(f, "HOSTNAME",  dev->hostname);
		write_option(f, "DNSDOMAIN", dev->dnsdomainname);
		write_option(f, "NISDOMAIN", dev->nisdomainname);
		write_option(f, "ROOTSERVER",
			     my_inet_ntop(dev->family, &dev->ip_server));
		write_option(f, "ROOTPATH", dev->bootpath);
		write_option(f, "filename", dev->filename);
		sprintf(buf21, "%ld", (long)dev->uptime);
		write_option(f, "UPTIME", buf21);
		sprintf(buf21, "%u", (unsigned int)dev->dhcpleasetime);
		write_option(f, "DHCPLEASETIME", buf21);
		write_option(f, "DOMAINSEARCH", dev->domainsearch == NULL ?
			     "" : dev->domainsearch);
		fclose(f);
	}
}

static int inet_class_prefix_len(uint32_t ip)
{
	ip = ntohl(ip);
	if (IN_CLASSA(ip))
		return 8;
	if (IN_CLASSB(ip))
		return 16;
	if (IN_CLASSC(ip))
		return 24;
	return -1;
}

static void postprocess_device(struct netdev *dev)
{
	if (dev->family == AF_INET && dev->ip_prefix_len <= 0) {
		dev->ip_prefix_len = inet_class_prefix_len(dev->ip_addr.v4);
		printf("IP-Config: %s guessed prefix length %d\n",
		       dev->name, dev->ip_prefix_len);
	}
	if (dev->family == AF_INET && dev->ip_broadcast == INADDR_ANY) {
		uint32_t netmask = netdev_genmask(dev->ip_prefix_len);
		dev->ip_broadcast = (dev->ip_addr.v4 & netmask) | ~netmask;
		printf("IP-Config: %s guessed broadcast address %s\n",
		       dev->name, my_inet_ntoa(dev->ip_broadcast));
	}
}

static void complete_device(struct netdev *dev)
{
	struct sysinfo info;

	if (!sysinfo(&info))
		dev->uptime = info.uptime;
	postprocess_device(dev);
	configure_device(dev);
	dump_device_config(dev);
	print_device_config(dev);
	if (dev->socket >= 0)
		close(dev->socket);
	dev->socket = -1;

	++configured;

	dev->next = ifaces;
	ifaces = dev;
}

int state_get_netdev_socket(const struct state *s)
{
	const struct netdev *dev = s->context;

	return dev->socket;
}

#ifdef DEBUG
const char *state_get_netdev_name(const struct state *s)
{
	const struct netdev *dev = s->context;

	return dev->name;
}
#endif

void state_complete_netdev(struct state *s)
{
	complete_device(s->context);
}

/*
 * Returns:
 *  0 = Not handled, try again later
 *  1 = Handled
 */
static int process_receive_event(struct state *s, time_t now)
{
	int handled;

	switch (s->state) {
	case DEVST_ERROR:
		return 0; /* Not handled */
	case DEVST_COMPLETE:
		return 0; /* Not handled as already configured */
	default:
		handled = s->ops->receive(s);
		break;
	}

	switch (s->state) {
	case DEVST_COMPLETE:
		s->ops->complete(s);
		break;

	case DEVST_ERROR:
		/* error occurred, try again in 10 seconds */
		s->expire = now + 10;
		break;
	}

	return handled;
}

static void process_timeout_event(struct state *s, time_t now)
{
	int ret = 0;

	/*
	 * If we had an error, restore a sane state to
	 * restart from.
	 */
	if (s->state == DEVST_ERROR)
		s->state = s->restart_state;

	ret = s->ops->timeout(s);
	if (ret == -1) {
		s->state = DEVST_ERROR;
		s->expire = now + 1;
	} else {
		s->expire = now + s->retry_period;

		s->retry_period *= 2;
		if (s->retry_period > 60)
			s->retry_period = 60;
	}
}

static void process_error_event(struct state *s, time_t now)
{
	s->state = DEVST_ERROR;
	s->expire = now + 1;
}

struct state *slist;
struct netdev *ifaces;

/*
 * Returns:
 *  0 = No dhcp/bootp packet was received
 *  1 = A packet was received and handled
 */
static int do_pkt_recv(int nr, struct pollfd *fds, time_t now)
{
	int i, ret = 0;
	struct state *s;

	for (i = 0, s = slist; s && nr; s = s->next) {
		if (s->ops->get_fd(s) != fds[i].fd)
			continue;
		if (fds[i].revents) {
			if (fds[i].revents & POLLRDNORM)
				ret |= process_receive_event(s, now);
			else
				process_error_event(s, now);
			nr--;
		}
		i++;
	}
	return ret;
}

static int loop(void)
{
	struct pollfd *fds;
	struct state *s;
	int i, nr = 0, rc = 0;
	struct timeval now, prev;
	time_t start;

	fds = malloc(sizeof(struct pollfd) * n_devices);
	if (!fds) {
		fprintf(stderr, "malloc failed\n");
		rc = -1;
		goto bail;
	}

	memset(fds, 0, sizeof(*fds));

	gettimeofday(&now, NULL);
	start = now.tv_sec;
	while (1) {
		int timeout = 60;
		int pending = 0;
		int done = 0;
		int timeout_ms;
		int x, fd;

		for (i = 0, s = slist; s; s = s->next) {
			dprintf("%s: state = %d\n", s->ops->get_name(s),
				s->state);

			if (s->state == DEVST_COMPLETE) {
				done++;
				continue;
			}

			pending++;

			fd = s->ops->get_fd(s);
			if (fd == -1)
				continue;

			if (s->expire - now.tv_sec <= 0) {
				dprintf("timeout\n");
				process_timeout_event(s, now.tv_sec);
			}

			if (s->state != DEVST_ERROR) {
				fds[i].fd = fd;
				fds[i].events = POLLRDNORM;
				i++;
			}

			if (timeout > s->expire - now.tv_sec)
				timeout = s->expire - now.tv_sec;
		}

		if (pending == 0 || (bringup_first && done))
			break;

		timeout_ms = timeout * 1000;

		for (x = 0; x < 2; x++) {
			int delta_ms;

			if (timeout_ms <= 0)
				timeout_ms = 100;

			nr = poll(fds, i, timeout_ms);
			prev = now;
			gettimeofday(&now, NULL);

			if ((nr > 0) && do_pkt_recv(nr, fds, now.tv_sec))
				break;

			if (loop_timeout >= 0 &&
			    now.tv_sec - start >= loop_timeout) {
				printf("IP-Config: no response after %d "
				       "secs - giving up\n", loop_timeout);
				rc = -1;
				goto bail;
			}

			delta_ms = (now.tv_sec - prev.tv_sec) * 1000;
			delta_ms += (now.tv_usec - prev.tv_usec) / 1000;

			dprintf("Delta: %d ms\n", delta_ms);

			timeout_ms -= delta_ms;
		}
	}
bail:
	if (fds)
		free(fds);
	return rc;
}

static void add_one_state(const struct state_ops *ops, void *context,
			  int init_state)
{
	struct state *state;

	state = malloc(sizeof(struct state));
	if (!state) {
		fprintf(stderr, "%s: out of memory\n", progname);
		longjmp(abort_buf, 1);
	}

	state->expire = time(NULL);
	state->retry_period = 1;
	state->restart_state = state->state = init_state;

	state->ops = ops;
	state->context = context;

	state->next = slist;
	slist = state;
}

static void add_one_dev(struct netdev *dev)
{
	/*
	 * Select the state that we start from.
	 */
	if (dev->caps & CAP_DHCP)
		add_one_state(&dhcp_state_ops, dev,
			      (dev->ip_addr.v4 == INADDR_ANY) ?
			      DEVST_DHCPDISC : DEVST_DHCPREQ);
	else if (dev->caps & CAP_BOOTP)
		add_one_state(&bootp_state_ops, dev, DEVST_BOOTP);
	else if (dev->caps & CAP_DHCPV6)
		add_one_state(&dhcpv6_state_ops, dev, DEVST_DHCPV6SOL);
	else if (dev->caps & CAP_SLAAC)
		add_one_state(&slaac_dev_state_ops, dev, DEVST_SLAACDEV);
	else
		assert(!"invalid dev->caps");

	n_devices++;
}

static void parse_addr(int *family, ip_addr *addr, const char *ip)
{
	int new_family;

	if (inet_pton(AF_INET, ip, addr) == 1)
		new_family = AF_INET;
	else if (inet_pton(AF_INET6, ip, addr) == 1)
		new_family = AF_INET6;
	else {
		fprintf(stderr, "%s: can't parse IP address '%s'\n",
			progname, ip);
		longjmp(abort_buf, 1);
	}

	if (*family == AF_UNSPEC) {
		*family = new_family;
	} else if (new_family != *family) {
		fprintf(stderr, "%s: mismatched IP address types\n",
			progname);
		longjmp(abort_buf, 1);
	}
}

static void
parse_prefix_len_or_netmask(int *family, int *prefix_len, const char *ip)
{
	ip_addr netmask;
	char *end;

	/* Accept prefix length for both IPv4 and IPv6 */
	*prefix_len = strtol(ip, &end, 10);
	if (*end == '\0' && *prefix_len >= 0) {
		if (*prefix_len <= 32)
			return;
		if (*family != AF_INET && *prefix_len <= 128) {
			*family = AF_INET6;
			return;
		}
	}

	/* Accept netmask for IPv4 only */
	if (*family == AF_INET6) {
		fprintf(stderr, "%s: can't parse prefix length '%s'\n",
			progname, ip);
		longjmp(abort_buf, 1);
	}
	*family = AF_INET;
	parse_addr(family, &netmask, ip);
	*prefix_len = netdev_netmask_width(netmask.v4);
}

static unsigned int parse_proto(int *family, const char *ip)
{
	unsigned int caps = 0;
	int new_family;

	if (*ip == '\0' || strcmp(ip, "on") == 0 || strcmp(ip, "any") == 0) {
		new_family = AF_INET;
		caps = CAP_BOOTP | CAP_DHCP;
	} else if (strcmp(ip, "dhcp") == 0) {
		new_family = AF_INET;
		caps = CAP_BOOTP | CAP_DHCP;
	} else if (strcmp(ip, "bootp") == 0) {
		new_family = AF_INET;
		caps = CAP_BOOTP;
	} else if (strcmp(ip, "dhcpv6") == 0) {
		new_family = AF_INET6;
		caps = CAP_DHCPV6;
	} else if (strcmp(ip, "slaac") == 0) {
		new_family = AF_INET6;
		caps = CAP_SLAAC;
	} else if (strcmp(ip, "none") == 0 || strcmp(ip, "static") == 0
		   || strcmp(ip, "off") == 0) {
		goto bail;
	} else {
		fprintf(stderr, "%s: invalid protocol '%s'\n", progname, ip);
		longjmp(abort_buf, 1);
	}
	if (*family == AF_UNSPEC) {
		*family = new_family;
	} else if (new_family != *family) {
		fprintf(stderr, "%s: invalid protocol '%s' for given IP address type\n",
			progname, ip);
	}
bail:
	return caps;
}

static int add_all_devices(struct netdev *template);

static int parse_device(struct netdev *dev, char *ip)
{
	char *cp;
	int opt;
	int is_ip = 0;

	dprintf("IP-Config: parse_device: \"%s\"\n", ip);

	if (strncmp(ip, "ip=", 3) == 0) {
		ip += 3;
		is_ip = 1;
	} else if (strncmp(ip, "nfsaddrs=", 9) == 0) {
		ip += 9;
		is_ip = 1;	/* Not sure about this...? */
	}

	if (!strchr(ip, ':')) {
		/* Only one option, e.g. "ip=dhcp", or an interface name */
		if (is_ip) {
			dev->caps = parse_proto(&dev->family, ip);
			bringup_first = 1;
		} else {
			dev->caps = parse_proto(&dev->family, default_caps);
			dev->name = ip;
		}
	} else {
		bool use_default_caps = true;

		for (opt = 0; ip && *ip; ip = cp, opt++) {
			/* To support IPv6 addresses, allow fields to
			 * be enclosed in brackets, and ignore colons
			 * between them */
			if (*ip == '[' && (cp = strchr(ip + 1, ']')) &&
			    cp[1] == ':') {
				++ip;
				*cp = '\0';
				cp += 2;
			} else if ((cp = strchr(ip, ':'))) {
				*cp++ = '\0';
			}
			if (*ip == '\0')
				continue;
			dprintf("IP-Config: opt #%d: '%s'\n", opt, ip);
			switch (opt) {
			case 0:
				parse_addr(&dev->family, &dev->ip_addr, ip);
				use_default_caps = false;
				break;
			case 1:
				parse_addr(&dev->family, &dev->ip_server, ip);
				break;
			case 2:
				parse_addr(&dev->family, &dev->ip_gateway, ip);
				break;
			case 3:
				parse_prefix_len_or_netmask(
					&dev->family, &dev->ip_prefix_len, ip);
				break;
			case 4:
				strncpy(dev->hostname, ip, SYS_NMLN - 1);
				dev->hostname[SYS_NMLN - 1] = '\0';
				memcpy(dev->reqhostname, dev->hostname,
				       SYS_NMLN);
				break;
			case 5:
				dev->name = ip;
				break;
			case 6:
				dev->caps = parse_proto(&dev->family, ip);
				use_default_caps = false;
				break;
			case 7:
				parse_addr(&dev->family, &dev->ip_nameserver[0], ip);
				break;
			case 8:
				parse_addr(&dev->family, &dev->ip_nameserver[1], ip);
				break;
			case 9:
				/* NTP server - ignore */
				break;
			}
		}

		if (use_default_caps)
			dev->caps = parse_proto(&dev->family, default_caps);
	}

	if (dev->name == NULL ||
	    dev->name[0] == '\0' || strcmp(dev->name, "all") == 0) {
		add_all_devices(dev);
		bringup_first = 1;
		return 0;
	}
	return 1;
}

static void bringup_device(struct netdev *dev)
{
	if (netdev_up(dev) == 0) {
		if (dev->caps)
			add_one_dev(dev);
		else {
			dev->proto = PROTO_NONE;
			complete_device(dev);
		}
	}
}

static void setup_dev_from_template(struct netdev *dev, const char *name,
				    const struct netdev *template)
{
	assert(dev->family == AF_UNSPEC);

	dev->name = strdup(name);
	dev->family = template->family;
	if (template->family == AF_INET) {
		if (template->ip_addr.v4 != INADDR_NONE)
			dev->ip_addr.v4 = template->ip_addr.v4;
		if (template->ip_server.v4 != INADDR_NONE)
			dev->ip_server.v4 = template->ip_server.v4;
		if (template->ip_gateway.v4 != INADDR_NONE)
			dev->ip_gateway.v4 = template->ip_gateway.v4;
		if (template->ip_prefix_len > 0)
			dev->ip_prefix_len = template->ip_prefix_len;
		if (template->ip_nameserver[0].v4 != INADDR_NONE)
			dev->ip_nameserver[0].v4 = template->ip_nameserver[0].v4;
		if (template->ip_nameserver[1].v4 != INADDR_NONE)
			dev->ip_nameserver[1].v4 = template->ip_nameserver[1].v4;
	} else if (template->family == AF_INET6) {
		if (template->ip_prefix_len >= 0) {
			dev->ip_addr.v6 = template->ip_addr.v6;
			dev->ip_prefix_len = template->ip_prefix_len;
		}
		if (!IN6_IS_ADDR_UNSPECIFIED(&template->ip_server.v6))
			dev->ip_server.v6 = template->ip_server.v6;
		if (!IN6_IS_ADDR_UNSPECIFIED(&template->ip_gateway.v6))
			dev->ip_gateway.v6 = template->ip_gateway.v6;
		if (!IN6_IS_ADDR_UNSPECIFIED(&template->ip_nameserver[0].v6))
			dev->ip_nameserver[0].v6 = template->ip_nameserver[0].v6;
		if (!IN6_IS_ADDR_UNSPECIFIED(&template->ip_nameserver[1].v6))
			dev->ip_nameserver[1].v6 = template->ip_nameserver[1].v6;
	}
	if (template->hostname[0] != '\0')
		strcpy(dev->hostname, template->hostname);
	if (template->reqhostname[0] != '\0')
		strcpy(dev->reqhostname, template->reqhostname);
	dev->caps = template->caps;
}

static struct netdev *add_device(char *info, struct netdev *template)
{
	struct netdev *dev;
	int i;

	dev = malloc(sizeof(struct netdev));
	if (dev == NULL) {
		fprintf(stderr, "%s: out of memory\n", progname);
		longjmp(abort_buf, 1);
	}

	memset(dev, 0, sizeof(struct netdev));
	dev->ip_prefix_len = -1;

	if (template)
		setup_dev_from_template(dev, info, template);
	else if (parse_device(dev, info) == 0)
		goto bail;

	if (netdev_init_if(dev) == -1)
		goto bail;

	if (bootp_init_if(dev) == -1)
		goto bail;

	if (dev->caps & (CAP_BOOTP | CAP_DHCP)) {
		if (packet_open(dev) == -1)
			goto bail;
	} else if (dev->caps == CAP_DHCPV6) {
		if (dhcpv6_open(dev) == -1)
			goto bail;
	} else {
		assert(dev->caps == CAP_SLAAC);
		dev->socket = -1;
	}

	printf("IP-Config: %s hardware address", dev->name);
	for (i = 0; i < dev->hwlen; i++)
		printf("%c%02x", i == 0 ? ' ' : ':', dev->hwaddr[i]);
	printf(" mtu %d%s\n", dev->mtu,
	       dev->caps & CAP_DHCP ? " DHCP" :
	       dev->caps & CAP_BOOTP ? " BOOTP" :
	       dev->caps & CAP_DHCPV6 ? " DHCPv6" :
	       dev->caps & CAP_SLAAC ? " SLAAC" : "");
	return dev;
bail:
	free(dev);
	return NULL;
}

static int add_all_devices(struct netdev *template)
{
	DIR *d;
	struct dirent *de;
	struct netdev *dev;
	char t[PATH_MAX], p[255];
	int i, fd;
	unsigned long flags;

	d = opendir(sysfs_class_net);
	if (!d)
		return 0;

	while ((de = readdir(d)) != NULL) {
		/* This excludes devices beginning with dots or "dummy",
		   as well as . or .. */
		if (de->d_name[0] == '.' || !strcmp(de->d_name, ".."))
			continue;
		i = snprintf(t, PATH_MAX - 1, "%s/%s/flags", sysfs_class_net,
			     de->d_name);
		if (i < 0 || i >= PATH_MAX - 1)
			continue;
		t[i] = '\0';
		fd = open(t, O_RDONLY);
		if (fd < 0) {
			perror(t);
			continue;
		}
		i = read(fd, &p, sizeof(p) - 1);
		close(fd);
		if (i < 0) {
			perror(t);
			continue;
		}
		p[i] = '\0';
		flags = strtoul(p, NULL, 0);
		/* Heuristic for if this is a reasonable boot interface.
		   This is the same
		   logic the in-kernel ipconfig uses... */
		if (!(flags & IFF_LOOPBACK) &&
		    (flags & (IFF_BROADCAST | IFF_POINTOPOINT))) {
			dprintf("Trying to bring up %s\n", de->d_name);

			dev = add_device(de->d_name, template);
			if (!dev)
				continue;
			bringup_device(dev);
		}
	}
	closedir(d);
	return 1;
}

static int check_autoconfig(void)
{
	int ndev = 0, nauto = 0;
	struct state *s;
	struct netdev *dev;
	struct slaac_state *slaac = NULL;

	for (s = slist; s; s = s->next) {
		if (s->state == DEVST_SLAACNL)
			continue;
		ndev++;
		dev = s->context;
		if (dev->caps) {
			nauto++;
			if (dev->caps & CAP_SLAAC) {
				if (!slaac) {
					slaac = slaac_open();
					add_one_state(&slaac_nl_state_ops,
						      slaac, DEVST_SLAACNL);
				}
				slaac_add_dev(slaac, dev);
			}
		}
	}

	if (ndev == 0) {
		if (configured == 0) {
			fprintf(stderr, "%s: no devices to configure\n",
				progname);
			longjmp(abort_buf, 1);
		}
	}

	return nauto;
}

static void set_vendor_identifier(const char *id)
{
	int len = strlen(id);
	if (len >= 255) {
		fprintf(stderr,
			"%s: invalid vendor class identifier: "
			"%s\n", progname, id);
		longjmp(abort_buf, 1);
	}
	memcpy(vendor_class_identifier+2, id, len);
	vendor_class_identifier[0] = 60;
	vendor_class_identifier[1] = len;
	vendor_class_identifier_len = len+2;
}

int main(int argc, char *argv[])
    __attribute__ ((weak, alias("ipconfig_main")));

int ipconfig_main(int argc, char *argv[])
{
	struct netdev *dev;
	int c, port;
	int err = 0;

	/* If progname is set we're invoked from another program */
	if (!progname) {
		struct timeval now;
		progname = argv[0];
		gettimeofday(&now, NULL);
		srand48(now.tv_usec ^ (now.tv_sec << 24));
	}

	if ((err = setjmp(abort_buf)))
		return err;

	/* Default vendor identifier */
	set_vendor_identifier("Linux ipconfig");

	do {
		c = getopt(argc, argv, "c:d:i:onp:t:");
		if (c == EOF)
			break;

		switch (c) {
		case 'c':
			default_caps = optarg;
			break;
		case 'p':
			port = atoi(optarg);
			if (port <= 0 || port > USHRT_MAX) {
				fprintf(stderr,
					"%s: invalid port number %d\n",
					progname, port);
				longjmp(abort_buf, 1);
			}
			bootp_local_port = port;
			bootp_remote_port = bootp_local_port - 1;
			break;
		case 't':
			loop_timeout = atoi(optarg);
			if (loop_timeout < 0) {
				fprintf(stderr,
					"%s: invalid timeout %d\n",
					progname, loop_timeout);
				longjmp(abort_buf, 1);
			}
			break;
		case 'i':
			set_vendor_identifier(optarg);
			break;
		case 'o':
			bringup_first = 1;
			break;
		case 'n':
			do_not_config = 1;
			break;
		case 'd':
			dev = add_device(optarg, NULL);
			if (dev)
				bringup_device(dev);
			break;
		case '?':
			fprintf(stderr, "%s: invalid option -%c\n",
				progname, optopt);
			longjmp(abort_buf, 1);
		}
	} while (1);

	for (c = optind; c < argc; c++) {
		dev = add_device(argv[c], NULL);
		if (dev)
			bringup_device(dev);
	}

	if (check_autoconfig()) {
		if (bootp_local_port != BOOTP_LOCAL_PORT) {
			printf("IP-Config: binding BOOTP/DHCP source port to %d, "
			       "dest to %d\n",
			       bootp_local_port, bootp_remote_port);
		}
		err = loop();
	}

	return err;
}
