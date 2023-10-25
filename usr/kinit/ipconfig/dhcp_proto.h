#ifndef IPCONFIG_DHCP_PROTO_H
#define IPCONFIG_DHCP_PROTO_H

/* DHCP message types */
#define DHCPDISCOVER    1
#define DHCPOFFER       2
#define DHCPREQUEST     3
#define DHCPDECLINE     4
#define DHCPACK         5
#define DHCPNAK         6
#define DHCPRELEASE     7
#define DHCPINFORM      8

extern const struct state_ops dhcp_state_ops;

#endif /* IPCONFIG_DHCP_PROTO_H */
