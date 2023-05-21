#ifndef IPCONFIG_IPCONFIG_H
#define IPCONFIG_IPCONFIG_H

#include <stdint.h>
#include <sys/types.h>

#define BOOTP_LOCAL_PORT	68
#define BOOTP_REMOTE_PORT	67

extern uint16_t bootp_local_port;
extern uint16_t bootp_remote_port;

extern char vendor_class_identifier[];
extern int vendor_class_identifier_len;

int ipconfig_main(int argc, char *argv[]);
uint32_t ipconfig_server_address(void *next);

#ifdef DEBUG
# define dprintf printf
#else
# define dprintf(...) ((void)0)
#endif

#endif /* IPCONFIG_IPCONFIG_H */
