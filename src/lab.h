#ifndef LAB_H
#define LAB_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/*
 * The program is split into three layers:
 *   1. The pcap reader walks a capture that is already in memory.
 *   2. The header parsers decode one protocol header from a bounded buffer.
 *   3. Decoding and reporting turns frames into lines and runs a whole capture.
 * Every function that reads bytes takes a pointer and a length and never
 * looks past that length.
 */

/* ======================================================================== */
/* Layer 1: pcap reader                                                     */
/* ======================================================================== */

#define PCAP_FILE_HDR_LEN 24
#define PCAP_REC_HDR_LEN 16
#define PCAP_MAGIC 0xa1b2c3d4u
#define PCAP_LINKTYPE_ETHERNET 1u

/** Result of opening a capture or reading the next record. */
typedef enum
{
  PCAP_OK = 0,            /* a record was returned */
  PCAP_END,               /* the capture ended cleanly on a record boundary */
  PCAP_ERR_SHORT_HEADER,  /* fewer than 24 bytes for the file header */
  PCAP_ERR_PCAPNG,        /* the file is pcapng, not pcap */
  PCAP_ERR_MAGIC,         /* the magic number is wrong in both byte orders */
  PCAP_ERR_VERSION,       /* the major version is not 2 */
  PCAP_ERR_LINKTYPE,      /* the link type is not 1 (Ethernet) */
  PCAP_ERR_RECORD_HEADER, /* a record header runs past the end of the file */
  PCAP_ERR_RECORD_DATA,   /* a record's data runs past the end of the file */
  PCAP_ERR_CAPLEN         /* captured length is greater than original length */
} pcap_status;

/** State for walking a capture held in memory. */
typedef struct
{
  const uint8_t *data; /* the whole capture, not owned */
  size_t len;          /* number of bytes in data */
  size_t offset;       /* offset of the next record header */
  bool big_endian;     /* byte order of the pcap headers */
  uint16_t version_major;
  uint16_t version_minor;
  uint32_t snaplen;
  uint32_t linktype;
  uint32_t records; /* records handed out so far */
} pcap_reader;

/** One captured frame. data points into the reader's buffer. */
typedef struct
{
  uint32_t ts_sec;
  uint32_t ts_usec;
  uint32_t caplen;  /* bytes present in data */
  uint32_t origlen; /* bytes the frame had on the wire */
  const uint8_t *data;
} pcap_record;

/**
 * @brief Checks the file header and prepares to read records.
 *
 * @param r The reader to initialize.
 * @param data The capture bytes. They must stay valid while r is in use.
 * @param len The number of bytes in data.
 * @return PCAP_OK, or the reason the file header is not valid.
 */
pcap_status pcap_open(pcap_reader *r, const uint8_t *data, size_t len);

/**
 * @brief Reads the next record.
 *
 * @param r A reader that pcap_open accepted.
 * @param rec Filled in when PCAP_OK is returned.
 * @return PCAP_OK, PCAP_END at a clean end of file, or the reason the record
 *         is not valid.
 */
pcap_status pcap_next(pcap_reader *r, pcap_record *rec);

/**
 * @brief Describes a pcap_status in words.
 *
 * @param s The status.
 * @return A static string, never NULL.
 */
const char *pcap_strerror(pcap_status s);

/* ======================================================================== */
/* Layer 2: header parsers                                                  */
/* ======================================================================== */

#define ETH_HDR_LEN 14
#define ETHERTYPE_IPV4 0x0800u
#define ETHERTYPE_ARP 0x0806u
#define ARP_LEN 28
#define IPV4_MIN_HDR_LEN 20
#define TCP_MIN_HDR_LEN 20
#define UDP_HDR_LEN 8
#define IPPROTO_NUM_TCP 6u
#define IPPROTO_NUM_UDP 17u

#define TCP_FLAG_FIN 0x01u
#define TCP_FLAG_SYN 0x02u
#define TCP_FLAG_RST 0x04u
#define TCP_FLAG_PSH 0x08u
#define TCP_FLAG_ACK 0x10u
#define TCP_FLAG_URG 0x20u
#define TCP_FLAG_ECE 0x40u
#define TCP_FLAG_CWR 0x80u

#define MAC_STR_LEN 18       /* "xx:xx:xx:xx:xx:xx" plus the terminator */
#define IPV4_STR_LEN 16      /* "255.255.255.255" plus the terminator */
#define TCP_FLAGS_STR_LEN 16 /* "FSRPUEW." plus the terminator, with room */

typedef struct
{
  uint8_t dst[6];
  uint8_t src[6];
  uint16_t ethertype;
} eth_header;

typedef struct
{
  uint16_t htype;
  uint16_t ptype;
  uint8_t hlen;
  uint8_t plen;
  uint16_t op;
  uint8_t sha[6]; /* sender hardware address */
  uint8_t spa[4]; /* sender protocol address */
  uint8_t tha[6]; /* target hardware address */
  uint8_t tpa[4]; /* target protocol address */
} arp_header;

typedef struct
{
  uint8_t version;
  uint8_t ihl;        /* header length in 32-bit words */
  size_t header_len;  /* ihl * 4 */
  uint16_t total_len; /* header plus payload, from the header */
  uint16_t id;
  bool df;
  bool mf;
  uint16_t frag_offset; /* in 8-byte units */
  uint8_t ttl;
  uint8_t protocol;
  uint16_t checksum;
  uint8_t src[4];
  uint8_t dst[4];
} ipv4_header;

typedef struct
{
  uint16_t src_port;
  uint16_t dst_port;
  uint32_t seq;
  uint32_t ack;
  uint8_t data_offset; /* header length in 32-bit words */
  size_t header_len;   /* data_offset * 4 */
  uint8_t flags;
  uint16_t window;
  uint16_t checksum;
  uint16_t urgent;
} tcp_header;

typedef struct
{
  uint16_t src_port;
  uint16_t dst_port;
  uint16_t length; /* header plus payload, from the header */
  uint16_t checksum;
} udp_header;

/**
 * @brief Decodes an Ethernet II header.
 *
 * @return false when fewer than 14 bytes are available.
 */
bool parse_ethernet(const uint8_t *buf, size_t len, eth_header *out);

/**
 * @brief Decodes an ARP packet for IPv4 over Ethernet.
 *
 * @return false when fewer than 28 bytes are available, or the packet is not
 *         hardware type 1, protocol type 0x0800, address lengths 6 and 4.
 */
bool parse_arp(const uint8_t *buf, size_t len, arp_header *out);

/**
 * @brief Decodes an IPv4 header.
 *
 * @param buf The bytes after the Ethernet header.
 * @param len The number of captured bytes in buf.
 * @param snapped true when the capture cut the frame short (caplen < origlen),
 *        which allows the total length to run past len.
 * @param out Filled in on success.
 * @return false when the header is malformed.
 */
bool parse_ipv4(const uint8_t *buf, size_t len, bool snapped, ipv4_header *out);

/**
 * @brief Decodes a TCP header.
 *
 * @param buf The start of the segment.
 * @param len The captured segment bytes, not counting Ethernet padding.
 * @return false when the header is malformed or runs past len.
 */
bool parse_tcp(const uint8_t *buf, size_t len, tcp_header *out);

/**
 * @brief Decodes a UDP header.
 *
 * @param buf The start of the datagram.
 * @param len The captured datagram bytes, not counting Ethernet padding.
 * @param ip_payload_len The IPv4 total length minus the IPv4 header length.
 * @return false when the header is malformed.
 */
bool parse_udp(const uint8_t *buf, size_t len, size_t ip_payload_len,
               udp_header *out);

/**
 * @brief Adds bytes to a running Internet checksum (RFC 1071).
 *
 * Only the last chunk added may have an odd length. Its final byte is
 * padded with a zero.
 */
uint32_t cksum_add(uint32_t sum, const uint8_t *buf, size_t len);

/**
 * @brief Folds the carries into 16 bits and returns the one's complement.
 *
 * Data that includes a correct checksum field gives 0.
 */
uint16_t cksum_finish(uint32_t sum);

/**
 * @brief Verifies an IPv4 header checksum.
 *
 * @param buf The IPv4 header.
 * @param len The header length (IHL * 4).
 */
bool ipv4_header_cksum_ok(const uint8_t *buf, size_t len);

/**
 * @brief Computes a TCP or UDP checksum over the pseudo header and segment.
 *
 * @param ip The IPv4 header that carried the segment.
 * @param seg The whole segment, including its checksum field.
 * @param seg_len The length of the segment.
 * @return 0 when the checksum in the segment is correct.
 */
uint16_t transport_cksum(const ipv4_header *ip, const uint8_t *seg,
                         size_t seg_len);

/** @brief Writes a MAC address as six lowercase hex pairs with colons. */
void format_mac(const uint8_t mac[6], char *out, size_t out_len);

/** @brief Writes an IPv4 address as a dotted quad. */
void format_ipv4(const uint8_t ip[4], char *out, size_t out_len);

/**
 * @brief Writes TCP flags as letters from FSRPUEW, then '.' for ACK.
 *
 * Writes "none" when no flags are set.
 */
void format_tcp_flags(uint8_t flags, char *out, size_t out_len);

/* ======================================================================== */
/* Layer 3: decoding and reporting                                          */
/* ======================================================================== */

#define LINE_LEN 160
#define ELAPSED_STR_LEN 32

/** The endpoints of a TCP or UDP frame, for the flow table. */
typedef struct
{
  bool valid; /* true only for frames that got a TCP or UDP line */
  uint8_t proto;
  uint8_t src[4];
  uint8_t dst[4];
  uint16_t sport;
  uint16_t dport;
} flow_obs;

/** One conversation. Side A is the source of the first packet seen. */
typedef struct
{
  uint8_t proto;
  uint8_t a_ip[4];
  uint8_t b_ip[4];
  uint16_t a_port;
  uint16_t b_port;
  uint64_t packets;
  uint64_t bytes; /* sum of original lengths */
} flow;

typedef struct
{
  flow *items;
  size_t count;
  size_t cap;
} flow_table;

/**
 * @brief Decodes one frame down the stack and describes it.
 *
 * @param frame The captured bytes.
 * @param caplen The number of bytes in frame.
 * @param origlen The frame's length on the wire.
 * @param line Receives the description, without frame number or time.
 * @param line_len The size of line.
 * @param obs Receives the flow endpoints when the frame is TCP or UDP.
 */
void decode_frame(const uint8_t *frame, size_t caplen, uint32_t origlen,
                  char *line, size_t line_len, flow_obs *obs);

/**
 * @brief Writes the time between two timestamps with six decimal places.
 *
 * The result is negative when (sec, usec) comes before (sec0, usec0).
 */
void format_elapsed(uint32_t sec0, uint32_t usec0, uint32_t sec, uint32_t usec,
                    char *out, size_t out_len);

/** @brief Initializes an empty flow table. */
void flow_table_init(flow_table *t);

/**
 * @brief Counts a packet in its flow, adding the flow if it is new.
 *
 * @return false if memory could not be allocated.
 */
bool flow_table_add(flow_table *t, const flow_obs *obs, uint32_t origlen);

/** @brief Prints one line per flow in the order the flows were first seen. */
void flow_table_print(const flow_table *t, FILE *out);

/** @brief Frees the table's memory and leaves it empty. */
void flow_table_free(flow_table *t);

/**
 * @brief Decodes a whole capture and writes the report.
 *
 * @param data The capture bytes.
 * @param len The number of bytes in data.
 * @param summary_only Print only the flow lines.
 * @param out Where the report goes.
 * @param err Where a message goes when the file is not well formed.
 * @return 0 when the whole capture was read, 2 when it is not well formed.
 */
int run_report(const uint8_t *data, size_t len, bool summary_only, FILE *out,
               FILE *err);

#endif // LAB_H
